package cmd

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"

	"github.com/netbirdio/netbird/encryption/certwatch/certwatchtest"
	"github.com/netbirdio/netbird/shared/signal/proto"
	"github.com/netbirdio/netbird/signal/server"
)

func setCertFlags(t *testing.T, certFile, keyFile string) {
	t.Helper()
	oldCert, oldKey, oldDomain := signalCertFile, signalCertKey, signalLetsencryptDomain
	signalCertFile, signalCertKey, signalLetsencryptDomain = certFile, keyFile, ""
	t.Cleanup(func() {
		signalCertFile, signalCertKey, signalLetsencryptDomain = oldCert, oldKey, oldDomain
	})
}

func newPeerKey(t *testing.T) string {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	return key.PublicKey().String()
}

func dialSignal(t *testing.T, ca *certwatchtest.CA, addr string) proto.SignalExchangeClient {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(ca.ClientConfig())))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return proto.NewSignalExchangeClient(conn)
}

// connectPeer registers key on a new connection and returns its stream and the
// serial of the certificate that connection's handshake saw.
func connectPeer(t *testing.T, ctx context.Context, ca *certwatchtest.CA, addr, key string) (proto.SignalExchange_ConnectStreamClient, int64) {
	t.Helper()
	streamCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(proto.HeaderId, key))
	stream, err := dialSignal(t, ca, addr).ConnectStream(streamCtx)
	require.NoError(t, err)
	_, err = stream.Header()
	require.NoError(t, err, "the registration header must arrive")

	p, ok := peer.FromContext(stream.Context())
	require.True(t, ok, "the stream must carry its peer")
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	require.True(t, ok, "the stream must run over TLS")
	return stream, tlsInfo.State.PeerCertificates[0].SerialNumber.Int64()
}

func expiryGauge(t *testing.T, reader *sdkmetric.ManualReader) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != certExpiryMetric {
				continue
			}
			gauge, ok := m.Data.(metricdata.Gauge[int64])
			require.True(t, ok, "%s must be an int64 gauge", certExpiryMetric)
			require.Len(t, gauge.DataPoints, 1)
			return gauge.DataPoints[0].Value
		}
	}
	require.FailNow(t, "metric not exported", certExpiryMetric)
	return 0
}

// TestCustomCertificateHotReload starts Signal with certificate A from a Kubernetes-style
// secret volume, swaps the volume to certificate B and checks that new handshakes on both
// the gRPC port and the HTTPS listener see B, while streams opened with A keep working.
func TestCustomCertificateHotReload(t *testing.T) {
	drainStopCh(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	ca := certwatchtest.NewCA(t)
	expiryA, expiryB := time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)
	vol := certwatchtest.NewSecretVolume(t, ca.Issue(t, 1, expiryA))
	setCertFlags(t, vol.CertPath(), vol.KeyPath())

	opts, certManager, tlsConfig, certWatcher, err := getTLSConfigurations()
	require.NoError(t, err)
	require.Nil(t, certManager, "custom certificates must not start Let's Encrypt")
	require.NotNil(t, certWatcher, "custom certificates must be watched")

	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("signal")
	stopCertWatcher, err := startCertWatcher(ctx, certWatcher, meter)
	require.NoError(t, err)
	t.Cleanup(stopCertWatcher)
	certwatchtest.WaitArmed(t, certWatcher)

	srv, err := server.NewServer(ctx, meter)
	require.NoError(t, err)
	t.Cleanup(srv.Stop)
	grpcServer := grpc.NewServer(opts...)
	proto.RegisterSignalExchangeServer(grpcServer, srv)
	t.Cleanup(grpcServer.Stop)

	// The gRPC port terminates TLS in the transport credentials, the HTTPS listener in
	// tls.Listen; run uses one of each.
	grpcListener, err := serveGRPC(grpcServer, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = grpcListener.Close() })
	httpsListener, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	require.NoError(t, err)
	t.Cleanup(func() { _ = httpsListener.Close() })
	serveHTTP(httpsListener, grpcHandlerFunc(grpcServer, meter))

	addrs := map[string]string{
		"gRPC port":      fmt.Sprintf("127.0.0.1:%d", grpcListener.Addr().(*net.TCPAddr).Port),
		"HTTPS listener": httpsListener.Addr().String(),
	}

	// Bound the streams so a lost message fails the test instead of hanging it.
	streamCtx, cancelStreams := context.WithTimeout(ctx, 30*time.Second)
	t.Cleanup(cancelStreams)

	streams := make(map[string]proto.SignalExchange_ConnectStreamClient)
	keys := make(map[string]string)
	for name, addr := range addrs {
		keys[name] = newPeerKey(t)
		stream, serial := connectPeer(t, streamCtx, ca, addr, keys[name])
		require.Equal(t, int64(1), serial, "%s should serve certificate A before the swap", name)
		streams[name] = stream
	}
	assert.Equal(t, expiryA.Truncate(time.Second).Unix(), expiryGauge(t, reader), "the metric should report A's expiry")

	vol.Update(t, ca.Issue(t, 2, expiryB))

	for name, addr := range addrs {
		assert.Eventually(t, func() bool {
			serial, err := ca.ServedSerial(addr)
			return err == nil && serial == 2
		}, 10*time.Second, 50*time.Millisecond, "%s should serve certificate B to new handshakes", name)
	}
	assert.Equal(t, expiryB.Truncate(time.Second).Unix(), expiryGauge(t, reader), "the metric should report B's expiry")

	// A peer connecting with B reaches each peer whose stream was opened with A.
	senderKey := newPeerKey(t)
	for name, addr := range addrs {
		_, serial := connectPeer(t, streamCtx, ca, addr, senderKey)
		require.Equal(t, int64(2), serial, "%s: a new connection should see certificate B", name)

		_, err := dialSignal(t, ca, addr).Send(streamCtx, &proto.EncryptedMessage{Key: senderKey, RemoteKey: keys[name], Body: []byte(name)})
		require.NoError(t, err)

		msg, err := streams[name].Recv()
		require.NoError(t, err, "%s: the stream opened with certificate A must stay connected", name)
		assert.Equal(t, []byte(name), msg.GetBody(), "%s: the message should arrive on the old stream", name)
	}
}
