package server

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/metric/noop"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/peer"

	"github.com/netbirdio/netbird/encryption/certwatch/certwatchtest"
	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	"github.com/netbirdio/netbird/management/server/geolocation"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/util/crypt"
)

// openHealthWatch opens a long-lived stream on a new connection to addr and returns it
// with the serial of the certificate that connection's handshake saw.
func openHealthWatch(t *testing.T, ctx context.Context, ca *certwatchtest.CA, addr string) (healthpb.Health_WatchClient, int64) {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(ca.ClientConfig())))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	stream, err := healthpb.NewHealthClient(conn).Watch(ctx, &healthpb.HealthCheckRequest{})
	require.NoError(t, err)
	resp, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, healthpb.HealthCheckResponse_SERVING, resp.GetStatus(), "the stream should start serving")

	p, ok := peer.FromContext(stream.Context())
	require.True(t, ok, "the stream must carry its peer")
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	require.True(t, ok, "the stream must run over TLS")
	return stream, tlsInfo.State.PeerCertificates[0].SerialNumber.Int64()
}

// TestStart_ReloadsCertificateFiles boots Management with HttpConfig.CertFile and CertKey,
// rewrites the files with certificate B and checks that new handshakes on the HTTP listener
// and on a gRPC port with transport credentials see B, while streams opened with A stay up.
func TestStart_ReloadsCertificateFiles(t *testing.T) {
	t.Setenv(nbcache.RedisStoreEnvVar, "")
	t.Setenv("NB_IDP_CACHE_REDIS_ADDRESS", "")
	t.Setenv(geolocationDisabledKey, "")

	ca := certwatchtest.NewCA(t)
	certDir := t.TempDir()
	certwatchtest.WriteFiles(t, certDir, ca.Issue(t, 1, time.Now().Add(time.Hour)))

	dataDir := t.TempDir()
	key, err := crypt.GenerateKey()
	require.NoError(t, err)
	s := NewServer(&Config{
		NbConfig: &nbconfig.Config{
			Datadir:                dataDir,
			DataStoreEncryptionKey: key,
			StoreConfig:            nbconfig.StoreConfig{Engine: types.SqliteStoreEngine},
			HttpConfig: &nbconfig.HttpServerConfig{
				CertFile: filepath.Join(certDir, certwatchtest.CertFile),
				CertKey:  filepath.Join(certDir, certwatchtest.KeyFile),
			},
		},
		DNSDomain:                   DefaultSelfHostedDomain,
		MgmtSingleAccModeDomain:     DefaultSelfHostedDomain,
		DisableLegacyManagementPort: true,
		DisableMetrics:              true,
		DisableGeoliteUpdate:        true,
	})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	appMetrics, err := telemetry.NewAppMetricsWithMeter(ctx, noop.NewMeterProvider().Meter(""))
	require.NoError(t, err)
	Inject[telemetry.AppMetrics](s, appMetrics)
	Inject[geolocation.Geolocation](s, &geolocation.Mock{})

	healthServer := health.NewServer()
	s.AfterInit(func(s *BaseServer) {
		healthpb.RegisterHealthServer(s.GRPCServer(), healthServer)
	})

	require.NoError(t, s.Start(ctx))
	t.Cleanup(func() { assert.NoError(t, s.Stop()) })
	require.NotNil(t, s.certWatcher, "the certificate files must be watched")
	certwatchtest.WaitArmed(t, s.certWatcher)

	// An extra gRPC listener on a random port, through the same serveGRPC path, covers
	// the transport credentials alongside the HTTP listener.
	grpcListener, err := s.serveGRPC(ctx, s.GRPCServer(), 0)
	require.NoError(t, err)

	// Bound the streams so a lost update fails the test instead of hanging it.
	streamCtx, cancelStreams := context.WithTimeout(ctx, 30*time.Second)
	t.Cleanup(cancelStreams)

	addrs := map[string]string{
		"HTTP listener": fmt.Sprintf("127.0.0.1:%d", s.listener.Addr().(*net.TCPAddr).Port),
		"gRPC port":     fmt.Sprintf("127.0.0.1:%d", grpcListener.Addr().(*net.TCPAddr).Port),
	}

	streams := make(map[string]healthpb.Health_WatchClient)
	for name, addr := range addrs {
		stream, serial := openHealthWatch(t, streamCtx, ca, addr)
		require.Equal(t, int64(1), serial, "%s should serve certificate A before the rewrite", name)
		streams[name] = stream
	}

	certwatchtest.WriteFiles(t, certDir, ca.Issue(t, 2, time.Now().Add(2*time.Hour)))

	for name, addr := range addrs {
		assert.Eventually(t, func() bool {
			serial, err := ca.ServedSerial(addr)
			return err == nil && serial == 2
		}, 10*time.Second, 50*time.Millisecond, "%s should serve certificate B to new handshakes", name)

		_, serial := openHealthWatch(t, streamCtx, ca, addr)
		assert.Equal(t, int64(2), serial, "%s: a new gRPC connection should see certificate B", name)
	}

	healthServer.SetServingStatus("", healthpb.HealthCheckResponse_NOT_SERVING)
	for name, stream := range streams {
		resp, err := stream.Recv()
		require.NoError(t, err, "%s: the stream opened with certificate A must stay connected", name)
		assert.Equal(t, healthpb.HealthCheckResponse_NOT_SERVING, resp.GetStatus(), "%s: the update should arrive on the old stream", name)
	}
}
