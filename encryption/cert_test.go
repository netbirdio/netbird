package encryption

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/netbirdio/netbird/encryption/certwatch/certwatchtest"
)

func TestLoadTLSConfigMissingFiles(t *testing.T) {
	dir := t.TempDir()

	_, _, err := LoadTLSConfig(dir+"/tls.crt", dir+"/tls.key")
	assert.Error(t, err, "the first load must fail when the files are missing")
}

// TestLoadTLSConfigSharedByGRPCAndListener checks that gRPC transport credentials,
// which clone the config, and a TLS listener using it directly both serve a
// renewed certificate from the one watcher.
func TestLoadTLSConfigSharedByGRPCAndListener(t *testing.T) {
	ca := certwatchtest.NewCA(t)
	vol := certwatchtest.NewSecretVolume(t, ca.Issue(t, 1, time.Now().Add(time.Hour)))

	tlsConfig, watcher, err := LoadTLSConfig(vol.CertPath(), vol.KeyPath())
	require.NoError(t, err)
	assert.Empty(t, tlsConfig.Certificates, "the certificate must come from GetCertificate only")
	assert.Equal(t, []string{"h2", "http/1.1"}, tlsConfig.NextProtos, "HTTP/2 must stay enabled")
	assert.Equal(t, tls.NoClientCert, tlsConfig.ClientAuth, "client certificates must not be requested")

	ctx, cancel := context.WithCancel(context.Background())
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		watcher.Watch(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-watchDone
	})
	certwatchtest.WaitArmed(t, watcher)

	grpcListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsConfig)))
	go func() { _ = grpcServer.Serve(grpcListener) }()
	t.Cleanup(grpcServer.Stop)

	httpsListener, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	require.NoError(t, err)
	httpServer := &http.Server{Handler: http.NotFoundHandler(), ReadHeaderTimeout: time.Second}
	go func() { _ = httpServer.Serve(httpsListener) }()
	t.Cleanup(func() { _ = httpServer.Close() })

	addrs := map[string]string{"gRPC credentials": grpcListener.Addr().String(), "TLS listener": httpsListener.Addr().String()}
	for name, addr := range addrs {
		serial, err := ca.ServedSerial(addr)
		require.NoError(t, err, name)
		assert.Equal(t, int64(1), serial, "%s should serve the initial certificate", name)
	}

	vol.Update(t, ca.Issue(t, 2, time.Now().Add(2*time.Hour)))

	for name, addr := range addrs {
		assert.Eventually(t, func() bool {
			serial, err := ca.ServedSerial(addr)
			return err == nil && serial == 2
		}, 5*time.Second, 50*time.Millisecond, "%s should serve the renewed certificate", name)
	}
}
