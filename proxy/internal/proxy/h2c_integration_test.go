package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/proxy/internal/roundtrip"
)

func TestReverseProxy_H2CGRPC(t *testing.T) {
	t.Setenv(roundtrip.EnvDirectUpstreamBlockPrivate, "false")

	backendGRPC := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any,
		_ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if err := grpc.SetTrailer(ctx, metadata.Pairs("backend-marker", "h2c")); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}))
	t.Cleanup(backendGRPC.Stop)
	healthServer := health.NewServer()
	healthpb.RegisterHealthServer(backendGRPC, healthServer)

	backend := httptest.NewUnstartedServer(backendGRPC)
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	backend.Config.Protocols = protocols
	backend.Start()
	t.Cleanup(backend.Close)
	target, err := url.Parse(backend.URL)
	require.NoError(t, err)
	target.Scheme = "h2c"

	transport := roundtrip.NewDirectOnly(nil)
	t.Cleanup(transport.CloseIdleConnections)
	rp := NewReverseProxy(transport, "auto", nil, nil)
	frontend := httptest.NewUnstartedServer(rp)
	frontend.EnableHTTP2 = true
	frontend.StartTLS()
	t.Cleanup(frontend.Close)
	frontendURL, err := url.Parse(frontend.URL)
	require.NoError(t, err)
	rp.AddMapping(Mapping{
		ID: "grpc-service", AccountID: "account-1", Host: frontendURL.Hostname(),
		Paths: map[string]*PathTarget{
			"/": {URL: target, DirectUpstream: true},
		},
	})

	roots := x509.NewCertPool()
	roots.AddCert(frontend.Certificate())
	conn, err := grpc.NewClient(frontendURL.Host, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs: roots,
	})))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, conn.Close()) })
	client := healthpb.NewHealthClient(conn)

	t.Run("unary response and trailers", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		t.Cleanup(cancel)
		var trailers metadata.MD
		response, err := client.Check(ctx, &healthpb.HealthCheckRequest{}, grpc.Trailer(&trailers))
		require.NoError(t, err)
		assert.Equal(t, healthpb.HealthCheckResponse_SERVING, response.Status,
			"unary response should survive HTTPS-to-h2c forwarding")
		assert.Equal(t, []string{"h2c"}, trailers.Get("backend-marker"),
			"backend trailers should reach the gRPC client")
	})

	t.Run("gRPC error status", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		t.Cleanup(cancel)
		_, err := client.Check(ctx, &healthpb.HealthCheckRequest{Service: "missing"})
		assert.Equal(t, codes.NotFound, status.Code(err),
			"backend gRPC errors should retain their status code")
	})

	t.Run("streaming updates", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		t.Cleanup(cancel)
		stream, err := client.Watch(ctx, &healthpb.HealthCheckRequest{})
		require.NoError(t, err)
		first, err := stream.Recv()
		require.NoError(t, err)
		assert.Equal(t, healthpb.HealthCheckResponse_SERVING, first.Status,
			"first streaming response should arrive before the stream ends")
		healthServer.SetServingStatus("", healthpb.HealthCheckResponse_NOT_SERVING)
		second, err := stream.Recv()
		require.NoError(t, err)
		assert.Equal(t, healthpb.HealthCheckResponse_NOT_SERVING, second.Status,
			"a later backend update should arrive on the same stream")
	})
}
