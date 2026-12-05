package tcp

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/proxy/internal/ratelimit"
)

// dialTLS opens a connection and starts a TLS handshake for example.com in
// the background, returning the raw client side.
func dialTLS(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: "example.com", InsecureSkipVerify: true}) //nolint:gosec
		_ = tlsConn.Handshake()
	}()
	return conn
}

func receiveHTTPConn(t *testing.T, router *Router) net.Conn {
	t.Helper()
	select {
	case conn := <-router.httpCh:
		return conn
	case <-time.After(5 * time.Second):
		t.Fatal("no connection reached the HTTP channel")
		return nil
	}
}

func TestRouterConnLimiter(t *testing.T) {
	cfg := ratelimit.Config{Mode: ratelimit.ModeEnforce, MaxConnsPerSource: 1, MaxSources: 16}
	limiter, err := ratelimit.New(cfg)
	require.NoError(t, err)

	router := NewRouter(log.StandardLogger(), nil, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443})
	router.AddRoute("example.com", Route{Type: RouteHTTP})
	router.SetConnLimiter(limiter)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = router.Serve(ctx, ln) }()

	dialTLS(t, ln.Addr().String())
	first := receiveHTTPConn(t, router)

	refused := dialTLS(t, ln.Addr().String())
	require.NoError(t, refused.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = refused.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF, "a connection over the per-source cap must be closed by the router")
	select {
	case conn := <-router.httpCh:
		conn.Close()
		t.Fatal("a refused connection must not reach the HTTP channel")
	default:
	}

	require.NoError(t, first.Close())
	dialTLS(t, ln.Addr().String())
	third := receiveHTTPConn(t, router)
	assert.NotNil(t, third, "closing the first connection must free its slot")
	_ = third.Close()
}
