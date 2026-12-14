package tcp

import (
	"context"
	"crypto/tls"
	"errors"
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

	// The router refuses before reading anything, so a plain dial with this
	// test as the only reader is enough. Closing with unread data may surface
	// as a reset instead of EOF; either is a close, a timeout is not.
	refused, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { _ = refused.Close() })
	require.NoError(t, refused.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = refused.Read(make([]byte, 1))
	require.Error(t, err, "a connection over the per-source cap must be closed by the router")
	var netErr net.Error
	assert.False(t, errors.As(err, &netErr) && netErr.Timeout(), "the router must close the refused connection, got %v", err)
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

func TestAdmitOnlyAdvertisesSupportedHalfClose(t *testing.T) {
	// The relay half-closes only when both sides advertise CloseWrite. A
	// wrapper claiming it for a connection that cannot half-close turns the
	// backend's EOF into a no-op instead of a full close.
	limiter, err := ratelimit.New(ratelimit.Config{Mode: ratelimit.ModeEnforce, MaxConnsPerSource: 10, MaxSources: 16})
	require.NoError(t, err)
	router := NewRouter(log.StandardLogger(), nil, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443})
	router.SetConnLimiter(limiter)

	// Embedding the TCP connection as an interface hides its CloseWrite,
	// as PROXY protocol wrapping does.
	admitted, ok := router.admit(struct{ net.Conn }{acceptTCP(t)})
	require.True(t, ok, "the connection must be admitted")
	t.Cleanup(func() { _ = admitted.Close() })
	_, advertises := admitted.(halfCloser)
	assert.False(t, advertises, "a connection without CloseWrite must not gain one")

	admitted, ok = router.admit(acceptTCP(t))
	require.True(t, ok, "the TCP connection must be admitted")
	t.Cleanup(func() { _ = admitted.Close() })
	_, advertises = admitted.(halfCloser)
	assert.True(t, advertises, "a TCP connection must keep its half-close")
}

func acceptTCP(t *testing.T) net.Conn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	client, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	server, err := ln.Accept()
	require.NoError(t, err)
	return server
}
