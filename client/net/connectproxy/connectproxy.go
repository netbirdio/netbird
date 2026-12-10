// Package connectproxy tunnels outbound TCP connections through an HTTP
// CONNECT proxy taken from the process environment.
package connectproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/net/http/httpproxy"
)

// EnvProxyURL overrides HTTPS_PROXY and HTTP_PROXY for NetBird connections.
const EnvProxyURL = "NB_PROXY_URL"

// DialFunc dials the proxy itself.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

var proxyFunc = sync.OnceValue(func() func(*url.URL) (*url.URL, error) {
	cfg := httpproxy.FromEnvironment()
	if v := os.Getenv(EnvProxyURL); v != "" {
		cfg.HTTPSProxy = v
		cfg.HTTPProxy = v
	}
	if cfg.HTTPSProxy != "" || cfg.HTTPProxy != "" {
		log.Infof("outbound connections use HTTP CONNECT proxy (NO_PROXY=%q)", cfg.NoProxy)
	}
	return cfg.ProxyFunc()
})

var configured = sync.OnceValue(func() bool {
	for _, k := range []string{EnvProxyURL, "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if os.Getenv(k) != "" {
			return true
		}
	}
	return false
})

// Configured reports whether any proxy is set in the environment.
func Configured() bool {
	return configured()
}

// proxyFor returns the proxy to use for the host:port target, or nil when the
// target should be dialed directly.
func proxyFor(target string) (*url.URL, error) {
	// Tunnels are always CONNECT, so look the target up as an https URL to
	// pick HTTPS_PROXY regardless of what the tunnel carries.
	return proxyFunc()(&url.URL{Scheme: "https", Host: target})
}

// DialContext connects to target, through the configured proxy when one
// applies, using dial for the first hop.
func DialContext(ctx context.Context, dial DialFunc, network, target string) (net.Conn, error) {
	if !Configured() {
		return dial(ctx, network, target)
	}
	proxyURL, err := proxyFor(target)
	if err != nil {
		return nil, fmt.Errorf("proxy for %s: %w", target, err)
	}
	if proxyURL == nil {
		return dial(ctx, network, target)
	}
	return Tunnel(ctx, dial, proxyURL, target)
}

// Tunnel opens a CONNECT tunnel to target through proxyURL.
func Tunnel(ctx context.Context, dial DialFunc, proxyURL *url.URL, target string) (net.Conn, error) {
	proxyAddr, err := proxyAddress(proxyURL)
	if err != nil {
		return nil, err
	}

	log.Debugf("dialing %s through proxy %s", target, proxyAddr)
	conn, err := dial(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial proxy %s: %w", proxyAddr, err)
	}

	if proxyURL.Scheme == "https" {
		conn, err = tlsToProxy(ctx, conn, proxyURL.Hostname())
		if err != nil {
			return nil, err
		}
	}

	tunnel, err := connect(ctx, conn, proxyURL, target)
	if err != nil {
		if cerr := conn.Close(); cerr != nil {
			log.Debugf("failed to close proxy connection: %v", cerr)
		}
		return nil, err
	}
	return tunnel, nil
}

func proxyAddress(u *url.URL) (string, error) {
	port := u.Port()
	switch u.Scheme {
	case "http":
		if port == "" {
			port = "80"
		}
	case "https":
		if port == "" {
			port = "443"
		}
	default:
		return "", fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}

func tlsToProxy(ctx context.Context, conn net.Conn, serverName string) (net.Conn, error) {
	pool, err := x509.SystemCertPool()
	if err != nil {
		log.Debugf("system cert pool not available for proxy TLS: %v", err)
	}
	tlsConn := tls.Client(conn, &tls.Config{ServerName: serverName, RootCAs: pool})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		if cerr := conn.Close(); cerr != nil {
			log.Debugf("failed to close proxy connection: %v", cerr)
		}
		return nil, fmt.Errorf("TLS handshake with proxy: %w", err)
	}
	return tlsConn, nil
}

func connect(ctx context.Context, conn net.Conn, proxyURL *url.URL, target string) (net.Conn, error) {
	// Unblock the request write and response read when ctx ends.
	stop := context.AfterFunc(ctx, func() {
		if err := conn.SetDeadline(time.Unix(1, 0)); err != nil {
			log.Debugf("failed to set proxy deadline: %v", err)
		}
	})
	defer stop()

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: target},
		Host:   target,
		Header: make(http.Header),
	}
	if u := proxyURL.User; u != nil {
		pass, _ := u.Password()
		creds := base64.StdEncoding.EncodeToString([]byte(u.Username() + ":" + pass))
		req.Header.Set("Proxy-Authorization", "Basic "+creds)
	}

	if err := req.Write(conn); err != nil {
		return nil, fmt.Errorf("write CONNECT %s: %w", target, err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return nil, fmt.Errorf("read CONNECT %s response: %w", target, ctxErr(ctx, err))
	}
	if err := resp.Body.Close(); err != nil {
		log.Debugf("failed to close CONNECT response body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("proxy refused CONNECT %s: %s", target, resp.Status)
	}

	if !stop() {
		return nil, ctx.Err()
	}
	return &tunnelConn{Conn: conn, r: br, target: target}, nil
}

func ctxErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// tunnelConn reads through the buffered reader so bytes the proxy sent right
// after the CONNECT response are not lost, and reports the tunnel target as
// its remote address rather than the proxy's.
type tunnelConn struct {
	net.Conn
	r      *bufio.Reader
	target string
}

func (c *tunnelConn) Read(b []byte) (int, error) {
	return c.r.Read(b)
}

func (c *tunnelConn) RemoteAddr() net.Addr {
	return targetAddr(c.target)
}

type targetAddr string

func (a targetAddr) Network() string { return "tcp" }
func (a targetAddr) String() string  { return string(a) }
