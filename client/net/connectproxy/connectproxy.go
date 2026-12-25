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
	"net/textproto"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/net/http/httpproxy"
)

// EnvProxyURL overrides HTTPS_PROXY and HTTP_PROXY for NetBird connections.
const EnvProxyURL = "NB_PROXY_URL"

// systemCertPool supplies the roots used to verify an https proxy.
var systemCertPool = x509.SystemCertPool

// handshakeTimeout bounds the TLS and CONNECT exchange with the proxy when the
// context carries no earlier deadline, for callers whose dial context is
// detached from the request that started it.
var handshakeTimeout = 30 * time.Second

// announce limits the "proxy in use" log line to the first selection.
var announce sync.Once

// DialFunc opens a plain connection, used for the first hop to the proxy.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// ProxyFor returns the proxy that applies to the host:port target, or nil when
// the target is reached directly. The proxy comes from NB_PROXY_URL, falling
// back to HTTPS_PROXY and then HTTP_PROXY, and NO_PROXY is honored. A setting
// that is not a valid URL is an error rather than a direct connection.
func ProxyFor(target string) (*url.URL, error) {
	cfg := httpproxy.FromEnvironment()
	if v := os.Getenv(EnvProxyURL); v != "" {
		cfg.HTTPSProxy = v
		cfg.HTTPProxy = v
	}
	// Tunnels are always CONNECT, so a lone HTTP_PROXY applies to them too.
	if cfg.HTTPSProxy == "" {
		cfg.HTTPSProxy = cfg.HTTPProxy
	}
	// httpproxy drops a setting it cannot parse and then selects no proxy.
	if !validProxySetting(cfg.HTTPSProxy) {
		return nil, fmt.Errorf("proxy setting %s is not a valid URL", proxySource())
	}

	// Look the target up as an https URL so the HTTPS proxy is picked
	// regardless of what the tunnel carries.
	proxyURL, err := cfg.ProxyFunc()(&url.URL{Scheme: "https", Host: target})
	if err != nil {
		return nil, fmt.Errorf("proxy for %s: %w", target, err)
	}
	if proxyURL != nil {
		announce.Do(func() {
			log.Infof("outbound connections use the HTTP proxy %s from %s", proxyURL.Host, proxySource())
		})
	}
	return proxyURL, nil
}

// validProxySetting accepts what httpproxy accepts, as long as it names a
// host: a URL with a scheme and host, or a bare host[:port].
func validProxySetting(raw string) bool {
	if raw == "" {
		return true
	}
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.Hostname() != "" {
		return true
	}
	// A value that already has a scheme separator but no host is not a bare
	// host: prepending http:// would turn the scheme into the host.
	if strings.Contains(raw, "://") {
		return false
	}
	u, err := url.Parse("http://" + raw)
	return err == nil && u.Hostname() != ""
}

// Configured reports whether any proxy setting is present in the environment,
// whatever NO_PROXY excludes.
func Configured() bool {
	return proxySource() != ""
}

// proxySource names the environment variable ProxyFor took the proxy from, in
// the order httpproxy reads them.
func proxySource() string {
	for _, k := range []string{EnvProxyURL, "https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY"} {
		if os.Getenv(k) != "" {
			return k
		}
	}
	return ""
}

// Applies reports whether connections to the host:port target go through a
// proxy. An unusable proxy setting counts as applying, so callers do not
// start transports that cannot cross it.
func Applies(target string) bool {
	proxyURL, err := ProxyFor(target)
	return err != nil || proxyURL != nil
}

// DialContext connects to target, through the configured proxy when one
// applies, using dial for the first hop. A proxy carries TCP only, so a
// proxied connection accepts tcp, tcp4 and tcp6 and uses the requested network
// for the hop to the proxy.
func DialContext(ctx context.Context, dial DialFunc, network, target string) (net.Conn, error) {
	proxyURL, err := ProxyFor(target)
	if err != nil {
		return nil, err
	}
	if proxyURL == nil {
		return dial(ctx, network, target)
	}
	if !isTCP(network) {
		return nil, fmt.Errorf("network %q cannot go through a proxy", network)
	}
	return tunnel(ctx, dial, network, proxyURL, target)
}

func isTCP(network string) bool {
	return network == "tcp" || network == "tcp4" || network == "tcp6"
}

// tunnel opens a CONNECT tunnel to target through proxyURL. The returned
// connection reports target as its remote address.
func tunnel(ctx context.Context, dial DialFunc, network string, proxyURL *url.URL, target string) (net.Conn, error) {
	proxyAddr, err := proxyAddress(proxyURL)
	if err != nil {
		return nil, err
	}

	log.Debugf("dialing %s through proxy %s", target, proxyAddr)
	conn, err := dial(ctx, network, proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial proxy %s: %w", proxyAddr, err)
	}

	if err := conn.SetDeadline(handshakeDeadline(ctx)); err != nil {
		closeConn(conn)
		return nil, fmt.Errorf("set proxy deadline: %w", err)
	}

	if proxyURL.Scheme == "https" {
		conn, err = tlsToProxy(ctx, conn, proxyURL.Hostname())
		if err != nil {
			return nil, err
		}
	}

	tc, err := connect(ctx, conn, proxyURL, target)
	if err != nil {
		closeConn(conn)
		return nil, err
	}
	return tc, nil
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
	pool, err := systemCertPool()
	if err != nil {
		log.Debugf("system cert pool not available for proxy TLS: %v", err)
	}
	tlsConn := tls.Client(conn, &tls.Config{ServerName: serverName, RootCAs: pool})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		closeConn(conn)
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
		return nil, fmt.Errorf("write CONNECT %s: %w", target, ctxErr(ctx, err))
	}

	br := bufio.NewReader(conn)
	code, status, err := readConnectStatus(br)
	if err != nil {
		return nil, fmt.Errorf("read CONNECT %s response: %w", target, ctxErr(ctx, err))
	}
	if code < 200 || code > 299 {
		return nil, fmt.Errorf("proxy refused CONNECT %s: %s", target, status)
	}

	// The deadline hook already fired: the connection is unusable.
	if !stop() {
		return nil, ctx.Err()
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("clear proxy deadline: %w", err)
	}
	return &tunnelConn{Conn: conn, r: br, target: target}, nil
}

// readConnectStatus reads the status line and the header block of a CONNECT
// response and leaves everything after it in br. The framing headers are not
// interpreted: a 2xx response starts the tunnel and a client ignores any
// Content-Length or Transfer-Encoding on it (RFC 9110 section 9.3.6), so a
// general response parser, which validates them, would reject a proxy that
// sends them.
func readConnectStatus(br *bufio.Reader) (int, string, error) {
	tp := textproto.NewReader(br)
	line, err := tp.ReadLine()
	if err != nil {
		return 0, "", err
	}
	proto, status, ok := strings.Cut(line, " ")
	if !ok || !strings.HasPrefix(proto, "HTTP/") {
		return 0, "", fmt.Errorf("malformed status line %q", line)
	}
	status = strings.TrimSpace(status)
	codeText, _, _ := strings.Cut(status, " ")
	code, err := strconv.Atoi(codeText)
	if err != nil || len(codeText) != 3 {
		return 0, "", fmt.Errorf("malformed status code in %q", line)
	}
	if _, err := tp.ReadMIMEHeader(); err != nil {
		return 0, "", fmt.Errorf("read headers: %w", err)
	}
	return code, status, nil
}

// handshakeDeadline is the earlier of the context deadline and the handshake
// timeout.
func handshakeDeadline(ctx context.Context) time.Time {
	deadline := time.Now().Add(handshakeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		return d
	}
	return deadline
}

// ctxErr reports the context error when the context is what ended the
// exchange. The connection deadline can fire an instant before the context
// timer, so a passed context deadline counts too.
func ctxErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if d, ok := ctx.Deadline(); ok && !time.Now().Before(d) {
		return context.DeadlineExceeded
	}
	return err
}

func closeConn(conn net.Conn) {
	if err := conn.Close(); err != nil {
		log.Debugf("failed to close proxy connection: %v", err)
	}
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
