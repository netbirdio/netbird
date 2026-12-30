package connectproxy

import (
	"bufio"
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeProxy accepts one CONNECT request per connection, records it, and
// answers with the configured status. On 200 it pipes the connection to
// upstream, after writing early (when set) right behind the response.
type fakeProxy struct {
	addr     string
	status   int
	early    string
	upstream string
	// extraHeader is written into the 200 response, e.g. a Content-Length.
	extraHeader string

	mu      sync.Mutex
	targets []string
	auths   []string
}

func startFakeProxy(t *testing.T, status int, upstream string) *fakeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	p := &fakeProxy{addr: ln.Addr().String(), status: status, upstream: upstream}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

func (p *fakeProxy) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	p.mu.Lock()
	p.targets = append(p.targets, req.Host)
	p.auths = append(p.auths, req.Header.Get("Proxy-Authorization"))
	p.mu.Unlock()

	if p.status != http.StatusOK {
		_, _ = fmt.Fprintf(c, "HTTP/1.1 %d %s\r\n\r\n", p.status, http.StatusText(p.status))
		return
	}
	up, err := net.Dial("tcp", p.upstream)
	if err != nil {
		return
	}
	defer up.Close()

	_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n"+p.extraHeader+"\r\n"+p.early)
	go func() { _, _ = io.Copy(up, br) }()
	_, _ = io.Copy(c, up)
}

func (p *fakeProxy) seen() (targets, auths []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.targets...), append([]string(nil), p.auths...)
}

func startEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

func plainDial(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}

func clearProxyEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{EnvProxyURL, "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(k, "")
	}
}

func TestDialContext_TunnelsThroughProxy(t *testing.T) {
	clearProxyEnv(t)
	echo := startEcho(t)
	proxy := startFakeProxy(t, http.StatusOK, echo)
	t.Setenv(EnvProxyURL, "http://"+proxy.addr)

	// The target is never resolved or dialed by the client: the proxy
	// connects to its upstream.
	const target = "management.example.test:443"
	conn, err := DialContext(context.Background(), plainDial, "tcp", target)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	buf := make([]byte, 4)
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(buf), "bytes must round-trip through the tunnel")

	targets, auths := proxy.seen()
	assert.Equal(t, []string{target}, targets, "proxy must be asked to connect to the target")
	assert.Equal(t, []string{""}, auths, "no credentials configured")
	assert.Equal(t, target, conn.RemoteAddr().String(), "remote address must be the tunnel target")
}

func TestDialContext_BasicAuth(t *testing.T) {
	clearProxyEnv(t)
	proxy := startFakeProxy(t, http.StatusOK, startEcho(t))
	t.Setenv(EnvProxyURL, "http://user:p%40ss@"+proxy.addr)

	conn, err := DialContext(context.Background(), plainDial, "tcp", "host.test:443")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	_, auths := proxy.seen()
	// base64("user:p@ss")
	assert.Equal(t, []string{"Basic dXNlcjpwQHNz"}, auths)
}

func TestDialContext_ProxyRefusal(t *testing.T) {
	clearProxyEnv(t)
	proxy := startFakeProxy(t, http.StatusForbidden, "")
	t.Setenv(EnvProxyURL, "http://"+proxy.addr)

	_, err := DialContext(context.Background(), plainDial, "tcp", "host.test:443")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "403", "error must carry the proxy status")
}

func TestDialContext_BytesAfterResponseAreKept(t *testing.T) {
	clearProxyEnv(t)
	proxy := startFakeProxy(t, http.StatusOK, startEcho(t))
	// Sent in the same segment as the CONNECT response, so it sits in the
	// reader's buffer when the tunnel is handed back.
	proxy.early = "early"
	t.Setenv(EnvProxyURL, "http://"+proxy.addr)

	conn, err := DialContext(context.Background(), plainDial, "tcp", "host.test:443")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	buf := make([]byte, 5)
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	assert.Equal(t, "early", string(buf))
}

func TestDialContext_NoProxyBypasses(t *testing.T) {
	clearProxyEnv(t)
	// A proxy that would refuse everything: bypass must not touch it. The
	// target is not loopback, which is never proxied whatever NO_PROXY says.
	proxy := startFakeProxy(t, http.StatusForbidden, "")
	t.Setenv(EnvProxyURL, "http://"+proxy.addr)
	t.Setenv("NO_PROXY", "host.test")

	var dialed []string
	dial := func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		c, s := net.Pipe()
		t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
		return c, nil
	}

	// The pipe has no peer reading, so a wrongly proxied dial would block in
	// the CONNECT write: bound it so a regression fails instead of hanging.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := DialContext(ctx, dial, "tcp", "host.test:443")
	require.NoError(t, err)

	assert.Equal(t, []string{"host.test:443"}, dialed, "excluded target must be dialed directly")
	targets, _ := proxy.seen()
	assert.Empty(t, targets, "excluded target must not reach the proxy")
}

func TestDialContext_NoProxyConfigured(t *testing.T) {
	clearProxyEnv(t)
	echo := startEcho(t)

	conn, err := DialContext(context.Background(), plainDial, "tcp", echo)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	assert.Equal(t, echo, conn.RemoteAddr().String())
}

func TestDialContext_FallsBackToHTTPSProxy(t *testing.T) {
	clearProxyEnv(t)
	proxy := startFakeProxy(t, http.StatusOK, startEcho(t))
	t.Setenv("HTTPS_PROXY", "http://"+proxy.addr)

	conn, err := DialContext(context.Background(), plainDial, "tcp", "host.test:443")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	targets, _ := proxy.seen()
	assert.Equal(t, []string{"host.test:443"}, targets)
}

func TestDialContext_NBProxyURLWins(t *testing.T) {
	clearProxyEnv(t)
	good := startFakeProxy(t, http.StatusOK, startEcho(t))
	bad := startFakeProxy(t, http.StatusForbidden, "")
	t.Setenv("HTTPS_PROXY", "http://"+bad.addr)
	t.Setenv(EnvProxyURL, "http://"+good.addr)

	conn, err := DialContext(context.Background(), plainDial, "tcp", "host.test:443")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	badTargets, _ := bad.seen()
	assert.Empty(t, badTargets, "HTTPS_PROXY must be ignored when NB_PROXY_URL is set")
}

func TestDialContext_UnsupportedScheme(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv(EnvProxyURL, "socks5://127.0.0.1:1080")

	_, err := DialContext(context.Background(), plainDial, "tcp", "host.test:443")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported proxy scheme")
}

func TestDialContext_ContextCancelDuringHandshake(t *testing.T) {
	clearProxyEnv(t)
	// A proxy that accepts the connection and never answers.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		t.Cleanup(func() { _ = c.Close() })
	}()
	t.Setenv(EnvProxyURL, "http://"+ln.Addr().String())

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := DialContext(ctx, plainDial, "tcp", "host.test:443")
		done <- err
	}()

	select {
	case err := <-done:
		require.Error(t, err)
		assert.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(5 * time.Second):
		t.Fatal("dial did not return after the context expired")
	}
}

func TestApplies(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		target  string
		applies bool
	}{
		{name: "unset", target: "relay.test:443", applies: false},
		{name: "nb proxy", env: map[string]string{EnvProxyURL: "http://p:3128"}, target: "relay.test:443", applies: true},
		{name: "https proxy", env: map[string]string{"HTTPS_PROXY": "http://p:3128"}, target: "relay.test:443", applies: true},
		{name: "http proxy only", env: map[string]string{"HTTP_PROXY": "http://p:3128"}, target: "relay.test:443", applies: true},
		{name: "lowercase http proxy only", env: map[string]string{"http_proxy": "http://p:3128"}, target: "relay.test:443", applies: true},
		{
			name:    "excluded by NO_PROXY",
			env:     map[string]string{EnvProxyURL: "http://p:3128", "NO_PROXY": "relay.test"},
			target:  "relay.test:443",
			applies: false,
		},
		{
			name:    "other host not excluded",
			env:     map[string]string{EnvProxyURL: "http://p:3128", "NO_PROXY": "relay.test"},
			target:  "mgmt.test:443",
			applies: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clearProxyEnv(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			assert.Equal(t, tc.applies, Applies(tc.target))
		})
	}
}

func TestProxyAddress(t *testing.T) {
	tests := map[string]string{
		"http://p":         "p:80",
		"http://p:3128":    "p:3128",
		"https://p":        "p:443",
		"http://[::1]:80":  "[::1]:80",
		"https://[::1]":    "[::1]:443",
		"http://u:pw@p:81": "p:81",
	}
	for in, want := range tests {
		u, err := url.Parse(in)
		require.NoError(t, err)
		got, err := proxyAddress(u)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
}

func TestDialContext_HTTPSProxy(t *testing.T) {
	clearProxyEnv(t)
	echo := startEcho(t)

	// A TLS listener in front of the fake proxy logic.
	var seen sync.Mutex
	var gotTarget string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "connect only", http.StatusMethodNotAllowed)
			return
		}
		seen.Lock()
		gotTarget = r.Host
		seen.Unlock()

		up, err := net.Dial("tcp", echo)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer up.Close()
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		w.WriteHeader(http.StatusOK)
		conn, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = brw.Flush()
		// Read through the hijacked buffer: it can already hold the first
		// bytes the client sent behind the CONNECT response.
		go func() { _, _ = io.Copy(up, brw) }()
		_, _ = io.Copy(conn, up)
	}))
	// HTTP/1.1 only: CONNECT hijacking does not work over h2.
	srv.EnableHTTP2 = false
	srv.StartTLS()
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	orig := systemCertPool
	systemCertPool = func() (*x509.CertPool, error) { return pool, nil }
	t.Cleanup(func() { systemCertPool = orig })

	// httptest serves a certificate valid for 127.0.0.1.
	t.Setenv(EnvProxyURL, srv.URL)

	conn, err := DialContext(context.Background(), plainDial, "tcp", "host.test:443")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	_, err = conn.Write([]byte("tls"))
	require.NoError(t, err)
	buf := make([]byte, 3)
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	assert.Equal(t, "tls", string(buf))

	seen.Lock()
	defer seen.Unlock()
	assert.Equal(t, "host.test:443", gotTarget)
}

func TestDialContext_HTTPSProxyUntrustedCert(t *testing.T) {
	clearProxyEnv(t)
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)

	orig := systemCertPool
	systemCertPool = func() (*x509.CertPool, error) { return x509.NewCertPool(), nil }
	t.Cleanup(func() { systemCertPool = orig })
	t.Setenv(EnvProxyURL, srv.URL)

	_, err := DialContext(context.Background(), plainDial, "tcp", "host.test:443")
	require.Error(t, err, "proxy with an untrusted certificate must be refused")
	assert.Contains(t, err.Error(), "TLS handshake with proxy")
}

func TestProxyForAnnouncesOnce(t *testing.T) {
	clearProxyEnv(t)
	announce = sync.Once{}
	t.Cleanup(func() { announce = sync.Once{} })

	hook := logtest.NewGlobal()
	t.Cleanup(hook.Reset)

	t.Setenv("HTTPS_PROXY", "http://user:s3cret@proxy.test:3128")
	for _, target := range []string{"a.test:443", "b.test:443"} {
		_, err := ProxyFor(target)
		require.NoError(t, err)
	}

	var infos []string
	for _, e := range hook.AllEntries() {
		if e.Level == logrus.InfoLevel {
			infos = append(infos, e.Message)
		}
	}
	require.Len(t, infos, 1, "the proxy is announced once, not per dial")
	assert.Contains(t, infos[0], "proxy.test:3128")
	// Windows treats https_proxy and HTTPS_PROXY as one variable.
	assert.Contains(t, strings.ToLower(infos[0]), "https_proxy", "the line names the variable the proxy came from")
	assert.NotContains(t, infos[0], "s3cret", "credentials must never be logged")
	assert.NotContains(t, infos[0], "user", "credentials must never be logged")
}

func TestDialContext_NetworkFamilyReachesProxyHop(t *testing.T) {
	clearProxyEnv(t)
	proxy := startFakeProxy(t, http.StatusOK, startEcho(t))
	t.Setenv(EnvProxyURL, "http://"+proxy.addr)

	var networks []string
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		networks = append(networks, network)
		return plainDial(ctx, network, addr)
	}

	for _, network := range []string{"tcp", "tcp4", "tcp6"} {
		networks = nil
		conn, err := DialContext(context.Background(), dial, network, "host.test:443")
		if network == "tcp6" {
			// The fake proxy listens on IPv4 only: the request must still
			// reach the first hop as tcp6 rather than being rewritten.
			require.Error(t, err)
		} else {
			require.NoError(t, err, network)
			t.Cleanup(func() { _ = conn.Close() })
		}
		assert.Equal(t, []string{network}, networks, "first hop must use the requested network")
	}
}

func TestDialContext_NonTCPNetworkRefused(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv(EnvProxyURL, "http://proxy.test:3128")

	dialed := false
	dial := func(context.Context, string, string) (net.Conn, error) {
		dialed = true
		return nil, net.ErrClosed
	}

	_, err := DialContext(context.Background(), dial, "udp", "host.test:443")
	require.Error(t, err, "a proxy cannot carry UDP")
	assert.Contains(t, err.Error(), "udp")
	assert.False(t, dialed, "nothing may be dialed for a network the proxy cannot carry")
}

func TestProxyFor_MalformedSettingIsRefused(t *testing.T) {
	clearProxyEnv(t)
	// An invalid escape in the password: x/net drops such a URL and would
	// select the direct path.
	t.Setenv(EnvProxyURL, "http://user:p%zz@proxy.test:3128")

	u, err := ProxyFor("host.test:443")
	require.Error(t, err, "a malformed proxy setting must not fall back to a direct dial")
	assert.Nil(t, u)
	assert.True(t, Applies("host.test:443"), "an unusable setting counts as applying")
	assert.NotContains(t, err.Error(), "p%zz", "credentials must not appear in the error")
	assert.NotContains(t, err.Error(), "user", "credentials must not appear in the error")
	assert.Contains(t, err.Error(), EnvProxyURL, "the error names the offending variable")

	dialed := false
	dial := func(context.Context, string, string) (net.Conn, error) {
		dialed = true
		return nil, net.ErrClosed
	}
	_, err = DialContext(context.Background(), dial, "tcp", "host.test:443")
	require.Error(t, err)
	assert.False(t, dialed, "nothing may be dialed with a malformed proxy setting")
}

func TestProxyFor_LowercaseVariableWins(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("environment variable names are case-insensitive on windows")
	}
	clearProxyEnv(t)
	t.Setenv("https_proxy", "http://lower.test:3128")
	t.Setenv("HTTPS_PROXY", "http://upper.test:3128")

	u, err := ProxyFor("host.test:443")
	require.NoError(t, err)
	require.NotNil(t, u)
	assert.Equal(t, "lower.test:3128", u.Host, "x/net reads the lowercase variable first")
	assert.Equal(t, "https_proxy", proxySource(), "the logged source must be the variable that was used")

	clearProxyEnv(t)
	t.Setenv("http_proxy", "http://lower.test:3128")
	t.Setenv("HTTP_PROXY", "http://upper.test:3128")
	assert.Equal(t, "http_proxy", proxySource())
}

func TestDialContext_SuccessResponseBodyIsIgnored(t *testing.T) {
	clearProxyEnv(t)
	proxy := startFakeProxy(t, http.StatusOK, startEcho(t))
	// RFC 9110 section 9.3.6: a client ignores Content-Length on a 2xx CONNECT
	// response, so these five bytes belong to the tunnel.
	proxy.extraHeader = "Content-Length: 5\r\n"
	proxy.early = "early"
	t.Setenv(EnvProxyURL, "http://"+proxy.addr)

	conn, err := DialContext(context.Background(), plainDial, "tcp", "host.test:443")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	buf := make([]byte, 5)
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	assert.Equal(t, "early", string(buf), "tunnel bytes must not be consumed as a response body")
}

// A conforming proxy sends no framing headers on a 2xx CONNECT response, but
// a client ignores them when it does (RFC 9110 section 9.3.6), even malformed
// ones that a general HTTP response parser rejects.
func TestDialContext_SuccessWithMalformedFramingHeaders(t *testing.T) {
	for name, header := range map[string]string{
		"unsupported transfer encoding": "Transfer-Encoding: gzip\r\n",
		"malformed content length":      "Content-Length: abc\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			clearProxyEnv(t)
			proxy := startFakeProxy(t, http.StatusOK, startEcho(t))
			proxy.extraHeader = header
			proxy.early = "early"
			t.Setenv(EnvProxyURL, "http://"+proxy.addr)

			conn, err := DialContext(context.Background(), plainDial, "tcp", "host.test:443")
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })

			buf := make([]byte, 5)
			_, err = io.ReadFull(conn, buf)
			require.NoError(t, err)
			assert.Equal(t, "early", string(buf), "bytes after the headers belong to the tunnel")
		})
	}
}

// http.Transport hands DialContext a context without the request's deadline,
// so a proxy that never answers CONNECT must be cut off by the handshake
// timeout of the dialer itself.
func TestDialContext_HandshakeTimesOutWithoutContextDeadline(t *testing.T) {
	clearProxyEnv(t)
	prev := handshakeTimeout
	handshakeTimeout = 200 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = prev })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		t.Cleanup(func() { _ = c.Close() })
	}()
	t.Setenv(EnvProxyURL, "http://"+ln.Addr().String())

	done := make(chan error, 1)
	go func() {
		_, err := DialContext(context.Background(), plainDial, "tcp", "host.test:443")
		done <- err
	}()

	select {
	case err := <-done:
		require.Error(t, err)
		var netErr net.Error
		require.ErrorAs(t, err, &netErr, "the timeout surfaces as a network error")
		assert.True(t, netErr.Timeout(), "the error is a timeout")
	case <-time.After(5 * time.Second):
		t.Fatal("dial did not return although the proxy never answered")
	}
}

func TestValidProxySetting(t *testing.T) {
	valid := []string{
		"",
		"http://proxy.test:3128",
		"https://user:pw@proxy.test",
		"proxy.test:3128",
		"proxy.test",
		"[::1]:3128",
	}
	for _, v := range valid {
		assert.True(t, validProxySetting(v), "should accept %q", v)
	}

	invalid := []string{
		"http://",
		"http://:",
		"://",
		"/",
		"http:///x",
		"http://user:p%zz@proxy.test:3128",
		"user:p%zz@proxy.test",
	}
	for _, v := range invalid {
		assert.False(t, validProxySetting(v), "should reject %q", v)
	}
}
