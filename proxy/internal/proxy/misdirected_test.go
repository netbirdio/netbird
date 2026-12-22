package proxy

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/proxy/internal/ratelimit"
	"github.com/netbirdio/netbird/proxy/internal/types"
)

// passthroughFor returns a lookup that knows a single passthrough host.
func passthroughFor(want string) func(string) bool {
	return func(host string) bool { return strings.EqualFold(host, want) }
}

func TestUnmappedHostOnTLSConnection(t *testing.T) {
	const passthroughHost = "b.example.com"
	openedFor := func(serverName string) *tls.ConnectionState {
		return &tls.ConnectionState{ServerName: serverName}
	}

	tests := []struct {
		name            string
		tls             *tls.ConnectionState
		host            string
		noLookup        bool
		overlay         bool
		wantMisdirected bool
	}{
		{name: "passthrough host on another host's connection", tls: openedFor("a.example.com"), host: "b.example.com", wantMisdirected: true},
		{name: "passthrough host with port", tls: openedFor("a.example.com"), host: "b.example.com:443", wantMisdirected: true},
		{name: "passthrough host with trailing dot and port", tls: openedFor("a.example.com"), host: "b.example.com.:443", wantMisdirected: true},

		// These must answer like a hidden private service, which gets a 404.
		{name: "unknown host on another host's connection", tls: openedFor("a.example.com"), host: "c.example.com"},
		{name: "no lookup configured", tls: openedFor("a.example.com"), host: "b.example.com", noLookup: true},

		// A private per-account listener has no passthrough routes, so a new
		// connection would end in the same 404.
		{name: "passthrough host on a private listener", tls: openedFor("a.example.com"), host: "b.example.com", overlay: true},

		{name: "connection opened for the same host", tls: openedFor("b.example.com"), host: "b.example.com"},
		{name: "same host in another case", tls: openedFor("b.example.com"), host: "B.Example.COM"},
		{name: "same host with port", tls: openedFor("b.example.com"), host: "b.example.com:443"},
		{name: "same host with trailing dot", tls: openedFor("b.example.com"), host: "b.example.com."},
		{name: "server name with trailing dot", tls: openedFor("b.example.com."), host: "b.example.com"},
		{name: "no server name", tls: openedFor(""), host: "b.example.com"},
		{name: "no TLS", host: "b.example.com"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// A limit of one miss makes the next request reveal whether the
			// first one was counted.
			limiter, err := ratelimit.New(ratelimit.Config{
				Mode:          ratelimit.ModeEnforce,
				MissLimit:     1,
				MissWindow:    time.Minute,
				BlockDuration: time.Minute,
				MaxSources:    16,
			})
			require.NoError(t, err)

			var opts []Option
			if !tt.noLookup {
				opts = append(opts, WithPassthroughLookup(passthroughFor(passthroughHost)))
			}
			rp := NewReverseProxy(nopOKTransport{}, "auto", nil, nil, opts...)
			handler := limiter.Middleware(rp, ratelimit.HTTPOptions{
				ClientIP: func(*http.Request) netip.Addr { return netip.MustParseAddr("198.51.100.7") },
			})
			serve := func() *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodGet, "/", nil)
				req.Host = tt.host
				req.TLS = tt.tls
				if tt.overlay {
					req = req.WithContext(types.WithOverlayOrigin(req.Context()))
				}
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				return rec
			}

			first, second := serve(), serve()
			if tt.wantMisdirected {
				assert.Equal(t, http.StatusMisdirectedRequest, first.Code, "a passthrough host must be retried on a new connection")
				assert.Contains(t, first.Body.String(), MisdirectedRequestTitle, "error page title")
				assert.Equal(t, http.StatusMisdirectedRequest, second.Code, "a passthrough host must not count as an unknown-host miss")
				return
			}
			assert.Equal(t, http.StatusNotFound, first.Code, "status for a host without a mapping")
			assert.Contains(t, first.Body.String(), ServiceNotFoundTitle, "error page title")
			assert.Equal(t, http.StatusTooManyRequests, second.Code, "an unknown host must count as a miss")
		})
	}
}

// TestReusedHTTP2Connection sends requests for sibling hosts over a real
// HTTP/2 connection whose handshake named another host, as a browser does when
// a wildcard certificate covers them all.
func TestReusedHTTP2Connection(t *testing.T) {
	// The mapped sibling also has a passthrough route: the mapping must win.
	lookup := func(host string) bool {
		return host == "passthrough.example.com" || host == "mapped.example.com"
	}
	rp := NewReverseProxy(nopOKTransport{}, "auto", nil, nil, WithPassthroughLookup(lookup))
	for _, host := range []string{"a.example.com", "mapped.example.com"} {
		rp.AddMapping(Mapping{
			ID:        "svc-1",
			AccountID: "acct-1",
			Host:      host,
			Paths: map[string]*PathTarget{
				"/": {URL: &url.URL{Scheme: "http", Host: "127.0.0.1:8080"}},
			},
		})
	}

	server := httptest.NewUnstartedServer(rp)
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)

	client := server.Client()
	client.Transport.(*http.Transport).TLSClientConfig.ServerName = "a.example.com"

	tests := []struct {
		name       string
		host       string
		wantStatus int
	}{
		{"host the connection was opened for", "a.example.com", http.StatusOK},
		{"sibling with a mapping", "mapped.example.com", http.StatusOK},
		{"passthrough sibling", "passthrough.example.com", http.StatusMisdirectedRequest},
		{"unknown sibling", "unknown.example.com", http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
			require.NoError(t, err)
			req.Host = tt.host

			resp, err := client.Do(req)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())

			assert.Equal(t, 2, resp.ProtoMajor, "the request must use HTTP/2")
			assert.Equal(t, tt.wantStatus, resp.StatusCode, "status for host %s", tt.host)
		})
	}
}
