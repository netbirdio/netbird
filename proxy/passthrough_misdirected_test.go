package proxy

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/proxy/internal/auth"
	nbtcp "github.com/netbirdio/netbird/proxy/internal/tcp"
)

// TestReverseProxyFollowsMainRouterPassthroughRoutes builds the reverse proxy
// before the main router, as Start does, and checks that it sees the routes
// the router gains and loses later.
func TestReverseProxyFollowsMainRouterPassthroughRoutes(t *testing.T) {
	srv, _ := newTargetAccessRuntime(t)
	srv.mainRouter = nil
	srv.initReverseProxy()
	require.NoError(t, srv.auth.AddDomain("private.example.com", auth.DomainSettings{AccountID: "acct-1", ServiceID: "svc-private", Private: true}))
	handler := srv.auth.Protect(srv.proxy)

	status := func(host string) int {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = host
		req.TLS = &tls.ConnectionState{ServerName: "a.example.com"}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	assert.Equal(t, http.StatusNotFound, status("b.example.com"), "without a router no host is a passthrough host")

	srv.mainRouter = nbtcp.NewRouter(srv.Logger, nil, &net.TCPAddr{})
	srv.mainRouter.AddRoute("b.example.com", nbtcp.Route{Type: nbtcp.RouteTCP, ServiceID: "svc-tls"})
	assert.Equal(t, http.StatusMisdirectedRequest, status("B.example.com"), "a passthrough host must be retried on a new connection")
	assert.Equal(t, http.StatusNotFound, status("unknown.example.com"), "an unknown host must keep the 404")
	assert.Equal(t, http.StatusNotFound, status("private.example.com"), "a hidden private service must answer like an unknown host")

	srv.mainRouter.RemoveRoute("b.example.com", "svc-tls")
	assert.Equal(t, http.StatusNotFound, status("b.example.com"), "a removed passthrough host is unknown again")
}
