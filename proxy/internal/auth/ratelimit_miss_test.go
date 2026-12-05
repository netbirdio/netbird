package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/proxy/auth"
	"github.com/netbirdio/netbird/proxy/internal/ratelimit"
	"github.com/netbirdio/netbird/proxy/internal/restrict"
)

// missLimitedHandler wraps Protect in an instance limiter that blocks a
// source after limit misses, so a test can see which refusals count.
func missLimitedHandler(t *testing.T, mw *Middleware, limit int) http.Handler {
	t.Helper()
	limiter, err := ratelimit.New(ratelimit.Config{
		Mode:          ratelimit.ModeEnforce,
		MissLimit:     limit,
		MissWindow:    time.Minute,
		BlockDuration: 10 * time.Minute,
		MaxSources:    16,
	})
	require.NoError(t, err)
	return limiter.Middleware(mw.Protect(newPassthroughHandler()), ratelimit.HTTPOptions{
		ClientIP: mw.resolveClientIP,
	})
}

func serveRecorded(handler http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestHeaderAuthFailuresCountAsRateLimitMisses(t *testing.T) {
	mw := NewMiddleware(log.StandardLogger(), nil, nil)
	kp := generateTestKeyPair(t)
	require.NoError(t, mw.AddDomain("example.com", []Scheme{newHeaderScheme(t, "X-API-Key", "secret-key")},
		kp.PublicKey, time.Hour, "acc1", "svc1", nil, false, nil))
	handler := missLimitedHandler(t, mw, 2)

	for range 2 {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		req.Header.Set("X-API-Key", "guess")
		require.Equal(t, http.StatusUnauthorized, serveRecorded(handler, req).Code)
	}

	req := httptest.NewRequest(http.MethodGet, "http://other.example.com/", nil)
	assert.Equal(t, http.StatusTooManyRequests, serveRecorded(handler, req).Code,
		"failed header credentials must block the source across the instance")
}

func TestLoginPageIsNotARateLimitMiss(t *testing.T) {
	mw := NewMiddleware(log.StandardLogger(), nil, nil)
	kp := generateTestKeyPair(t)
	pin := &stubScheme{method: auth.MethodPIN, promptID: "pin"}
	require.NoError(t, mw.AddDomain("example.com", []Scheme{pin}, kp.PublicKey, time.Hour, "acc1", "svc1", nil, false, nil))
	handler := missLimitedHandler(t, mw, 1)

	for range 3 {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		assert.Equal(t, http.StatusUnauthorized, serveRecorded(handler, req).Code,
			"rendering the login page without a submitted credential must not count as a miss")
	}
}

func TestIPRestrictionCountsAsRateLimitMiss(t *testing.T) {
	mw := NewMiddleware(log.StandardLogger(), nil, nil)
	kp := generateTestKeyPair(t)
	filter := restrict.ParseFilter(restrict.FilterConfig{AllowedCIDRs: []string{"10.0.0.0/8"}})
	require.NoError(t, mw.AddDomain("example.com", nil, kp.PublicKey, time.Hour, "acc1", "svc1", filter, false, nil))
	handler := missLimitedHandler(t, mw, 2)

	for range 2 {
		require.Equal(t, http.StatusForbidden, serveRecorded(handler, httptest.NewRequest(http.MethodGet, "http://example.com/", nil)).Code)
	}
	assert.Equal(t, http.StatusTooManyRequests, serveRecorded(handler, httptest.NewRequest(http.MethodGet, "http://example.com/", nil)).Code,
		"requests refused by IP restrictions must count toward the miss limit")
}
