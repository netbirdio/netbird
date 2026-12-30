package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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
	require.NoError(t, mw.AddDomain("example.com", DomainSettings{Schemes: []Scheme{newHeaderScheme(t, "X-API-Key", "secret-key")}, SessionPublicKey: kp.PublicKey, SessionExpiration: time.Hour, AccountID: "acc1", ServiceID: "svc1"}))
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
	require.NoError(t, mw.AddDomain("example.com", DomainSettings{Schemes: []Scheme{pin}, SessionPublicKey: kp.PublicKey, SessionExpiration: time.Hour, AccountID: "acc1", ServiceID: "svc1"}))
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
	require.NoError(t, mw.AddDomain("example.com", DomainSettings{SessionPublicKey: kp.PublicKey, SessionExpiration: time.Hour, AccountID: "acc1", ServiceID: "svc1", IPRestrictions: filter}))
	handler := missLimitedHandler(t, mw, 2)

	for range 2 {
		require.Equal(t, http.StatusForbidden, serveRecorded(handler, httptest.NewRequest(http.MethodGet, "http://example.com/", nil)).Code)
	}
	assert.Equal(t, http.StatusTooManyRequests, serveRecorded(handler, httptest.NewRequest(http.MethodGet, "http://example.com/", nil)).Code,
		"requests refused by IP restrictions must count toward the miss limit")
}

func TestSharedCredentialBudgetIsNotTheSourcesMiss(t *testing.T) {
	// An attacker drains a service's shared credential budget. A victim at
	// another address then gets 429 from that budget; those refusals are not
	// its doing and must not block it across the instance.
	limits := DefaultCredentialLimits()
	limits.CheckBurst = 1
	limits.CheckInterval = time.Hour

	headerRequest := func(remote string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		req.RemoteAddr = remote
		req.Header.Set("X-API-Key", "guess")
		return req
	}
	pinRequest := func(remote string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://example.com/", strings.NewReader(url.Values{pinFormId: {"0000"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = remote
		return req
	}
	tests := []struct {
		name    string
		mw      *Middleware
		scheme  Scheme
		request func(string) *http.Request
	}{
		{
			name:    "header",
			mw:      NewMiddleware(log.StandardLogger(), nil, nil, WithHeaderLimits(limits)),
			scheme:  newHeaderScheme(t, "X-API-Key", "secret-key"),
			request: headerRequest,
		},
		{
			name:    "form",
			mw:      NewMiddleware(log.StandardLogger(), nil, nil, WithCredentialLimits(limits)),
			scheme:  &stubScheme{method: auth.MethodPIN, promptID: "pin"},
			request: pinRequest,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kp := generateTestKeyPair(t)
			require.NoError(t, tc.mw.AddDomain("example.com", DomainSettings{Schemes: []Scheme{tc.scheme}, SessionPublicKey: kp.PublicKey, SessionExpiration: time.Hour, AccountID: "acc1", ServiceID: "svc1"}))
			handler := missLimitedHandler(t, tc.mw, 3)

			const attacker, victim = "198.51.100.1:4000", "203.0.113.50:4000"
			require.Equal(t, http.StatusUnauthorized, serveRecorded(handler, tc.request(attacker)).Code,
				"the attacker's guess must spend the service budget")
			for i := range 3 {
				require.Equal(t, http.StatusTooManyRequests, serveRecorded(handler, tc.request(victim)).Code,
					"victim attempt %d must hit the drained service budget", i+1)
			}

			req := httptest.NewRequest(http.MethodGet, "http://other.example.com/", nil)
			req.RemoteAddr = victim
			assert.NotEqual(t, http.StatusTooManyRequests, serveRecorded(handler, req).Code,
				"refusals from the shared service budget must not block the victim instance-wide")
		})
	}
}

// An engine outage says nothing about the client, so it must not count towards
// blocking the source on every service.
func TestAppSecUnavailableDoesNotCountAsRateLimitMiss(t *testing.T) {
	mw := NewMiddleware(log.StandardLogger(), nil, nil)
	require.NoError(t, mw.AddDomain("example.com", DomainSettings{AccountID: "acc1", ServiceID: "svc1", AppSecMode: restrict.AppSecEnforce}))
	require.NoError(t, mw.AddDomain("other.example.com", DomainSettings{AccountID: "acc1", ServiceID: "svc2"}))
	handler := missLimitedHandler(t, mw, 2)

	for range 5 {
		rec := serveRecorded(handler, httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
		assert.Equal(t, http.StatusForbidden, rec.Code, "an uninspected request must still be refused")
	}

	rec := serveRecorded(handler, httptest.NewRequest(http.MethodGet, "http://other.example.com/", nil))
	assert.Equal(t, http.StatusOK, rec.Code, "the source must not be blocked")
}
