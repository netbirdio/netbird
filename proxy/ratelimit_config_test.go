package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/proxy/internal/auth"
	nbproxy "github.com/netbirdio/netbird/proxy/internal/proxy"
	"github.com/netbirdio/netbird/proxy/internal/ratelimit"
	"github.com/netbirdio/netbird/proxy/internal/types"
	"github.com/netbirdio/netbird/trustedproxy"
)

func TestCredentialRateLimitsDefaults(t *testing.T) {
	var limits CredentialRateLimits

	form, err := limits.formLimits()
	require.NoError(t, err)
	assert.Equal(t, auth.DefaultCredentialLimits(), form, "zero config must keep the form defaults")

	header, err := limits.headerLimits()
	require.NoError(t, err)
	assert.Equal(t, auth.DefaultHeaderLimits(), header, "zero config must keep the header defaults")
}

func TestCredentialRateLimitsOverrides(t *testing.T) {
	limits := CredentialRateLimits{
		FailureLimit:        3,
		FailureWindow:       10 * time.Minute,
		BlockDuration:       time.Hour,
		FormCheckInterval:   2 * time.Second,
		FormCheckBurst:      2,
		HeaderCheckInterval: 250 * time.Millisecond,
		HeaderCheckBurst:    20,
	}
	want := auth.CredentialLimits{
		FailureLimit:  3,
		FailureWindow: 10 * time.Minute,
		BlockDuration: time.Hour,
	}

	form, err := limits.formLimits()
	require.NoError(t, err)
	wantForm := want
	wantForm.CheckInterval, wantForm.CheckBurst = 2*time.Second, 2
	assert.Equal(t, wantForm, form, "form limits must take the shared and form overrides")

	header, err := limits.headerLimits()
	require.NoError(t, err)
	wantHeader := want
	wantHeader.CheckInterval, wantHeader.CheckBurst = 250*time.Millisecond, 20
	assert.Equal(t, wantHeader, header, "header limits must take the shared and header overrides")
}

func TestCredentialRateLimitsPartialOverride(t *testing.T) {
	form, err := CredentialRateLimits{FormCheckBurst: 2}.formLimits()
	require.NoError(t, err)
	want := auth.DefaultCredentialLimits()
	want.CheckBurst = 2
	assert.Equal(t, want, form, "unset fields must keep their defaults")

	header, err := CredentialRateLimits{FormCheckBurst: 2}.headerLimits()
	require.NoError(t, err)
	assert.Equal(t, auth.DefaultHeaderLimits(), header, "the form burst must not leak into headers")
}

func TestCredentialRateLimitsRejectsNegative(t *testing.T) {
	tests := map[string]CredentialRateLimits{
		"failure limit":         {FailureLimit: -1},
		"failure window":        {FailureWindow: -time.Second},
		"block duration":        {BlockDuration: -time.Second},
		"form check interval":   {FormCheckInterval: -time.Second},
		"form check burst":      {FormCheckBurst: -1},
		"header check interval": {HeaderCheckInterval: -time.Second},
		"header check burst":    {HeaderCheckBurst: -1},
	}
	for name, limits := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := limits.authOptions()
			assert.Error(t, err, "a negative %s must be rejected", name)
		})
	}
}

func newRateLimitedHandler(t *testing.T, cfg SourceRateLimits) http.Handler {
	t.Helper()
	s := &Server{Logger: log.New(), SourceRateLimits: cfg}
	require.NoError(t, s.initRateLimiter())
	require.NotNil(t, s.limiter, "an enabled config must build a limiter")
	return s.rateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
}

func rateLimitedRequest(overlay bool) (*http.Request, *nbproxy.CapturedData) {
	cd := nbproxy.NewCapturedData("")
	cd.SetClientIP(netip.MustParseAddr("198.51.100.7"))
	ctx := nbproxy.WithCapturedData(context.Background(), cd)
	if overlay {
		ctx = types.WithOverlayOrigin(ctx)
	}
	return httptest.NewRequest(http.MethodGet, "http://example.com/", nil).WithContext(ctx), cd
}

func TestSourceRateLimitEnforceAnnotatesAccessLog(t *testing.T) {
	cfg := DefaultSourceRateLimits()
	cfg.Mode = ratelimit.ModeEnforce
	cfg.RequestRate = 0.001
	cfg.RequestBurst = 1
	handler := newRateLimitedHandler(t, cfg)

	req, _ := rateLimitedRequest(false)
	require.Equal(t, http.StatusOK, serveCode(handler, req))

	req, cd := rateLimitedRequest(false)
	assert.Equal(t, http.StatusTooManyRequests, serveCode(handler, req), "a request over the budget must be refused")
	assert.Equal(t, string(ratelimit.ReasonRequestRate), cd.GetMetadata()["rate_limit"], "the refusal reason must reach the access log")
	assert.Equal(t, nbproxy.OriginAuth, cd.GetOrigin(), "a refusal must be attributed to the proxy, not the backend")

	for range 3 {
		req, _ = rateLimitedRequest(true)
		assert.Equal(t, http.StatusOK, serveCode(handler, req), "overlay requests must bypass the limiter")
	}
}

func TestSourceRateLimitObserveOnlyAnnotates(t *testing.T) {
	cfg := DefaultSourceRateLimits()
	cfg.Mode = ratelimit.ModeObserve
	cfg.RequestRate = 0.001
	cfg.RequestBurst = 1
	handler := newRateLimitedHandler(t, cfg)

	req, _ := rateLimitedRequest(false)
	require.Equal(t, http.StatusOK, serveCode(handler, req))

	req, cd := rateLimitedRequest(false)
	assert.Equal(t, http.StatusOK, serveCode(handler, req), "observe mode must not refuse")
	assert.Equal(t, "observe", cd.GetMetadata()["rate_limit_mode"], "observe mode must mark the would-be refusal")
	assert.Equal(t, nbproxy.OriginBackend, cd.GetOrigin(), "an observed request is still answered by the backend")
}

func TestSourceRateLimitOffBuildsNothing(t *testing.T) {
	s := &Server{Logger: log.New()}
	require.NoError(t, s.initRateLimiter())
	assert.Nil(t, s.limiter, "the zero config must leave the limiter off")
}

func serveCode(handler http.Handler, req *http.Request) int {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec.Code
}

func TestRequestClientIPResolvesSkippedRequests(t *testing.T) {
	s := &Server{TrustedProxies: trustedproxy.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})}

	// Proxy asset requests skip the access log, so nothing has captured the
	// client address yet.
	r := httptest.NewRequest(http.MethodGet, "/__netbird__/style.css", nil)
	r.RemoteAddr = "10.0.0.1:4000"
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	assert.Equal(t, netip.MustParseAddr("203.0.113.7"), s.requestClientIP(r), "a request through a trusted proxy must be keyed by the forwarded client")

	r.RemoteAddr = "198.51.100.9:4000"
	assert.Equal(t, netip.MustParseAddr("198.51.100.9"), s.requestClientIP(r), "forwarding headers from an untrusted peer must be ignored")
}
