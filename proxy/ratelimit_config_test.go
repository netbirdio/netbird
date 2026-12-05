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
		BlockDuration:       time.Hour,
		FormCheckBurst:      2,
		HeaderCheckInterval: 250 * time.Millisecond,
	}

	form, err := limits.formLimits()
	require.NoError(t, err)
	assert.Equal(t, 3, form.FailureLimit, "the shared failure limit must apply to forms")
	assert.Equal(t, time.Hour, form.BlockDuration, "the shared block duration must apply to forms")
	assert.Equal(t, 2, form.CheckBurst, "the form burst override must apply")
	assert.Equal(t, auth.DefaultCredentialLimits().CheckInterval, form.CheckInterval, "unset form interval must keep its default")
	assert.Equal(t, auth.DefaultCredentialLimits().FailureWindow, form.FailureWindow, "unset failure window must keep its default")

	header, err := limits.headerLimits()
	require.NoError(t, err)
	assert.Equal(t, 3, header.FailureLimit, "the shared failure limit must apply to headers")
	assert.Equal(t, 250*time.Millisecond, header.CheckInterval, "the header interval override must apply")
	assert.Equal(t, auth.DefaultHeaderLimits().CheckBurst, header.CheckBurst, "the form burst must not leak into headers")
}

func TestCredentialRateLimitsRejectsNegative(t *testing.T) {
	_, err := CredentialRateLimits{FailureLimit: -1}.authOptions()
	assert.Error(t, err, "a negative failure limit must be rejected")

	_, err = CredentialRateLimits{HeaderCheckInterval: -time.Second}.authOptions()
	assert.Error(t, err, "a negative header interval must be rejected")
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
	cfg.RequestRate = 1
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
	cfg.RequestRate = 1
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
