package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/proxy/internal/ratelimit"
)

func TestUnknownHostCountsAsRateLimitMiss(t *testing.T) {
	limiter, err := ratelimit.New(ratelimit.Config{
		Mode:          ratelimit.ModeEnforce,
		MissLimit:     2,
		MissWindow:    time.Minute,
		BlockDuration: time.Minute,
		MaxSources:    16,
	})
	require.NoError(t, err)

	rp := NewReverseProxy(nopOKTransport{}, "auto", nil, nil)
	handler := limiter.Middleware(rp, ratelimit.HTTPOptions{
		ClientIP: func(*http.Request) netip.Addr { return netip.MustParseAddr("198.51.100.7") },
	})

	for i := range 2 {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://unknown.example.com/", nil))
		require.Equal(t, http.StatusNotFound, rec.Code, "request %d for an unknown host must get the not-found page", i+1)
	}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://another.example.com/", nil))
	assert.Equal(t, http.StatusTooManyRequests, rec.Code, "unknown host lookups must count toward the source's miss limit")
}

func TestPathMissOnKnownHostIsNotARateLimitMiss(t *testing.T) {
	// A served host without a matching path is an ordinary 404, not a probe
	// for hostnames, so it must not count toward blocking the source.
	limiter, err := ratelimit.New(ratelimit.Config{
		Mode:          ratelimit.ModeEnforce,
		MissLimit:     2,
		MissWindow:    time.Minute,
		BlockDuration: time.Minute,
		MaxSources:    16,
	})
	require.NoError(t, err)

	rp := NewReverseProxy(nopOKTransport{}, "auto", nil, nil)
	rp.AddMapping(Mapping{
		ID:        "svc-1",
		AccountID: "acct-1",
		Host:      "known.example.com",
		Paths: map[string]*PathTarget{
			"/api": {URL: &url.URL{Scheme: "http", Host: "127.0.0.1:8080"}},
		},
	})
	handler := limiter.Middleware(rp, ratelimit.HTTPOptions{
		ClientIP: func(*http.Request) netip.Addr { return netip.MustParseAddr("198.51.100.7") },
	})

	for i := range 3 {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://known.example.com/other", nil))
		require.Equal(t, http.StatusNotFound, rec.Code, "path miss %d on a known host must get the not-found page", i+1)
	}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://known.example.com/api", nil))
	assert.Equal(t, http.StatusOK, rec.Code, "path misses on a known host must not block the source")
}
