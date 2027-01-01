package auth

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/proxy/internal/types"
)

// headerLimiterHandler serves one header-protected service whose limiter
// clock is frozen, so a test can step through blocks and refills explicitly.
func headerLimiterHandler(t *testing.T, opts ...MiddlewareOption) (*Middleware, http.Handler, *time.Time) {
	t.Helper()
	mw := NewMiddleware(log.StandardLogger(), nil, nil, opts...)
	now := time.Now()
	mw.headers.now = func() time.Time { return now }
	kp := generateTestKeyPair(t)
	hdr := newHeaderScheme(t, "X-API-Key", "secret-key")
	require.NoError(t, mw.AddDomain("example.com", DomainSettings{Schemes: []Scheme{hdr}, SessionPublicKey: kp.PublicKey, SessionExpiration: time.Hour, AccountID: "acc1", ServiceID: "svc1"}))
	handler := mw.Protect(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	return mw, handler, &now
}

func headerRequest(t *testing.T, handler http.Handler, remoteAddr, value string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.RemoteAddr = remoteAddr
	req.Header.Set("X-API-Key", value)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestHeaderAuthBlocksRepeatedFailures(t *testing.T) {
	_, handler, now := headerLimiterHandler(t)
	const attacker = "198.51.100.7:4000"

	for i := range credentialFailureLimit {
		rec := headerRequest(t, handler, attacker, "guess")
		require.Equal(t, http.StatusUnauthorized, rec.Code, "guess %d must reach verification and be rejected", i+1)
	}

	rec := headerRequest(t, handler, attacker, "another-guess")
	assert.Equal(t, http.StatusTooManyRequests, rec.Code, "a blocked source must not reach verification")
	assert.Equal(t, "900", rec.Header().Get("Retry-After"), "the block lasts fifteen minutes")
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"), "429 responses must not be cached")

	rec = headerRequest(t, handler, attacker, "secret-key")
	assert.Equal(t, http.StatusTooManyRequests, rec.Code, "a correct but unseen value must also wait for the block")

	*now = now.Add(credentialBlockDuration)
	rec = headerRequest(t, handler, attacker, "secret-key")
	assert.Equal(t, http.StatusOK, rec.Code, "the source must recover when the block expires")
}

func TestHeaderAuthVerifiedValueBypassesLimiter(t *testing.T) {
	_, handler, _ := headerLimiterHandler(t)
	const client = "203.0.113.10:5000"

	rec := headerRequest(t, handler, client, "secret-key")
	require.Equal(t, http.StatusOK, rec.Code, "the first request verifies and caches the value")

	// Block the client's own source, then exhaust the service budget from many
	// sources, so any request that reached the limiter would be refused. The
	// client guesses first: once the budget is empty they would be throttled
	// instead of counted as failures.
	for i := range credentialFailureLimit {
		rec = headerRequest(t, handler, client, "guess")
		require.Equal(t, http.StatusUnauthorized, rec.Code, "client guess %d must reach verification", i+1)
	}
	rec = headerRequest(t, handler, client, "guess")
	require.Equal(t, http.StatusTooManyRequests, rec.Code, "the client's source must be blocked")
	for i := range headerCheckBurst {
		headerRequest(t, handler, "198.51.100."+strconv.Itoa(i+1)+":4000", "guess")
	}
	rec = headerRequest(t, handler, "192.0.2.200:4000", "guess")
	require.Equal(t, http.StatusTooManyRequests, rec.Code, "the service budget must be exhausted for unseen values")

	for range 20 {
		rec = headerRequest(t, handler, client, "secret-key")
		require.Equal(t, http.StatusOK, rec.Code, "a cached credential must never be throttled")
	}
}

func TestHeaderAuthServiceBudget(t *testing.T) {
	_, handler, now := headerLimiterHandler(t)

	for i := range headerCheckBurst {
		rec := headerRequest(t, handler, "198.51.100."+strconv.Itoa(i+1)+":4000", "guess")
		require.Equal(t, http.StatusUnauthorized, rec.Code, "checks within the burst must reach verification")
	}
	rec := headerRequest(t, handler, "198.51.100.200:4000", "guess")
	assert.Equal(t, http.StatusTooManyRequests, rec.Code, "rotating source addresses must not bypass the service budget")
	assert.Equal(t, "1", rec.Header().Get("Retry-After"), "the header budget refills one check per second")

	*now = now.Add(headerCheckInterval)
	rec = headerRequest(t, handler, "198.51.100.201:4000", "secret-key")
	assert.Equal(t, http.StatusOK, rec.Code, "a refilled budget must admit the next check")
}

func TestHeaderAuthGroupsIPv6ByPrefix(t *testing.T) {
	_, handler, _ := headerLimiterHandler(t)

	for i := range credentialFailureLimit {
		addr := "[2001:db8:1:2::" + strconv.Itoa(i+1) + "]:4000"
		rec := headerRequest(t, handler, addr, "guess")
		require.Equal(t, http.StatusUnauthorized, rec.Code, "guess %d must be rejected", i+1)
	}

	rec := headerRequest(t, handler, "[2001:db8:1:2:ffff::1]:4000", "secret-key")
	assert.Equal(t, http.StatusTooManyRequests, rec.Code, "addresses in one /64 must share a failure history")

	rec = headerRequest(t, handler, "[2001:db8:1:3::1]:4000", "secret-key")
	assert.Equal(t, http.StatusOK, rec.Code, "a different /64 must keep its own budget")
}

func TestHeaderAuthCustomLimits(t *testing.T) {
	limits := DefaultHeaderLimits()
	limits.FailureLimit = 2
	limits.BlockDuration = time.Minute
	_, handler, _ := headerLimiterHandler(t, WithHeaderLimits(limits))
	const attacker = "198.51.100.7:4000"

	for range limits.FailureLimit {
		require.Equal(t, http.StatusUnauthorized, headerRequest(t, handler, attacker, "guess").Code)
	}
	rec := headerRequest(t, handler, attacker, "guess")
	assert.Equal(t, http.StatusTooManyRequests, rec.Code, "the configured failure limit must apply")
	assert.Equal(t, "60", rec.Header().Get("Retry-After"), "the configured block duration must apply")
}

func TestCredentialLimitsValidate(t *testing.T) {
	require.NoError(t, DefaultCredentialLimits().Validate(), "defaults must be valid")
	require.NoError(t, DefaultHeaderLimits().Validate(), "header defaults must be valid")

	mutations := map[string]func(*CredentialLimits){
		"failure limit":  func(c *CredentialLimits) { c.FailureLimit = 0 },
		"failure window": func(c *CredentialLimits) { c.FailureWindow = 0 },
		"block duration": func(c *CredentialLimits) { c.BlockDuration = -time.Second },
		"check interval": func(c *CredentialLimits) { c.CheckInterval = 0 },
		"check burst":    func(c *CredentialLimits) { c.CheckBurst = 0 },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			limits := DefaultCredentialLimits()
			mutate(&limits)
			assert.Error(t, limits.Validate(), "a non-positive %s must be rejected", name)
		})
	}
}

func TestHeaderAuthColdCacheBurst(t *testing.T) {
	// After a restart or a mapping update the verified-value cache is empty.
	// A client fleet presenting the same valid value at once must not drain
	// the service budget: one verification serves the whole burst.
	_, handler, _ := headerLimiterHandler(t)
	const clients = 5 * headerCheckBurst

	start := make(chan struct{})
	codes := make([]int, clients)
	var wg sync.WaitGroup
	for i := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			codes[i] = headerRequest(t, handler, "203.0.113."+strconv.Itoa(i+1)+":4000", "secret-key").Code
		}()
	}
	close(start)
	wg.Wait()

	for i, code := range codes {
		assert.Equal(t, http.StatusOK, code, "client %d presented a valid value during a cold-cache burst", i+1)
	}

	// The whole burst spent exactly one check of the service budget.
	for i := range headerCheckBurst - 1 {
		rec := headerRequest(t, handler, "198.51.100."+strconv.Itoa(i+1)+":4000", "guess")
		assert.Equal(t, http.StatusUnauthorized, rec.Code, "unseen value %d must still reach verification", i+1)
	}
	rec := headerRequest(t, handler, "192.0.2.200:4000", "guess")
	assert.Equal(t, http.StatusTooManyRequests, rec.Code, "the burst must have spent one check, no more and no less")
}

func TestHeaderAuthConcurrentGuessesStillCount(t *testing.T) {
	// Waiting on another request's verification must not let a repeated wrong
	// value skip the limiter: each copy is still verified and counted.
	_, handler, _ := headerLimiterHandler(t)
	const attacker = "198.51.100.7:4000"
	const guesses = 2 * credentialFailureLimit

	start := make(chan struct{})
	codes := make(chan int, guesses)
	var wg sync.WaitGroup
	for range guesses {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			codes <- headerRequest(t, handler, attacker, "guess").Code
		}()
	}
	close(start)
	wg.Wait()
	close(codes)

	counts := map[int]int{}
	for code := range codes {
		counts[code]++
	}
	assert.Equal(t, credentialFailureLimit, counts[http.StatusUnauthorized], "only the failure limit may reach verification")
	assert.Equal(t, guesses-credentialFailureLimit, counts[http.StatusTooManyRequests], "the rest must be refused once the source is blocked")
}

func TestHeaderAuthSchemeListedTwice(t *testing.T) {
	// A scheme listed twice must be claimed once; otherwise the request waits
	// on its own claim and never finishes.
	mw := NewMiddleware(log.StandardLogger(), nil, nil)
	kp := generateTestKeyPair(t)
	hdr := newHeaderScheme(t, "X-API-Key", "secret-key")
	require.NoError(t, mw.AddDomain("example.com", DomainSettings{Schemes: []Scheme{hdr, hdr}, SessionPublicKey: kp.PublicKey, SessionExpiration: time.Hour, AccountID: "acc1", ServiceID: "svc1"}))
	handler := mw.Protect(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for value, want := range map[string]int{"guess": http.StatusUnauthorized, "secret-key": http.StatusOK} {
		done := make(chan int, 1)
		go func() { done <- headerRequest(t, handler, "192.0.2.10:4000", value).Code }()
		select {
		case code := <-done:
			assert.Equal(t, want, code, "value %q", value)
		case <-time.After(10 * time.Second):
			t.Fatalf("request with value %q did not finish", value)
		}
	}
}

func TestVerifiedValuesClaimSeesCache(t *testing.T) {
	// A value cached between a request's lookup and its claim must be reported
	// as verified rather than claimed and verified again.
	v := &verifiedValues{seen: map[[32]byte]struct{}{}, inflight: map[[32]byte]chan struct{}{}}
	digest := headerDigest("secret-key")

	_, claimed, verified := v.claim(digest)
	require.True(t, claimed, "the first caller must claim an unseen value")
	require.False(t, verified)
	wait, claimed, _ := v.claim(digest)
	require.False(t, claimed, "a second caller must not claim a value being verified")
	require.NotNil(t, wait)

	v.add(digest)
	v.settle(digest)
	select {
	case _, ok := <-wait:
		assert.False(t, ok, "settling must wake waiters")
	case <-time.After(10 * time.Second):
		t.Fatal("settling did not wake waiters")
	}

	_, claimed, verified = v.claim(digest)
	assert.False(t, claimed, "a cached value must not be claimed again")
	assert.True(t, verified, "a cached value must be reported as verified")
}

func TestHeaderAuthVerifiedValueSkipsPendingScheme(t *testing.T) {
	// A request carrying a cached valid value for one scheme must be forwarded
	// even while another request is verifying the value it sent for another
	// scheme, rather than waiting on that unrelated verification.
	mw := NewMiddleware(log.StandardLogger(), nil, nil)
	kp := generateTestKeyPair(t)
	first := newHeaderScheme(t, "X-First-Key", "first-secret")
	second := newHeaderScheme(t, "X-Second-Key", "second-secret")
	require.NoError(t, mw.AddDomain("example.com", DomainSettings{Schemes: []Scheme{first, second}, SessionPublicKey: kp.PublicKey, SessionExpiration: time.Hour, AccountID: "acc1", ServiceID: "svc1"}))
	handler := mw.Protect(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	serve := func(headers map[string]string) int {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		req.RemoteAddr = "192.0.2.10:4000"
		for name, value := range headers {
			req.Header.Set(name, value)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	require.Equal(t, http.StatusOK, serve(map[string]string{"X-Second-Key": "second-secret"}), "the second value must verify and be cached")

	pending := headerDigest("in-flight")
	_, claimed, _ := first.verified.claim(pending)
	require.True(t, claimed, "the first scheme's value must be claimable")
	t.Cleanup(func() { first.verified.settle(pending) })

	done := make(chan int, 1)
	go func() {
		done <- serve(map[string]string{"X-First-Key": "in-flight", "X-Second-Key": "second-secret"})
	}()
	select {
	case code := <-done:
		assert.Equal(t, http.StatusOK, code, "a cached value must be accepted despite another pending value")
	case <-time.After(10 * time.Second):
		t.Fatal("request waited on another scheme's verification")
	}
}

// multiHeaderHandler serves one service protected by three header schemes, so
// a request can carry three uncached values at once.
func multiHeaderHandler(t *testing.T) (*Middleware, http.Handler) {
	t.Helper()
	mw := NewMiddleware(log.StandardLogger(), nil, nil)
	now := time.Now()
	mw.headers.now = func() time.Time { return now }
	kp := generateTestKeyPair(t)
	schemes := []Scheme{
		newHeaderScheme(t, "X-Api-Key", "api-secret"),
		newHeaderScheme(t, "X-Token", "token-secret"),
		newHeaderScheme(t, "X-Other", "other-secret"),
	}
	require.NoError(t, mw.AddDomain("example.com", DomainSettings{Schemes: schemes, SessionPublicKey: kp.PublicKey, SessionExpiration: time.Hour, AccountID: "acc1", ServiceID: "svc1"}))
	handler := mw.Protect(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	return mw, handler
}

func multiHeaderRequest(handler http.Handler, remoteAddr, guess string) int {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.RemoteAddr = remoteAddr
	req.Header.Set("X-Api-Key", guess+"-1")
	req.Header.Set("X-Token", guess+"-2")
	req.Header.Set("X-Other", guess+"-3")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec.Code
}

func TestHeaderAuthCountsEachPresentedValue(t *testing.T) {
	// Each request tests three secrets, so it must spend three failure slots:
	// two requests (six rejected values) are enough to block the source,
	// instead of five requests testing fifteen values.
	_, handler := multiHeaderHandler(t)
	const attacker = "198.51.100.7:4000"

	rejected := 0
	for i := range credentialFailureLimit {
		code := multiHeaderRequest(handler, attacker, "guess"+strconv.Itoa(i))
		if code != http.StatusUnauthorized {
			assert.Equal(t, http.StatusTooManyRequests, code, "a request past the failure limit must be throttled")
			break
		}
		rejected++
	}
	assert.Equal(t, 2, rejected, "three values per request must block the source after two requests")
}

func TestHeaderAuthChargesServiceBudgetPerValue(t *testing.T) {
	// The service budget of ten checks must admit three three-value requests,
	// not ten, even from addresses with no failure history.
	_, handler := multiHeaderHandler(t)

	admitted := 0
	for i := range headerCheckBurst {
		code := multiHeaderRequest(handler, "198.51.100."+strconv.Itoa(i+1)+":4000", "guess")
		if code == http.StatusTooManyRequests {
			break
		}
		require.Equal(t, http.StatusUnauthorized, code, "an admitted request must reach verification")
		admitted++
	}
	assert.Equal(t, headerCheckBurst/3, admitted, "each presented value must spend one check of the service budget")
}

func TestHeaderAuthFullTableAdmitsOtherService(t *testing.T) {
	// Guessers spread across many services fill the source table with
	// rejected, unblocked entries. A valid but not yet cached credential for
	// another service must still be verified rather than refused.
	mw, handler, _ := headerLimiterHandler(t)
	now := mw.headers.now()
	ip := netip.MustParseAddr("198.18.0.1")
	for i := range credentialMaxSources {
		key := credentialSourceKey{
			service: credentialServiceKey{accountID: "attacker", serviceID: types.ServiceID("svc-" + strconv.Itoa(i%60))},
			source:  netip.PrefixFrom(ip, 32),
		}
		mw.headers.sources[key] = &credentialSource{failures: []time.Time{now}, expiresAt: now.Add(credentialFailureWindow)}
		ip = ip.Next()
	}

	rec := headerRequest(t, handler, "192.0.2.50:4000", "secret-key")
	assert.Equal(t, http.StatusOK, rec.Code, "a full table of unblocked guessers must not lock out another service")
}
