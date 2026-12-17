package auth

import (
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"

	"github.com/netbirdio/netbird/proxy/internal/types"
)

func TestCredentialLimiterCooldown(t *testing.T) {
	l := newCredentialLimiter(DefaultCredentialLimits())
	now := time.Now()
	l.now = func() time.Time { return now }
	key := credentialSourceKey{service: credentialServiceKey{"account", "service"}, source: netip.MustParsePrefix("192.0.2.1/32")}
	for range credentialFailureLimit {
		attempt, retry, _ := l.begin(key)
		require.Zero(t, retry, "initial guesses must reach verification")
		l.finish(attempt, credentialRejected)
	}
	_, retry, _ := l.begin(key)
	assert.Equal(t, credentialBlockDuration, retry, "five failures must start a fifteen-minute block")
	now = now.Add(credentialBlockDuration - time.Second)
	_, retry, _ = l.begin(key)
	assert.Equal(t, time.Second, retry, "blocked requests must not extend the deadline")
	now = now.Add(time.Second)
	attempt, retry, _ := l.begin(key)
	require.Zero(t, retry, "the source must recover when its block expires")
	l.finish(attempt, credentialAccepted)
}

func TestCredentialLimiterFailureWindowAndSuccess(t *testing.T) {
	for _, outcome := range []credentialOutcome{credentialAccepted, credentialUnavailable} {
		t.Run(map[credentialOutcome]string{credentialAccepted: "success", credentialUnavailable: "infrastructure error"}[outcome], func(t *testing.T) {
			l := newCredentialLimiter(DefaultCredentialLimits())
			now := time.Now()
			l.now = func() time.Time { return now }
			key := credentialSourceKey{service: credentialServiceKey{"account", "service"}, source: netip.MustParsePrefix("192.0.2.1/32")}
			for range 4 {
				attempt, retry, _ := l.begin(key)
				require.Zero(t, retry, "four failures must fit the budget")
				l.finish(attempt, credentialRejected)
			}
			attempt, retry, _ := l.begin(key)
			require.Zero(t, retry, "fifth check must be allowed")
			l.finish(attempt, outcome)
			now = now.Add(credentialCheckInterval)
			attempt, retry, _ = l.begin(key)
			require.Zero(t, retry, "success or infrastructure error must not start a block")
			l.finish(attempt, credentialRejected)
			now = now.Add(credentialCheckInterval)
			attempt, retry, _ = l.begin(key)
			if outcome == credentialUnavailable {
				assert.Greater(t, retry, time.Duration(0), "infrastructure errors must preserve earlier failures")
				return
			}
			require.Zero(t, retry, "success must clear earlier failures")
			l.finish(attempt, credentialRejected)
			now = now.Add(credentialFailureWindow)
			for range credentialFailureLimit {
				attempt, retry, _ = l.begin(key)
				require.Zero(t, retry, "old failures must expire")
				l.finish(attempt, credentialRejected)
			}
		})
	}
}

func TestCredentialLimiterRollingWindow(t *testing.T) {
	l := newCredentialLimiter(DefaultCredentialLimits())
	now := time.Now()
	l.now = func() time.Time { return now }
	key := credentialSourceKey{service: credentialServiceKey{"account", "service"}, source: netip.MustParsePrefix("192.0.2.1/32")}
	attempt, retry, _ := l.begin(key)
	require.Zero(t, retry, "the first failure starts the history")
	l.finish(attempt, credentialRejected)
	now = now.Add(4 * time.Minute)
	for range 3 {
		attempt, retry, _ = l.begin(key)
		require.Zero(t, retry, "three more failures must fit the budget")
		l.finish(attempt, credentialRejected)
	}
	now = now.Add(time.Minute + time.Second)
	for range 2 {
		attempt, retry, _ = l.begin(key)
		require.Zero(t, retry, "only the oldest failure must have expired")
		l.finish(attempt, credentialRejected)
	}
	_, retry, _ = l.begin(key)
	assert.Equal(t, credentialBlockDuration, retry, "five recent failures must block even across the first window boundary")
}

func TestCredentialLimiterServiceBudget(t *testing.T) {
	l := newCredentialLimiter(DefaultCredentialLimits())
	now := time.Now()
	l.now = func() time.Time { return now }
	key := credentialSourceKey{service: credentialServiceKey{"account", "service"}, source: netip.MustParsePrefix("192.0.2.1/32")}
	for range credentialCheckBurst {
		attempt, retry, _ := l.begin(key)
		require.Zero(t, retry, "initial checks must fit the service burst")
		l.finish(attempt, credentialAccepted)
		key.source = netip.PrefixFrom(key.source.Addr().Next(), 32)
	}
	_, retry, _ := l.begin(key)
	assert.Equal(t, credentialCheckInterval, retry, "changing IP must not bypass the service budget")
	other := key
	other.service.accountID = "another-account"
	attempt, retry, _ := l.begin(other)
	require.Zero(t, retry, "accounts must have separate budgets")
	l.finish(attempt, credentialAccepted)
	other = key
	other.service.serviceID = "another-service"
	attempt, retry, _ = l.begin(other)
	require.Zero(t, retry, "services must have separate budgets")
	l.finish(attempt, credentialAccepted)
	now = now.Add(credentialCheckInterval)
	attempt, retry, _ = l.begin(key)
	require.Zero(t, retry, "one check must refill every six seconds")
	l.finish(attempt, credentialAccepted)
	_, retry, _ = l.begin(key)
	assert.Equal(t, credentialCheckInterval, retry, "refill must only grant one new check")
}

func TestCredentialLimiterConcurrentReservations(t *testing.T) {
	l := newCredentialLimiter(DefaultCredentialLimits())
	now := time.Now()
	l.now = func() time.Time { return now }
	key := credentialSourceKey{service: credentialServiceKey{"account", "service"}, source: netip.MustParsePrefix("192.0.2.1/32")}
	var attempts []*credentialSource
	for range credentialFailureLimit {
		attempt, retry, _ := l.begin(key)
		require.Zero(t, retry, "initial requests must reserve the failure budget")
		attempts = append(attempts, attempt)
	}
	// Refill the service budget while earlier verification calls are still running.
	now = now.Add(time.Minute)
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			attempt, retry, _ := l.begin(key)
			if retry == 0 {
				admitted.Add(1)
				l.finish(attempt, credentialRejected)
			}
		})
	}
	wg.Wait()
	assert.Zero(t, admitted.Load(), "in-flight guesses must reserve the failure budget despite a refilled service budget")
	for _, attempt := range attempts {
		wg.Go(func() { l.finish(attempt, credentialRejected) })
	}
	wg.Wait()
	_, retry, _ := l.begin(key)
	assert.Equal(t, credentialBlockDuration, retry, "concurrent failures must activate the block")
}

func TestCredentialLimiterCapacityAndCleanup(t *testing.T) {
	for _, fullSources := range []bool{true, false} {
		t.Run(map[bool]string{true: "sources", false: "services"}[fullSources], func(t *testing.T) {
			l := newCredentialLimiter(DefaultCredentialLimits())
			now := time.Now()
			l.now = func() time.Time { return now }
			key := credentialSourceKey{service: credentialServiceKey{"account", "service"}, source: netip.MustParsePrefix("192.0.2.1/32")}
			if fullSources {
				ip := netip.MustParseAddr("198.18.0.1")
				for range credentialMaxSources {
					l.sources[credentialSourceKey{service: key.service, source: netip.PrefixFrom(ip, 32)}] = &credentialSource{expiresAt: now.Add(credentialBlockDuration), blockedUntil: now.Add(credentialBlockDuration)}
					ip = ip.Next()
				}
			} else {
				limits := l.limits
				for i := range credentialMaxServices {
					limiter := rate.NewLimiter(rate.Every(limits.CheckInterval), limits.CheckBurst)
					limiter.AllowN(now, limits.CheckBurst)
					l.services[credentialServiceKey{serviceID: key.service.serviceID, accountID: types.AccountID(strconv.Itoa(i))}] = &credentialService{limiter: limiter}
				}
			}
			_, retry, _ := l.begin(key)
			assert.Positive(t, retry, "full state must deny new checks without evicting active entries")
			now = now.Add(credentialBlockDuration)
			attempt, retry, _ := l.begin(key)
			require.Zero(t, retry, "expired state must release capacity")
			l.finish(attempt, credentialAccepted)
		})
	}
}

// A service bucket that refills slower than the block duration must survive
// idle cleanup until it is full again; evicting it earlier would hand the next
// guesser a fresh burst.
func TestCredentialLimiterKeepsServiceUntilRefilled(t *testing.T) {
	limits := DefaultCredentialLimits()
	limits.CheckInterval = time.Minute
	limits.CheckBurst = 30
	l := newCredentialLimiter(limits)
	now := time.Now()
	l.now = func() time.Time { return now }
	key := credentialSourceKey{service: credentialServiceKey{"account", "service"}, source: netip.MustParsePrefix("192.0.2.1/32")}
	nextSource := func() {
		key.source = netip.PrefixFrom(key.source.Addr().Next(), 32)
	}

	for range limits.CheckBurst {
		attempt, retry, _ := l.begin(key)
		require.Zero(t, retry, "checks within the burst must be admitted")
		l.finish(attempt, credentialAccepted)
		nextSource()
	}

	idle := limits.BlockDuration + time.Minute
	now = now.Add(idle)
	refilled := int(idle / limits.CheckInterval)
	for i := range refilled {
		attempt, retry, _ := l.begin(key)
		require.Zero(t, retry, "refilled check %d must be admitted", i+1)
		l.finish(attempt, credentialAccepted)
		nextSource()
	}
	_, retry, _ := l.begin(key)
	assert.Positive(t, retry, "the budget must only hold what refilled while idle, not a fresh burst")

	now = now.Add(time.Duration(limits.CheckBurst) * limits.CheckInterval)
	l.cleanup(now)
	assert.Empty(t, l.services, "a bucket idle for its full refill time must be evicted")
}

func TestCredentialLimiterKeepsServiceWhenRefillTimeOverflows(t *testing.T) {
	// 1024 checks refilled once a year is a valid configuration whose full
	// refill time does not fit in a time.Duration.
	limits := DefaultCredentialLimits()
	limits.CheckInterval = 365 * 24 * time.Hour
	limits.CheckBurst = 1024
	require.NoError(t, limits.Validate())
	l := newCredentialLimiter(limits)
	now := time.Now()
	l.now = func() time.Time { return now }
	key := credentialSourceKey{service: credentialServiceKey{"account", "service"}, source: netip.MustParsePrefix("192.0.2.1/32")}

	attempt, retry, _ := l.begin(key)
	require.Zero(t, retry, "the first check must be admitted")
	l.finish(attempt, credentialAccepted)

	now = now.Add(credentialCleanupInterval)
	l.cleanup(now)
	assert.Len(t, l.services, 1, "a bucket that has not refilled must not be evicted")

	// One check was spent, so one interval refills it even though the full
	// refill time does not fit in a time.Duration.
	now = now.Add(limits.CheckInterval)
	l.cleanup(now)
	assert.Empty(t, l.services, "a bucket that is full again must be evicted")
}

func TestCredentialLimiterAttributesRefusals(t *testing.T) {
	limits := DefaultCredentialLimits()
	limits.CheckBurst = limits.FailureLimit + 1
	limits.CheckInterval = time.Hour
	l := newCredentialLimiter(limits)
	now := time.Now()
	l.now = func() time.Time { return now }
	service := credentialServiceKey{"account", "service"}
	guesser := credentialSourceKey{service: service, source: netip.MustParsePrefix("192.0.2.1/32")}
	bystander := credentialSourceKey{service: service, source: netip.MustParsePrefix("192.0.2.2/32")}

	for range limits.FailureLimit {
		attempt, retry, _ := l.begin(guesser)
		require.Zero(t, retry)
		l.finish(attempt, credentialRejected)
	}
	_, retry, bySource := l.begin(guesser)
	require.Positive(t, retry, "a blocked source must be refused")
	assert.True(t, bySource, "a source's own block must be attributed to it")

	attempt, retry, _ := l.begin(bystander)
	require.Zero(t, retry, "the last service token must admit the bystander")
	l.finish(attempt, credentialAccepted)
	_, retry, bySource = l.begin(bystander)
	require.Positive(t, retry, "an empty service budget must refuse")
	assert.False(t, bySource, "a drained service budget must not be attributed to the source")
}

func TestCredentialLimiterEvictsUnblockedSourceWhenFull(t *testing.T) {
	// Every entry but one is blocked or holds an in-flight check. A new source
	// must take the one evictable slot instead of being refused, and the
	// protected entries must survive.
	l := newCredentialLimiter(DefaultCredentialLimits())
	now := time.Now()
	l.now = func() time.Time { return now }
	service := credentialServiceKey{"account", "service"}
	ip := netip.MustParseAddr("198.18.0.1")
	var evictable credentialSourceKey
	for i := range credentialMaxSources {
		key := credentialSourceKey{service: service, source: netip.PrefixFrom(ip, 32)}
		switch {
		case i == credentialMaxSources/2:
			l.sources[key] = &credentialSource{failures: []time.Time{now}, expiresAt: now.Add(credentialFailureWindow)}
			evictable = key
		case i%2 == 0:
			l.sources[key] = &credentialSource{expiresAt: now.Add(credentialBlockDuration), blockedUntil: now.Add(credentialBlockDuration)}
		default:
			l.sources[key] = &credentialSource{pending: 1, expiresAt: now.Add(credentialFailureWindow)}
		}
		ip = ip.Next()
	}

	victim := credentialSourceKey{service: credentialServiceKey{"account", "other"}, source: netip.MustParsePrefix("192.0.2.1/32")}
	attempt, retry, _ := l.begin(victim)
	require.Zero(t, retry, "a full table with an evictable entry must admit a new source")
	l.finish(attempt, credentialAccepted)

	assert.NotContains(t, l.sources, evictable, "the unblocked idle entry must be the one evicted")
	assert.Len(t, l.sources, credentialMaxSources, "eviction must free exactly one slot")
	for key, source := range l.sources {
		if key != victim {
			assert.True(t, now.Before(source.blockedUntil) || source.pending > 0, "blocked and in-flight entries must never be evicted")
		}
	}
}

func TestCredentialLimiterFullTableKeepsServiceBudget(t *testing.T) {
	// A request refused because no source can be evicted never runs a check,
	// so it must not spend the service's budget.
	limits := DefaultCredentialLimits()
	limits.CheckBurst = 1
	l := newCredentialLimiter(limits)
	now := time.Now()
	l.now = func() time.Time { return now }
	busy := credentialServiceKey{"account", "busy"}
	ip := netip.MustParseAddr("198.18.0.1")
	var first credentialSourceKey
	for i := range credentialMaxSources {
		key := credentialSourceKey{service: busy, source: netip.PrefixFrom(ip, 32)}
		if i == 0 {
			first = key
		}
		l.sources[key] = &credentialSource{pending: 1, expiresAt: now.Add(credentialFailureWindow)}
		ip = ip.Next()
	}

	victim := credentialSourceKey{service: credentialServiceKey{"account", "victim"}, source: netip.MustParsePrefix("192.0.2.1/32")}
	_, retry, _ := l.begin(victim)
	require.NotZero(t, retry, "a full table with nothing evictable must refuse a new source")

	// One check settles and the full-table backoff passes, well before the
	// service bucket would refill.
	l.sources[first].pending = 0
	now = now.Add(2 * credentialFullBackoff)
	attempt, retry, _ := l.begin(victim)
	assert.Zero(t, retry, "the refused request must not have spent the victim service's only check")
	if attempt != nil {
		l.finish(attempt, credentialAccepted)
	}
}

func TestCredentialLimiterRetrySaturatesForSlowServices(t *testing.T) {
	// Two checks at this interval take longer to refill than a Duration can
	// hold; the retry hint must not wrap around to a near-zero delay.
	limits := DefaultCredentialLimits()
	limits.CheckInterval = 200 * 365 * 24 * time.Hour
	limits.CheckBurst = 2
	l := newCredentialLimiter(limits)
	service := credentialServiceKey{"account", "service"}

	attempt, retry, _ := l.beginChecks(credentialSourceKey{service: service, source: netip.MustParsePrefix("192.0.2.1/32")}, 2)
	require.Zero(t, retry, "the first request must fit the burst")
	l.finishChecks(attempt, credentialAccepted, 2)

	_, retry, _ = l.beginChecks(credentialSourceKey{service: service, source: netip.MustParsePrefix("192.0.2.2/32")}, 2)
	assert.Greater(t, retry, 24*time.Hour, "an empty slow bucket must report a long wait")
}
