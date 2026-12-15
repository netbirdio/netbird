package auth

import (
	"fmt"
	"math"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/netbirdio/netbird/proxy/internal/types"
)

const (
	credentialFailureLimit    = 5
	credentialFailureWindow   = 5 * time.Minute
	credentialBlockDuration   = 15 * time.Minute
	credentialCheckInterval   = 6 * time.Second
	credentialCheckBurst      = 5
	headerCheckInterval       = time.Second
	headerCheckBurst          = 10
	credentialMaxSources      = 16384
	credentialMaxServices     = 4096
	credentialCleanupInterval = time.Minute
	// credentialFullBackoff is how long a table with nothing evictable refuses
	// new sources before scanning again.
	credentialFullBackoff = time.Second
)

// CredentialLimits bounds how often a secret can be checked for one service.
// Every service gets a token bucket of CheckBurst checks refilled one per
// CheckInterval, shared by all sources. A source reaching FailureLimit
// rejected checks within FailureWindow is blocked for BlockDuration.
type CredentialLimits struct {
	FailureLimit  int
	FailureWindow time.Duration
	BlockDuration time.Duration
	CheckInterval time.Duration
	CheckBurst    int
}

// DefaultCredentialLimits returns the limits applied to PIN and password checks.
func DefaultCredentialLimits() CredentialLimits {
	return CredentialLimits{
		FailureLimit:  credentialFailureLimit,
		FailureWindow: credentialFailureWindow,
		BlockDuration: credentialBlockDuration,
		CheckInterval: credentialCheckInterval,
		CheckBurst:    credentialCheckBurst,
	}
}

// DefaultHeaderLimits returns the limits applied to header credential checks.
// Values that already verified are cached and never reach the limiter, so the
// service budget only pays for unseen values and can be larger than the form
// budget without letting a guesser through faster than the per-source block.
func DefaultHeaderLimits() CredentialLimits {
	limits := DefaultCredentialLimits()
	limits.CheckInterval = headerCheckInterval
	limits.CheckBurst = headerCheckBurst
	return limits
}

// Validate reports whether every limit is positive.
func (c CredentialLimits) Validate() error {
	switch {
	case c.FailureLimit <= 0:
		return fmt.Errorf("failure limit must be positive, got %d", c.FailureLimit)
	case c.FailureWindow <= 0:
		return fmt.Errorf("failure window must be positive, got %s", c.FailureWindow)
	case c.BlockDuration <= 0:
		return fmt.Errorf("block duration must be positive, got %s", c.BlockDuration)
	case c.CheckInterval <= 0:
		return fmt.Errorf("check interval must be positive, got %s", c.CheckInterval)
	case c.CheckBurst <= 0:
		return fmt.Errorf("check burst must be positive, got %d", c.CheckBurst)
	}
	return nil
}

type credentialServiceKey struct {
	accountID types.AccountID
	serviceID types.ServiceID
}

type credentialSourceKey struct {
	service credentialServiceKey
	source  netip.Prefix
}

type credentialSource struct {
	failures     []time.Time
	pending      int
	expiresAt    time.Time
	blockedUntil time.Time
}

type credentialService struct {
	limiter *rate.Limiter
}

type credentialOutcome string

const (
	credentialUnavailable credentialOutcome = "unavailable"
	credentialRejected    credentialOutcome = "rejected"
	credentialAccepted    credentialOutcome = "accepted"
)

// State is local to this proxy process. A full source table evicts a source
// that is neither blocked nor mid-check; active blocks are never evicted.
type credentialLimiter struct {
	mu          sync.Mutex
	limits      CredentialLimits
	now         func() time.Time
	sources     map[credentialSourceKey]*credentialSource
	services    map[credentialServiceKey]*credentialService
	nextCleanup time.Time
	fullUntil   time.Time
}

func newCredentialLimiter(limits CredentialLimits) *credentialLimiter {
	return &credentialLimiter{
		limits:   limits,
		now:      time.Now,
		sources:  make(map[credentialSourceKey]*credentialSource),
		services: make(map[credentialServiceKey]*credentialService),
	}
}

// begin reserves a check for key. On refusal it returns how long to wait and
// whether the refusal is the source's own doing (its block or its failure
// budget) rather than shared state such as the service budget or a full table.
func (l *credentialLimiter) begin(key credentialSourceKey) (*credentialSource, time.Duration, bool) {
	return l.beginChecks(key, 1)
}

// beginChecks reserves n checks, one per value a request presents, against the
// service budget and the source's failure budget, reporting refusals as begin
// does. A request that starts with a free failure slot may overshoot the limit
// by n-1, and is then blocked.
func (l *credentialLimiter) beginChecks(key credentialSourceKey, n int) (*credentialSource, time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.cleanup(now)
	source := l.sources[key]
	if source != nil {
		if now.Before(source.blockedUntil) {
			return nil, source.blockedUntil.Sub(now), true
		}
		if source.pending == 0 && !now.Before(source.expiresAt) {
			*source = credentialSource{}
		}
		source.expireFailures(now, l.limits.FailureWindow)
		// Reserve the failure budget before verification so concurrent guesses
		// cannot all pass a check against the same completed failure count.
		if len(source.failures)+source.pending >= l.limits.FailureLimit {
			return nil, time.Second, true
		}
	}
	// Find room before charging the service, so a refused request does not
	// spend a check it never runs.
	evict, ok := l.roomFor(source, now)
	if !ok {
		return nil, credentialCleanupInterval, false
	}
	if retry := l.allowService(key.service, now, n); retry > 0 {
		return nil, retry, false
	}
	if source == nil {
		if evict != nil {
			delete(l.sources, *evict)
		}
		source = &credentialSource{}
		l.sources[key] = source
	}
	if source.expiresAt.IsZero() {
		source.expiresAt = now.Add(l.limits.FailureWindow)
	}
	source.pending += n
	return source, 0, false
}

// roomFor reports whether a new source fits, and which entry to evict for it
// when the table is full: one that is neither blocked nor mid-check. Its
// failure history is lost, but each check still spends the service budget,
// so eviction cannot speed up guessing any service's secret.
func (l *credentialLimiter) roomFor(source *credentialSource, now time.Time) (*credentialSourceKey, bool) {
	if source != nil || len(l.sources) < credentialMaxSources {
		return nil, true
	}
	if now.Before(l.fullUntil) {
		return nil, false
	}
	for key, entry := range l.sources {
		if entry.pending == 0 && !now.Before(entry.blockedUntil) {
			return &key, true
		}
	}
	l.fullUntil = now.Add(credentialFullBackoff)
	return nil, false
}

// allowService spends n checks of the service budget, capped at its burst so
// a request presenting more values than the burst can still be admitted.
func (l *credentialLimiter) allowService(key credentialServiceKey, now time.Time, n int) time.Duration {
	service := l.services[key]
	if service == nil {
		if len(l.services) >= credentialMaxServices {
			return credentialCleanupInterval
		}
		service = &credentialService{limiter: rate.NewLimiter(rate.Every(l.limits.CheckInterval), l.limits.CheckBurst)}
		l.services[key] = service
	}
	n = min(n, l.limits.CheckBurst)
	if service.limiter.AllowN(now, n) {
		return 0
	}
	wait := (float64(n) - service.limiter.TokensAt(now)) * float64(l.limits.CheckInterval)
	if wait >= math.MaxInt64 {
		return math.MaxInt64
	}
	return max(time.Nanosecond, time.Duration(wait))
}

func (l *credentialLimiter) finish(source *credentialSource, outcome credentialOutcome) {
	l.finishChecks(source, outcome, 1)
}

// finishChecks settles a reservation made by beginChecks with the same n, counting a
// rejection as n failures.
func (l *credentialLimiter) finishChecks(source *credentialSource, outcome credentialOutcome, n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	source.pending -= n
	now := l.now()
	source.expireFailures(now, l.limits.FailureWindow)
	switch outcome {
	case credentialRejected:
		for range n {
			source.failures = append(source.failures, now)
		}
		source.expiresAt = now.Add(l.limits.FailureWindow)
		if len(source.failures) >= l.limits.FailureLimit && source.blockedUntil.IsZero() {
			source.blockedUntil = now.Add(l.limits.BlockDuration)
			source.expiresAt = source.blockedUntil
		}
	case credentialAccepted:
		if !now.Before(source.blockedUntil) {
			source.failures = nil
			source.expiresAt = now.Add(l.limits.FailureWindow)
		}
	case credentialUnavailable:
		// Transport failures consume the service budget, but are not bad guesses.
	}
}

func (s *credentialSource) expireFailures(now time.Time, window time.Duration) {
	for len(s.failures) > 0 && !now.Before(s.failures[0].Add(window)) {
		s.failures = s.failures[1:]
	}
}

func (l *credentialLimiter) cleanup(now time.Time) {
	if now.Before(l.nextCleanup) {
		return
	}
	l.nextCleanup = now.Add(credentialCleanupInterval)
	for key, source := range l.sources {
		if source.pending == 0 && !now.Before(source.expiresAt) {
			delete(l.sources, key)
		}
	}
	// A full bucket admits exactly what a fresh one would, so dropping it
	// cannot grant extra checks.
	burst := float64(l.limits.CheckBurst)
	for key, service := range l.services {
		if service.limiter.TokensAt(now) >= burst {
			delete(l.services, key)
		}
	}
}
