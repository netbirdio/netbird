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
	limiter  *rate.Limiter
	lastUsed time.Time
}

type credentialOutcome string

const (
	credentialUnavailable credentialOutcome = "unavailable"
	credentialRejected    credentialOutcome = "rejected"
	credentialAccepted    credentialOutcome = "accepted"
)

// State is local to this proxy process. Active blocks are never evicted to
// make room for a new source; exhausting capacity denies new checks.
type credentialLimiter struct {
	mu          sync.Mutex
	limits      CredentialLimits
	now         func() time.Time
	sources     map[credentialSourceKey]*credentialSource
	services    map[credentialServiceKey]*credentialService
	nextCleanup time.Time
}

func newCredentialLimiter(limits CredentialLimits) *credentialLimiter {
	return &credentialLimiter{
		limits:   limits,
		now:      time.Now,
		sources:  make(map[credentialSourceKey]*credentialSource),
		services: make(map[credentialServiceKey]*credentialService),
	}
}

func (l *credentialLimiter) begin(key credentialSourceKey) (*credentialSource, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.cleanup(now)
	source := l.sources[key]
	if source != nil {
		if now.Before(source.blockedUntil) {
			return nil, source.blockedUntil.Sub(now)
		}
		if source.pending == 0 && !now.Before(source.expiresAt) {
			*source = credentialSource{}
		}
		source.expireFailures(now, l.limits.FailureWindow)
		// Reserve the failure budget before verification so concurrent guesses
		// cannot all pass a check against the same completed failure count.
		if len(source.failures)+source.pending >= l.limits.FailureLimit {
			return nil, time.Second
		}
	} else if len(l.sources) >= credentialMaxSources {
		return nil, credentialCleanupInterval
	}
	if retry := l.allowService(key.service, now); retry > 0 {
		return nil, retry
	}
	if source == nil {
		source = &credentialSource{}
		l.sources[key] = source
	}
	if source.expiresAt.IsZero() {
		source.expiresAt = now.Add(l.limits.FailureWindow)
	}
	source.pending++
	return source, 0
}

func (l *credentialLimiter) allowService(key credentialServiceKey, now time.Time) time.Duration {
	service := l.services[key]
	if service == nil {
		if len(l.services) >= credentialMaxServices {
			return credentialCleanupInterval
		}
		service = &credentialService{limiter: rate.NewLimiter(rate.Every(l.limits.CheckInterval), l.limits.CheckBurst)}
		l.services[key] = service
	}
	service.lastUsed = now
	if service.limiter.AllowN(now, 1) {
		return 0
	}
	return max(time.Nanosecond, time.Duration((1-service.limiter.TokensAt(now))*float64(l.limits.CheckInterval)))
}

func (l *credentialLimiter) finish(source *credentialSource, outcome credentialOutcome) {
	l.mu.Lock()
	defer l.mu.Unlock()
	source.pending--
	now := l.now()
	source.expireFailures(now, l.limits.FailureWindow)
	switch outcome {
	case credentialRejected:
		source.failures = append(source.failures, now)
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
	// An idle bucket is full again after refillTime, so dropping it then is
	// indistinguishable from keeping it.
	refillTime := l.limits.refillTime()
	for key, service := range l.services {
		if now.Sub(service.lastUsed) >= refillTime {
			delete(l.services, key)
		}
	}
}

// refillTime returns how long an empty bucket takes to fill, saturating at the
// largest duration instead of overflowing.
func (c CredentialLimits) refillTime() time.Duration {
	burst := int64(max(c.CheckBurst, 1))
	interval := int64(c.CheckInterval)
	if interval > math.MaxInt64/burst {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(burst * interval)
}
