package ratelimit

import (
	"crypto/sha256"
	"errors"
	"math"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	cleanupInterval = 10 * time.Second
	// minIdleTTL keeps a source around at least this long after its last
	// activity, so a slow scanner is not forgotten between probes. A full
	// table may still evict an unblocked source sooner; see makeRoom.
	minIdleTTL = time.Minute
	// fullBackoff is how long a table with nothing evictable refuses new
	// sources before scanning again, so a full table cannot be turned into
	// an O(n) scan per connection.
	fullBackoff = time.Second
)

// Layer names where a decision was made.
type Layer string

const (
	// LayerConn is the TCP connection gate, before the TLS handshake.
	LayerConn Layer = "connection"
	// LayerRequest is the HTTP request gate.
	LayerRequest Layer = "request"
)

// Reason says why a connection or request was refused.
type Reason string

const (
	// ReasonBlocked means the source is serving a block.
	ReasonBlocked Reason = "blocked"
	// ReasonConnRate means the source opened connections too fast.
	ReasonConnRate Reason = "conn_rate"
	// ReasonConnLimit means the source holds too many connections.
	ReasonConnLimit Reason = "conn_limit"
	// ReasonRequestRate means the source sent requests too fast.
	ReasonRequestRate Reason = "request_rate"
	// ReasonHostSweep means the source asked for too many hostnames.
	ReasonHostSweep Reason = "host_sweep"
	// ReasonCapacity means the source table is full of sources that cannot
	// be evicted.
	ReasonCapacity Reason = "capacity"
	// ReasonInvalidSource means the client address could not be resolved.
	ReasonInvalidSource Reason = "invalid_source"
)

// Miss is a request outcome that suggests probing rather than use.
type Miss string

const (
	// MissUnknownHost is a request for a hostname the proxy does not serve.
	MissUnknownHost Miss = "unknown_host"
	// MissForbidden is a request refused by an access check.
	MissForbidden Miss = "forbidden"
	// MissInvalidPath is a request with a path the proxy refuses to route.
	MissInvalidPath Miss = "invalid_path"
	// MissAuthFailed is a rejected credential.
	MissAuthFailed Miss = "auth_failed"
	// MissAuthThrottled is a credential check the per-service credential
	// limiter refused because of the source's own block or failure budget.
	MissAuthThrottled Miss = "auth_throttled"
	// MissHostSweep is a hostname beyond MaxHostsPerWindow.
	MissHostSweep Miss = "host_sweep"
)

// Decision is the outcome of a connection or request check.
type Decision struct {
	// Allowed reports whether the caller may proceed.
	Allowed bool
	// Reason is set when the check failed, including in observe mode where
	// Allowed stays true.
	Reason Reason
	// RetryAfter is how long until the source may try again.
	RetryAfter time.Duration
	// Observed reports that the check failed but the limiter only observes.
	Observed bool
}

// Event describes a refusal, or a refusal observe mode let through.
type Event struct {
	Layer    Layer
	Reason   Reason
	Source   netip.Prefix
	Observed bool
}

// BlockEvent describes a source starting a block.
type BlockEvent struct {
	Source   netip.Prefix
	Cause    Miss
	Until    time.Time
	Observed bool
}

// Option customizes a Limiter.
type Option func(*Limiter)

// WithExempt skips every check for addresses exempt reports true for, such as
// trusted load balancers that front many clients.
func WithExempt(exempt func(netip.Addr) bool) Option {
	return func(l *Limiter) { l.exempt = exempt }
}

// WithDenyHook calls hook for every refusal, outside the limiter's lock.
func WithDenyHook(hook func(Event)) Option {
	return func(l *Limiter) { l.onDeny = hook }
}

// WithBlockHook calls hook whenever a source starts a block, outside the
// limiter's lock.
func WithBlockHook(hook func(BlockEvent)) Option {
	return func(l *Limiter) { l.onBlock = hook }
}

type source struct {
	conns        *rate.Limiter
	requests     *rate.Limiter
	active       int
	misses       []time.Time
	hosts        map[[sha256.Size]byte]time.Time
	blockedUntil time.Time
	lastSeen     time.Time
}

func (s *source) blocked(now time.Time) bool {
	return now.Before(s.blockedUntil)
}

// Limiter tracks per-source connection, request and miss budgets for a whole
// proxy instance. State is held in memory per process. A nil *Limiter allows
// everything, so callers need not check whether limiting is on.
type Limiter struct {
	mu          sync.Mutex
	cfg         Config
	now         func() time.Time
	exempt      func(netip.Addr) bool
	onDeny      func(Event)
	onBlock     func(BlockEvent)
	sources     map[netip.Prefix]*source
	aggregates  map[netip.Prefix]int
	idleTTL     time.Duration
	nextCleanup time.Time
	fullUntil   time.Time
}

// ErrDisabled is returned by New for a config whose mode is off.
var ErrDisabled = errors.New("rate limiting is off")

// New returns a Limiter for cfg. A config that is off yields ErrDisabled;
// check Config.Enabled first and use a nil *Limiter instead.
func New(cfg Config, opts ...Option) (*Limiter, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if !cfg.Enabled() {
		return nil, ErrDisabled
	}
	l := &Limiter{
		cfg:        cfg,
		now:        time.Now,
		sources:    make(map[netip.Prefix]*source),
		aggregates: make(map[netip.Prefix]int),
		idleTTL:    idleTTL(cfg),
	}
	for _, opt := range opts {
		opt(l)
	}
	return l, nil
}

// idleTTL is how long a quiet source must stay before forgetting it changes
// nothing: its buckets have refilled and its misses and hosts have expired.
func idleTTL(cfg Config) time.Duration {
	ttl := max(minIdleTTL, cfg.MissWindow)
	if cfg.ConnRate > 0 {
		ttl = max(ttl, secondsToDuration(float64(cfg.ConnBurst)/cfg.ConnRate))
	}
	if cfg.RequestRate > 0 {
		ttl = max(ttl, secondsToDuration(float64(cfg.RequestBurst)/cfg.RequestRate))
	}
	return ttl
}

// Mode returns the configured mode, or ModeOff for a nil limiter.
func (l *Limiter) Mode() Mode {
	if l == nil {
		return ModeOff
	}
	return l.cfg.Mode
}

// AcquireConn admits a new connection from addr. When it returns true the
// caller must call release exactly once when the connection closes.
func (l *Limiter) AcquireConn(addr netip.Addr) (release func(), allowed bool) {
	if l == nil || l.isExempt(addr) {
		return func() {}, true
	}
	prefix := SourcePrefix(addr)
	var events pending
	defer events.fire(l)

	l.mu.Lock()
	defer l.mu.Unlock()
	if !prefix.IsValid() {
		d := l.refuse(&events, LayerConn, prefix, ReasonInvalidSource, 0)
		return func() {}, d.Allowed
	}
	now := l.now()
	prefix = l.sourceKey(prefix, now)
	s := l.lookup(prefix, now)
	if s == nil {
		d := l.refuse(&events, LayerConn, prefix, ReasonCapacity, fullBackoff)
		return func() {}, d.Allowed
	}
	s.lastSeen = now
	if d := l.checkConn(&events, s, prefix, now); !d.Allowed {
		return func() {}, false
	}
	s.active++
	return l.releaser(s), true
}

func (l *Limiter) checkConn(events *pending, s *source, prefix netip.Prefix, now time.Time) Decision {
	switch {
	case s.blocked(now):
		return l.refuse(events, LayerConn, prefix, ReasonBlocked, s.blockedUntil.Sub(now))
	case l.cfg.MaxConnsPerSource > 0 && s.active >= l.cfg.MaxConnsPerSource:
		return l.refuse(events, LayerConn, prefix, ReasonConnLimit, time.Second)
	case s.conns != nil && !s.conns.AllowN(now, 1):
		return l.refuse(events, LayerConn, prefix, ReasonConnRate, retryAfter(s.conns, now))
	}
	return Decision{Allowed: true}
}

func (l *Limiter) releaser(s *source) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			s.active--
			s.lastSeen = l.now()
		})
	}
}

// AllowRequest checks an HTTP request from addr for host.
func (l *Limiter) AllowRequest(addr netip.Addr, host string) Decision {
	if l == nil || l.isExempt(addr) {
		return Decision{Allowed: true}
	}
	prefix := SourcePrefix(addr)
	var events pending
	defer events.fire(l)

	l.mu.Lock()
	defer l.mu.Unlock()
	if !prefix.IsValid() {
		return l.refuse(&events, LayerRequest, prefix, ReasonInvalidSource, 0)
	}
	now := l.now()
	prefix = l.sourceKey(prefix, now)
	s := l.lookup(prefix, now)
	if s == nil {
		return l.refuse(&events, LayerRequest, prefix, ReasonCapacity, fullBackoff)
	}
	s.lastSeen = now
	if s.blocked(now) {
		return l.refuse(&events, LayerRequest, prefix, ReasonBlocked, s.blockedUntil.Sub(now))
	}
	if s.requests != nil && !s.requests.AllowN(now, 1) {
		return l.refuse(&events, LayerRequest, prefix, ReasonRequestRate, retryAfter(s.requests, now))
	}
	if retry, ok := l.admitHost(s, host, now); !ok {
		l.recordMiss(&events, s, prefix, MissHostSweep, now)
		if s.blocked(now) {
			retry = s.blockedUntil.Sub(now)
		}
		return l.refuse(&events, LayerRequest, prefix, ReasonHostSweep, retry)
	}
	return Decision{Allowed: true}
}

// admitHost records host for s and reports whether it fits the distinct host
// budget, with the time until the oldest host expires when it does not.
func (l *Limiter) admitHost(s *source, host string, now time.Time) (time.Duration, bool) {
	if l.cfg.MaxHostsPerWindow == 0 || host == "" {
		return 0, true
	}
	oldest := now
	for h, seen := range s.hosts {
		if !now.Before(seen.Add(l.cfg.MissWindow)) {
			delete(s.hosts, h)
			continue
		}
		oldest = minTime(oldest, seen)
	}
	// The Host header is unbounded up to the server's header limit, so keep a
	// fixed-size digest rather than the client's bytes.
	key := sha256.Sum256([]byte(host))
	if _, ok := s.hosts[key]; ok {
		return 0, true
	}
	if len(s.hosts) >= l.cfg.MaxHostsPerWindow {
		return max(time.Second, oldest.Add(l.cfg.MissWindow).Sub(now)), false
	}
	if s.hosts == nil {
		s.hosts = make(map[[sha256.Size]byte]time.Time)
	}
	s.hosts[key] = now
	return 0, true
}

// RecordMiss counts a probing signal against addr, blocking the source once
// it reaches the miss limit.
func (l *Limiter) RecordMiss(addr netip.Addr, miss Miss) {
	if l == nil || l.cfg.MissLimit == 0 || l.isExempt(addr) {
		return
	}
	prefix := SourcePrefix(addr)
	if !prefix.IsValid() {
		return
	}
	var events pending
	defer events.fire(l)

	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	prefix = l.sourceKey(prefix, now)
	s := l.lookup(prefix, now)
	if s == nil {
		return
	}
	s.lastSeen = now
	l.recordMiss(&events, s, prefix, miss, now)
}

func (l *Limiter) recordMiss(events *pending, s *source, prefix netip.Prefix, miss Miss, now time.Time) {
	if l.cfg.MissLimit == 0 || s.blocked(now) {
		return
	}
	for len(s.misses) > 0 && !now.Before(s.misses[0].Add(l.cfg.MissWindow)) {
		s.misses = s.misses[1:]
	}
	s.misses = append(s.misses, now)
	if len(s.misses) < l.cfg.MissLimit {
		return
	}
	s.misses = nil
	s.blockedUntil = now.Add(l.cfg.BlockDuration)
	events.blocks = append(events.blocks, BlockEvent{
		Source:   prefix,
		Cause:    miss,
		Until:    s.blockedUntil,
		Observed: l.cfg.Mode == ModeObserve,
	})
}

// refuse records a failed check and returns the decision for it, which
// observe mode turns into an allow.
func (l *Limiter) refuse(events *pending, layer Layer, prefix netip.Prefix, reason Reason, retry time.Duration) Decision {
	observed := l.cfg.Mode == ModeObserve
	events.denies = append(events.denies, Event{Layer: layer, Reason: reason, Source: prefix, Observed: observed})
	return Decision{Allowed: observed, Reason: reason, RetryAfter: retry, Observed: observed}
}

func (l *Limiter) isExempt(addr netip.Addr) bool {
	return l.exempt != nil && addr.IsValid() && l.exempt(addr.Unmap())
}

// sourceKey returns the prefix a source is tracked under: its own /64 while
// its /48 has room and is not blocked, otherwise the /48. An untracked /64
// also stays on a /48 that holds connections, since one of them may be its own.
func (l *Limiter) sourceKey(prefix netip.Prefix, now time.Time) netip.Prefix {
	agg, ok := ipv6Aggregate(prefix)
	if !ok {
		return prefix
	}
	aggSource := l.sources[agg]
	if aggSource != nil && aggSource.blocked(now) {
		return agg
	}
	if _, tracked := l.sources[prefix]; tracked {
		return prefix
	}
	if l.aggregates[agg] < maxSourcesPerAggregate && (aggSource == nil || aggSource.active == 0) {
		return prefix
	}
	return agg
}

// lookup returns the state for prefix, creating it when there is room. It
// returns nil when the table is full of sources that cannot be evicted.
func (l *Limiter) lookup(prefix netip.Prefix, now time.Time) *source {
	l.cleanup(now)
	if s := l.sources[prefix]; s != nil {
		return s
	}
	if len(l.sources) >= l.cfg.MaxSources && !l.makeRoom(now) {
		return nil
	}
	s := &source{lastSeen: now}
	if l.cfg.ConnRate > 0 {
		s.conns = rate.NewLimiter(rate.Limit(l.cfg.ConnRate), l.cfg.ConnBurst)
	}
	if l.cfg.RequestRate > 0 {
		s.requests = rate.NewLimiter(rate.Limit(l.cfg.RequestRate), l.cfg.RequestBurst)
	}
	l.sources[prefix] = s
	if agg, ok := ipv6Aggregate(prefix); ok {
		l.aggregates[agg]++
	}
	return s
}

// forget drops prefix from the table and from its /48's count.
func (l *Limiter) forget(prefix netip.Prefix) {
	delete(l.sources, prefix)
	agg, ok := ipv6Aggregate(prefix)
	if !ok {
		return
	}
	if l.aggregates[agg] <= 1 {
		delete(l.aggregates, agg)
		return
	}
	l.aggregates[agg]--
}

// makeRoom frees one slot by evicting any source that is neither blocked nor
// holding connections, even one seen within its idle TTL: refusing every new
// client would let a spray of addresses lock the instance. Blocked sources are
// never evicted, so filling the table cannot lift a block. Idle sources are
// left to the periodic cleanup, so a full table does not pay a full scan for
// every new source.
func (l *Limiter) makeRoom(now time.Time) bool {
	if now.Before(l.fullUntil) {
		return false
	}
	for prefix, s := range l.sources {
		if s.active == 0 && !s.blocked(now) {
			l.forget(prefix)
			return true
		}
	}
	l.fullUntil = now.Add(fullBackoff)
	return false
}

func (l *Limiter) cleanup(now time.Time) {
	if now.Before(l.nextCleanup) {
		return
	}
	l.nextCleanup = now.Add(cleanupInterval)
	for prefix, s := range l.sources {
		if s.active == 0 && !s.blocked(now) && !now.Before(s.lastSeen.Add(l.idleTTL)) {
			l.forget(prefix)
		}
	}
}

func retryAfter(lim *rate.Limiter, now time.Time) time.Duration {
	missing := 1 - lim.TokensAt(now)
	if missing <= 0 || lim.Limit() <= 0 {
		return time.Second
	}
	return max(time.Millisecond, secondsToDuration(missing/float64(lim.Limit())))
}

// secondsToDuration saturates instead of overflowing for refill times a
// Duration cannot hold, which very slow configured rates produce.
func secondsToDuration(seconds float64) time.Duration {
	ns := seconds * float64(time.Second)
	if ns >= math.MaxInt64 {
		return math.MaxInt64
	}
	return time.Duration(ns)
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// pending collects hook events raised under the lock so they can be delivered
// after it is released.
type pending struct {
	denies []Event
	blocks []BlockEvent
}

func (p *pending) fire(l *Limiter) {
	if l.onDeny != nil {
		for _, e := range p.denies {
			l.onDeny(e)
		}
	}
	if l.onBlock != nil {
		for _, e := range p.blocks {
			l.onBlock(e)
		}
	}
}
