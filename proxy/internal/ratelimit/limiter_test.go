package ratelimit

import (
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testConfig returns an enforcing config with every check disabled, so each
// test turns on only the check it exercises.
func testConfig() Config {
	return Config{
		Mode:          ModeEnforce,
		MissWindow:    time.Minute,
		BlockDuration: 10 * time.Minute,
		MaxSources:    1024,
	}
}

func newTestLimiter(t *testing.T, cfg Config, opts ...Option) (*Limiter, *time.Time) {
	t.Helper()
	l, err := New(cfg, opts...)
	require.NoError(t, err)
	require.NotNil(t, l, "an enabled config must build a limiter")
	now := time.Now()
	l.now = func() time.Time { return now }
	return l, &now
}

var client = netip.MustParseAddr("198.51.100.7")

func TestNilLimiterAllowsEverything(t *testing.T) {
	_, err := New(Config{})
	require.ErrorIs(t, err, ErrDisabled, "an off config must not build a limiter")

	var l *Limiter

	release, ok := l.AcquireConn(client)
	assert.True(t, ok, "a nil limiter must admit connections")
	release()
	assert.True(t, l.AllowRequest(client, "example.com").Allowed, "a nil limiter must allow requests")
	l.RecordMiss(client, MissUnknownHost)
}

func TestConnRate(t *testing.T) {
	cfg := testConfig()
	cfg.ConnRate = 1
	cfg.ConnBurst = 2
	l, now := newTestLimiter(t, cfg)

	for range 2 {
		release, ok := l.AcquireConn(client)
		require.True(t, ok, "connections within the burst must be admitted")
		release()
	}
	_, ok := l.AcquireConn(client)
	assert.False(t, ok, "a connection beyond the burst must be refused")

	_, ok = l.AcquireConn(netip.MustParseAddr("198.51.100.8"))
	assert.True(t, ok, "another source must have its own budget")

	*now = now.Add(time.Second)
	_, ok = l.AcquireConn(client)
	assert.True(t, ok, "the budget must refill over time")
}

func TestConnLimitTracksRelease(t *testing.T) {
	cfg := testConfig()
	cfg.MaxConnsPerSource = 2
	l, _ := newTestLimiter(t, cfg)

	first, ok := l.AcquireConn(client)
	require.True(t, ok)
	_, ok = l.AcquireConn(client)
	require.True(t, ok)
	_, ok = l.AcquireConn(client)
	assert.False(t, ok, "a third concurrent connection must be refused")

	first()
	first()
	_, ok = l.AcquireConn(client)
	assert.True(t, ok, "closing a connection must free a slot, once")
	_, ok = l.AcquireConn(client)
	assert.False(t, ok, "a repeated release must not free a second slot")
}

func TestRequestRate(t *testing.T) {
	cfg := testConfig()
	cfg.RequestRate = 2
	cfg.RequestBurst = 2
	l, _ := newTestLimiter(t, cfg)

	for range 2 {
		require.True(t, l.AllowRequest(client, "a.example.com").Allowed, "requests within the burst must pass")
	}
	d := l.AllowRequest(client, "a.example.com")
	assert.False(t, d.Allowed, "a request beyond the burst must be refused")
	assert.Equal(t, ReasonRequestRate, d.Reason)
	assert.Equal(t, 500*time.Millisecond, d.RetryAfter, "the next token arrives after half a second at two per second")
}

func TestMissesBlockAcrossLayers(t *testing.T) {
	cfg := testConfig()
	cfg.MissLimit = 3
	var blocks []BlockEvent
	l, now := newTestLimiter(t, cfg, WithBlockHook(func(e BlockEvent) { blocks = append(blocks, e) }))

	for range 2 {
		l.RecordMiss(client, MissUnknownHost)
	}
	require.True(t, l.AllowRequest(client, "example.com").Allowed, "misses below the limit must not block")
	l.RecordMiss(client, MissAuthFailed)

	d := l.AllowRequest(client, "example.com")
	assert.False(t, d.Allowed, "reaching the miss limit must block requests")
	assert.Equal(t, ReasonBlocked, d.Reason)
	assert.Equal(t, cfg.BlockDuration, d.RetryAfter, "the block lasts the configured duration")
	_, ok := l.AcquireConn(client)
	assert.False(t, ok, "a block must also refuse new connections")
	require.Len(t, blocks, 1, "starting a block must be reported once")
	assert.Equal(t, MissAuthFailed, blocks[0].Cause, "the block names the miss that triggered it")

	*now = now.Add(time.Minute)
	l.RecordMiss(client, MissUnknownHost)
	d = l.AllowRequest(client, "example.com")
	assert.Equal(t, cfg.BlockDuration-time.Minute, d.RetryAfter, "misses during a block must not extend it")

	*now = now.Add(cfg.BlockDuration)
	assert.True(t, l.AllowRequest(client, "example.com").Allowed, "the source must recover when the block ends")
}

func TestMissWindowExpires(t *testing.T) {
	cfg := testConfig()
	cfg.MissLimit = 3
	l, now := newTestLimiter(t, cfg)

	l.RecordMiss(client, MissUnknownHost)
	l.RecordMiss(client, MissUnknownHost)
	*now = now.Add(cfg.MissWindow)
	l.RecordMiss(client, MissUnknownHost)
	assert.True(t, l.AllowRequest(client, "example.com").Allowed, "misses older than the window must not count")
}

func TestHostSweep(t *testing.T) {
	cfg := testConfig()
	cfg.MaxHostsPerWindow = 2
	cfg.MissLimit = 2
	l, now := newTestLimiter(t, cfg)

	require.True(t, l.AllowRequest(client, "a.example.com").Allowed)
	require.True(t, l.AllowRequest(client, "b.example.com").Allowed)
	require.True(t, l.AllowRequest(client, "a.example.com").Allowed, "a known host must not count again")

	d := l.AllowRequest(client, "c.example.com")
	assert.False(t, d.Allowed, "a host beyond the limit must be refused")
	assert.Equal(t, ReasonHostSweep, d.Reason)
	assert.Equal(t, cfg.MissWindow, d.RetryAfter, "retry once the oldest host leaves the window")

	d = l.AllowRequest(client, "d.example.com")
	assert.Equal(t, ReasonHostSweep, d.Reason)
	assert.Equal(t, cfg.BlockDuration, d.RetryAfter, "repeated sweeping must start a block")

	*now = now.Add(cfg.BlockDuration)
	assert.True(t, l.AllowRequest(client, "c.example.com").Allowed, "hosts must expire with the window")
}

func TestIPv6GroupedByPrefix(t *testing.T) {
	cfg := testConfig()
	cfg.MissLimit = 2
	l, _ := newTestLimiter(t, cfg)

	l.RecordMiss(netip.MustParseAddr("2001:db8:1:2::1"), MissUnknownHost)
	l.RecordMiss(netip.MustParseAddr("2001:db8:1:2::2"), MissUnknownHost)
	assert.False(t, l.AllowRequest(netip.MustParseAddr("2001:db8:1:2:ffff::1"), "").Allowed,
		"addresses in one /64 must share a source")
	assert.True(t, l.AllowRequest(netip.MustParseAddr("2001:db8:1:3::1"), "").Allowed,
		"a different /64 must be a different source")
}

func TestObserveModeAllowsButReports(t *testing.T) {
	cfg := testConfig()
	cfg.Mode = ModeObserve
	cfg.RequestRate = 1
	cfg.RequestBurst = 1
	cfg.MaxConnsPerSource = 1
	cfg.MissLimit = 1
	var events []Event
	var blocks []BlockEvent
	l, _ := newTestLimiter(t, cfg,
		WithDenyHook(func(e Event) { events = append(events, e) }),
		WithBlockHook(func(e BlockEvent) { blocks = append(blocks, e) }))

	require.True(t, l.AllowRequest(client, "").Allowed)
	d := l.AllowRequest(client, "")
	assert.True(t, d.Allowed, "observe mode must not refuse")
	assert.True(t, d.Observed, "observe mode must flag the would-be refusal")
	assert.Equal(t, ReasonRequestRate, d.Reason)

	_, ok := l.AcquireConn(client)
	require.True(t, ok)
	_, ok = l.AcquireConn(client)
	assert.True(t, ok, "observe mode must admit connections over the cap")

	l.RecordMiss(client, MissUnknownHost)
	require.Len(t, blocks, 1, "observe mode must still report blocks")
	assert.True(t, blocks[0].Observed)
	assert.True(t, l.AllowRequest(client, "").Allowed, "observe mode must not enforce blocks")

	require.NotEmpty(t, events)
	for _, e := range events {
		assert.True(t, e.Observed, "every event in observe mode must be marked observed")
	}
}

func TestExemptSkipsChecks(t *testing.T) {
	cfg := testConfig()
	cfg.RequestRate = 1
	cfg.RequestBurst = 1
	cfg.MissLimit = 1
	cfg.ConnRate = 1
	cfg.ConnBurst = 1
	cfg.MaxConnsPerSource = 1
	lb := netip.MustParsePrefix("10.0.0.0/8")
	l, _ := newTestLimiter(t, cfg, WithExempt(lb.Contains))

	addr := netip.MustParseAddr("10.1.2.3")
	l.RecordMiss(addr, MissUnknownHost)
	for range 5 {
		assert.True(t, l.AllowRequest(addr, "").Allowed, "an exempt address must never be limited")
	}
	for range 5 {
		_, ok := l.AcquireConn(addr)
		assert.True(t, ok, "an exempt address must pass the connection rate and concurrency caps")
	}
	assert.Empty(t, l.sources, "an exempt address must not be tracked")
}

func TestInvalidSourceFailsClosed(t *testing.T) {
	l, _ := newTestLimiter(t, testConfig())

	d := l.AllowRequest(netip.Addr{}, "")
	assert.False(t, d.Allowed, "an unresolvable client must be refused")
	assert.Equal(t, ReasonInvalidSource, d.Reason)
	_, ok := l.AcquireConn(netip.Addr{})
	assert.False(t, ok, "an unresolvable connection must be refused")
}

func TestCapacityNeverEvictsBlockedOrActive(t *testing.T) {
	cfg := testConfig()
	cfg.MaxSources = 2
	cfg.MissLimit = 1
	l, now := newTestLimiter(t, cfg)

	blocked := netip.MustParseAddr("198.51.100.1")
	busy := netip.MustParseAddr("198.51.100.2")
	l.RecordMiss(blocked, MissUnknownHost)
	_, ok := l.AcquireConn(busy)
	require.True(t, ok)

	d := l.AllowRequest(netip.MustParseAddr("198.51.100.3"), "")
	assert.False(t, d.Allowed, "a table full of blocked and active sources must refuse new ones")
	assert.Equal(t, ReasonCapacity, d.Reason)
	assert.False(t, l.AllowRequest(blocked, "").Allowed, "filling the table must not lift a block")

	*now = now.Add(cfg.BlockDuration + fullBackoff)
	assert.True(t, l.AllowRequest(netip.MustParseAddr("198.51.100.3"), "").Allowed,
		"an expired block must free its slot")
}

func TestCapacityEvictsIdleSource(t *testing.T) {
	cfg := testConfig()
	cfg.MaxSources = 1
	l, _ := newTestLimiter(t, cfg)

	require.True(t, l.AllowRequest(netip.MustParseAddr("198.51.100.1"), "").Allowed)
	assert.True(t, l.AllowRequest(netip.MustParseAddr("198.51.100.2"), "").Allowed,
		"a source that is neither blocked nor connected must make room")
	assert.Len(t, l.sources, 1, "the table must stay within its bound")
}

func TestCleanupForgetsIdleSources(t *testing.T) {
	cfg := testConfig()
	cfg.RequestRate = 1
	cfg.RequestBurst = 1
	l, now := newTestLimiter(t, cfg)

	require.True(t, l.AllowRequest(client, "").Allowed)
	*now = now.Add(l.idleTTL + cleanupInterval)
	l.AllowRequest(netip.MustParseAddr("198.51.100.200"), "")
	_, tracked := l.sources[SourcePrefix(client)]
	assert.False(t, tracked, "an idle source must be forgotten")
}

func TestConcurrentUse(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Mode = ModeEnforce
	l, err := New(cfg)
	require.NoError(t, err)

	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			addr := netip.AddrFrom4([4]byte{198, 51, 100, byte(i)})
			for range 100 {
				if release, ok := l.AcquireConn(addr); ok {
					release()
				}
				l.AllowRequest(addr, "example.com")
				l.RecordMiss(addr, MissUnknownHost)
			}
		})
	}
	wg.Wait()
	for prefix, s := range l.sources {
		assert.Zero(t, s.active, "every connection of %s must have been released", prefix)
	}
}

func TestMiddleware(t *testing.T) {
	cfg := testConfig()
	cfg.MissLimit = 2
	l, _ := newTestLimiter(t, cfg)

	var decisions []Decision
	opts := HTTPOptions{
		ClientIP:   func(*http.Request) netip.Addr { return client },
		Exempt:     func(r *http.Request) bool { return r.Header.Get("X-Overlay") != "" },
		OnDecision: func(_ *http.Request, d Decision) { decisions = append(decisions, d) },
	}
	handler := l.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			MarkMiss(r.Context(), MissUnknownHost)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}), opts)

	serve := func(path string, overlay bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://Example.com:443"+path, nil)
		if overlay {
			req.Header.Set("X-Overlay", "1")
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	require.Equal(t, http.StatusOK, serve("/", false).Code)
	require.Equal(t, http.StatusNotFound, serve("/missing", false).Code)
	require.Equal(t, http.StatusNotFound, serve("/missing", false).Code)

	rec := serve("/", false)
	assert.Equal(t, http.StatusTooManyRequests, rec.Code, "two flagged misses must block the source")
	assert.Equal(t, "600", rec.Header().Get("Retry-After"), "Retry-After carries the block in seconds")
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"), "429 must not be cached")
	assert.Equal(t, "close", rec.Header().Get("Connection"), "a refused source must lose its keep-alive")
	require.Len(t, decisions, 1, "the refusal must be reported for the access log")
	assert.Equal(t, ReasonBlocked, decisions[0].Reason)

	assert.Equal(t, http.StatusOK, serve("/", true).Code, "exempt requests must bypass the limiter")
}

func TestMarkMissWithoutLimiterIsNoop(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	assert.NotPanics(t, func() { MarkMiss(req.Context(), MissUnknownHost) },
		"marking a request outside the middleware must be a no-op")
}

func TestConfigValidate(t *testing.T) {
	require.NoError(t, DefaultConfig().Validate(), "the off default must be valid")
	enforced := DefaultConfig()
	enforced.Mode = ModeEnforce
	require.NoError(t, enforced.Validate(), "the enforced default must be valid")

	mutations := map[string]func(*Config){
		"unknown mode":       func(c *Config) { c.Mode = "loud" },
		"negative rate":      func(c *Config) { c.RequestRate = -1 },
		"NaN conn rate":      func(c *Config) { c.ConnRate = math.NaN() },
		"NaN request rate":   func(c *Config) { c.RequestRate = math.NaN() },
		"infinite rate":      func(c *Config) { c.ConnRate = math.Inf(1) },
		"rate without burst": func(c *Config) { c.ConnBurst = 0 },
		"negative conns":     func(c *Config) { c.MaxConnsPerSource = -1 },
		"no miss window":     func(c *Config) { c.MissWindow = 0 },
		"no block duration":  func(c *Config) { c.BlockDuration = 0 },
		"no sources":         func(c *Config) { c.MaxSources = 0 },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			cfg := enforced
			mutate(&cfg)
			assert.Error(t, cfg.Validate(), "%s must be rejected", name)
		})
	}

	off := Config{Mode: ModeOff, MaxSources: -1}
	assert.NoError(t, off.Validate(), "limits are not checked while the limiter is off")
}

func TestIPv6AggregateCannotFillTable(t *testing.T) {
	// One /48 holds 65536 /64s. Blocking each of them must not fill the table
	// and lock every new client out.
	cfg := testConfig()
	cfg.MaxSources = 600
	cfg.MissLimit = 1
	l, _ := newTestLimiter(t, cfg)

	for i := range cfg.MaxSources {
		addr := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, byte(i >> 8), byte(i), 15: 1})
		l.RecordMiss(addr, MissUnknownHost)
	}

	d := l.AllowRequest(netip.MustParseAddr("203.0.113.50"), "")
	assert.True(t, d.Allowed, "a new client must not be refused once one /48 blocked its /64s, got %q", d.Reason)
	assert.Less(t, len(l.sources), cfg.MaxSources, "one /48 must not fill the source table")

	d = l.AllowRequest(netip.MustParseAddr("2001:db8:0:ffff::1"), "")
	assert.False(t, d.Allowed, "a fresh /64 in the crowded /48 must share the aggregate's block")
	assert.Equal(t, ReasonBlocked, d.Reason)
	assert.True(t, l.AllowRequest(netip.MustParseAddr("2001:db8:1::1"), "").Allowed,
		"a neighbouring /48 must keep its own budget")
}

func TestHostSweepDoesNotRetainLongHosts(t *testing.T) {
	// Nothing ahead of the limiter bounds the Host header, which net/http
	// accepts up to 1 MiB. The limiter must not keep those bytes per source.
	cfg := testConfig()
	cfg.MaxHostsPerWindow = 20
	l, _ := newTestLimiter(t, cfg)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := range cfg.MaxHostsPerWindow {
		host := strings.Repeat("a", 1<<20) + strconv.Itoa(i) + ".example.com"
		require.True(t, l.AllowRequest(client, host).Allowed, "hosts within the budget must be allowed")
	}
	runtime.GC()
	runtime.ReadMemStats(&after)

	retained := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	assert.Less(t, retained, int64(4<<20), "tracking %d long hosts must not retain their bytes", cfg.MaxHostsPerWindow)
	assert.False(t, l.AllowRequest(client, "another.example.com").Allowed, "the host budget must still apply")
}

func TestObserveModeMatchesEnforceBlocks(t *testing.T) {
	// A request enforce mode would refuse never reaches the inner handlers,
	// so observe mode must not count the miss those handlers flag for it.
	blocksIn := func(mode Mode) int {
		cfg := testConfig()
		cfg.Mode = mode
		cfg.MaxHostsPerWindow = 1
		cfg.MissLimit = 2
		var blocks int
		l, _ := newTestLimiter(t, cfg, WithBlockHook(func(BlockEvent) { blocks++ }))
		handler := l.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host != "a.example.com" {
				MarkMiss(r.Context(), MissUnknownHost)
			}
			w.WriteHeader(http.StatusOK)
		}), HTTPOptions{ClientIP: func(*http.Request) netip.Addr { return client }})
		for _, host := range []string{"a.example.com", "b.example.com"} {
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil))
		}
		return blocks
	}

	enforce := blocksIn(ModeEnforce)
	assert.Equal(t, enforce, blocksIn(ModeObserve), "observe mode must report the blocks enforce mode would start")
}

func TestHostBudgetDoesNotPreallocate(t *testing.T) {
	// The host budget is operator configured with no upper bound, so sizing
	// the per-source table from it would allocate the whole budget up front.
	cfg := testConfig()
	cfg.MaxHostsPerWindow = 1 << 20
	l, _ := newTestLimiter(t, cfg)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	require.True(t, l.AllowRequest(client, "a.example.com").Allowed, "the first host must be allowed")
	runtime.GC()
	runtime.ReadMemStats(&after)

	retained := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	assert.Less(t, retained, int64(1<<20), "tracking one host must not allocate for the whole budget")
	assert.True(t, l.AllowRequest(client, "b.example.com").Allowed, "the next host must still be allowed")
}

func TestSlowRateDoesNotRefillByForgetting(t *testing.T) {
	// At this rate the bucket takes longer to refill than a Duration can
	// hold. The source must stay tracked instead of being forgotten after
	// the fallback idle TTL and handed a fresh burst.
	cfg := testConfig()
	cfg.RequestRate = 1e-12
	cfg.RequestBurst = 1
	l, now := newTestLimiter(t, cfg)

	require.True(t, l.AllowRequest(client, "").Allowed, "the burst must be allowed")
	d := l.AllowRequest(client, "")
	require.False(t, d.Allowed, "a request past the burst must be refused")
	assert.Greater(t, d.RetryAfter, 24*time.Hour, "the retry hint must reflect the slow refill")

	*now = now.Add(24 * time.Hour)
	assert.False(t, l.AllowRequest(client, "").Allowed, "an idle day must not reset the source's bucket")
}

func TestAggregateConnectionSurvivesChildEviction(t *testing.T) {
	// A /64 first seen while its /48 was full holds its connection on the /48
	// entry. Once the /48's idle children expire, that /64 must not get a
	// fresh entry of its own while the connection is still open.
	cfg := testConfig()
	cfg.MaxConnsPerSource = 1
	l, now := newTestLimiter(t, cfg)

	for i := range maxSourcesPerAggregate {
		addr := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 5, 0, byte(i), 15: 1})
		release, ok := l.AcquireConn(addr)
		require.True(t, ok, "child %d must be admitted", i)
		release()
	}
	late := netip.MustParseAddr("2001:db8:5:1000::1")
	release, ok := l.AcquireConn(late)
	require.True(t, ok, "the first connection past the /48's capacity must be admitted on the /48")
	defer release()

	*now = now.Add(l.idleTTL + cleanupInterval)
	other, ok := l.AcquireConn(netip.MustParseAddr("198.51.100.9"))
	require.True(t, ok, "an unrelated source must be admitted")
	other()

	_, ok = l.AcquireConn(late)
	assert.False(t, ok, "the /64's open connection must still count against its limit")
}
