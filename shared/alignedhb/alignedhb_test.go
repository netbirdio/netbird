package alignedhb

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/relay/messages"
)

func TestSupportedOnlyOnMobile(t *testing.T) {
	for goos, want := range map[string]bool{
		"ios": true, "android": true,
		"darwin": false, "linux": false, "windows": false, "freebsd": false, "js": false,
	} {
		assert.Equal(t, want, supportedOn(goos), "goos %s", goos)
	}
}

func TestPeriodSeconds(t *testing.T) {
	assert.Equal(t, uint32(60), PeriodSeconds(60*time.Second))
	assert.Equal(t, uint32(60), PeriodSeconds(60*time.Second+999*time.Millisecond), "rounds down")
	assert.Equal(t, uint32(0), PeriodSeconds(-time.Second))
	assert.Equal(t, ^uint32(0), PeriodSeconds(time.Duration(1<<62)), "saturates")
}

func TestClampPeriod(t *testing.T) {
	for in, want := range map[time.Duration]time.Duration{
		0:                 MinPeriod,
		-time.Second:      MinPeriod,
		29 * time.Second:  MinPeriod,
		30 * time.Second:  MinPeriod,
		60 * time.Second:  60 * time.Second,
		300 * time.Second: MaxPeriod,
		301 * time.Second: MaxPeriod,
		time.Hour:         MaxPeriod,
	} {
		assert.Equal(t, want, ClampPeriod(in), "period %s", in)
	}
}

// TestPhaseSharedVector pins the phase every side must derive for one peer.
// The want values were computed from the contract formula with an independent
// SHA-256 tool, not from this package.
func TestPhaseSharedVector(t *testing.T) {
	peer := messages.HashID("test-key-1")
	assert.Equal(t, 43819*time.Millisecond, Phase(peer, 60*time.Second))
	assert.Equal(t, 13819*time.Millisecond, Phase(peer, 30*time.Second))

	other := messages.HashID("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	assert.Equal(t, 57888*time.Millisecond, Phase(other, 60*time.Second))
	assert.NotEqual(t, Phase(peer, 60*time.Second), Phase(other, 60*time.Second))
}

func TestPhaseBounds(t *testing.T) {
	peer := messages.HashID("test-key-1")
	for _, period := range []time.Duration{30 * time.Second, 60 * time.Second, 300 * time.Second, time.Second, time.Millisecond} {
		phase := Phase(peer, period)
		assert.GreaterOrEqual(t, phase, time.Duration(0), "period %s", period)
		assert.Less(t, phase, period, "period %s", period)
		assert.Zero(t, phase%time.Millisecond, "whole milliseconds, period %s", period)
	}
	assert.Zero(t, Phase(peer, 0), "zero period")
	assert.Zero(t, Phase(peer, 500*time.Microsecond), "sub-millisecond period")
}

func TestMetadataValueRoundTrip(t *testing.T) {
	v := MetadataValue(60 * time.Second)
	assert.Equal(t, "period=60", v)
	got, err := ParseMetadataValue(v)
	require.NoError(t, err)
	assert.Equal(t, 60*time.Second, got)
}

// TestParseMetadataValueIgnoresLaterFields covers the contract rule that
// fields after the period and ";" are ignored, room for a later release.
func TestParseMetadataValueIgnoresLaterFields(t *testing.T) {
	for _, v := range []string{"period=60;", "period=60;phase=1", "period=60;period=30", "period=60;;x=" + strings.Repeat("9", 4096)} {
		got, err := ParseMetadataValue(v)
		require.NoError(t, err, v)
		assert.Equal(t, 60*time.Second, got, v)
	}
}

// TestParseMetadataValueRejects covers the contract rule that any value other
// than "period=<s>" leaves the stream stock.
func TestParseMetadataValueRejects(t *testing.T) {
	for name, v := range map[string]string{
		"empty":           "",
		"no period":       "phase=1",
		"zero period":     "period=0",
		"negative period": "period=-1",
		"signed period":   "period=+60",
		"period too big":  "period=65536",
		"period not int":  "period=1.5",
		"empty period":    "period=",
		"other text":      "period=60x",
		"bad period, sep": "period=60x;phase=1",
		"empty, sep":      "period=;phase=1",
		"space":           "period= 60",
		"space before ;":  "period=60 ;phase=1",
		"upper case key":  "PERIOD=60",
		"very long":       "period=" + strings.Repeat("9", 4096),
	} {
		_, err := ParseMetadataValue(v)
		assert.Error(t, err, "case %q: %q", name, v)
	}
}

func TestParseMetadataValueDoesNotClamp(t *testing.T) {
	got, err := ParseMetadataValue("period=5")
	require.NoError(t, err)
	assert.Equal(t, 5*time.Second, got, "clamping is the caller's job")
	assert.Equal(t, MinPeriod, ClampPeriod(got))
}

func TestNextDelay(t *testing.T) {
	period := 60 * time.Second
	base := time.UnixMilli(1_700_000_040_000) // offset 0 inside a 60 s period

	assert.Equal(t, 5*time.Second, NextDelay(period, 5*time.Second, base))
	assert.Equal(t, period, NextDelay(period, 0, base), "a fire exactly now moves to the next period")
	assert.Equal(t, 500*time.Microsecond, NextDelay(period, time.Second, base.Add(999500*time.Microsecond)))
	assert.Equal(t, 59*time.Second, NextDelay(period, 0, base.Add(time.Second)))
	assert.Equal(t, time.Millisecond, NextDelay(0, 0, base), "sub-millisecond period cannot divide by zero")
}

// The Ticker tests run inside synctest.Test: the timer runs on the bubble's
// fake clock, so every fire is checked exactly. The bubble clock starts on a
// period boundary.

func TestTickerFiresOnPhase(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		period := 60 * time.Second
		phase := 5 * time.Second
		origin := time.Now()
		require.Zero(t, origin.UnixMilli()%period.Milliseconds(), "the bubble clock starts on a period boundary")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		// Start in the middle of a period, after this period's phase.
		time.Sleep(17 * time.Second)
		tick := Ticker(ctx, period, phase, time.Now)
		for i, want := range []time.Duration{65 * time.Second, 125 * time.Second, 185 * time.Second} {
			f := <-tick
			assert.Equal(t, want, f.Sub(origin), "fire %d", i)
		}
	})
}

func TestTickerStopsWithContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		period := 60 * time.Second
		ctx, cancel := context.WithCancel(context.Background())
		tick := Ticker(ctx, period, 0, time.Now)
		cancel()
		time.Sleep(3 * period)
		select {
		case f := <-tick:
			t.Fatalf("ticker fired after cancel at %s", f)
		default:
		}
	})
}

// TestTickerKeepsOneTickForLateReader covers the one-tick buffer: a reader
// that was busy over two fires must still get the first one, and only that.
func TestTickerKeepsOneTickForLateReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		period := 60 * time.Second
		origin := time.Now()
		require.Zero(t, origin.UnixMilli()%period.Milliseconds(), "the bubble clock starts on a period boundary")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		tick := Ticker(ctx, period, 0, time.Now)
		// Fires at 60 s and 120 s happen while the reader sleeps.
		time.Sleep(2*period + period/2)

		select {
		case f := <-tick:
			assert.Equal(t, period, f.Sub(origin), "the first unread tick must wait for the reader")
		default:
			t.Fatal("a tick that fired while the reader was busy must wait for it")
		}
		select {
		case f := <-tick:
			t.Fatalf("only one unread tick must wait, got a second one from %s", f.Sub(origin))
		default:
		}
		f := <-tick
		assert.Equal(t, 3*period, f.Sub(origin), "the next fire stays on the schedule")
	})
}

// TestTickerFollowsWallClockSteps steps the wall clock of the Ticker while it
// waits for the fire at 120 s and checks every fire after it on the
// monotonic clock of the bubble. No gap may exceed one period plus
// earlyFireTolerance.
func TestTickerFollowsWallClockSteps(t *testing.T) {
	period := 60 * time.Second
	for _, tc := range []struct {
		name string
		step time.Duration
		// want are the fires after the step, measured from the start.
		want []time.Duration
	}{
		{
			// The timer fires at 120 s with the wall clock on 210 s, the
			// next slot on the wall clock is 240 s.
			name: "forward 90 s",
			step: 90 * time.Second,
			want: []time.Duration{120 * time.Second, 150 * time.Second, 210 * time.Second},
		},
		{
			// The timer fires at 120 s with the wall clock on 90 s, the
			// next slot on the wall clock is 120 s.
			name: "back 30 s",
			step: -30 * time.Second,
			want: []time.Duration{120 * time.Second, 150 * time.Second, 210 * time.Second},
		},
		{
			// Within the tolerance the fired slot stays: the timer fires
			// at 120 s with the wall clock on 119.5 s and waits for 180 s.
			name: "back 0.5 s",
			step: -500 * time.Millisecond,
			want: []time.Duration{120 * time.Second, 180500 * time.Millisecond, 240500 * time.Millisecond},
		},
		{
			// The timer fires at 120 s with the wall clock on 30 s, the
			// next slot on the wall clock is 60 s.
			name: "back 90 s",
			step: -90 * time.Second,
			want: []time.Duration{120 * time.Second, 150 * time.Second, 210 * time.Second},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				origin := time.Now()
				require.Zero(t, origin.UnixMilli()%period.Milliseconds(), "the bubble clock starts on a period boundary")
				var offset atomic.Int64
				now := func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()

				tick := Ticker(ctx, period, 0, now)
				f := <-tick
				require.Equal(t, period, f.Sub(origin), "first fire")
				// Let the Ticker arm the timer for 120 s before the step.
				synctest.Wait()
				offset.Store(int64(tc.step))

				last := f
				for i, want := range tc.want {
					f := <-tick
					assert.Equal(t, want, f.Sub(origin), "fire %d after the step", i)
					assert.LessOrEqual(t, f.Sub(last), period+earlyFireTolerance, "gap before fire %d after the step", i)
					last = f
				}
			})
		})
	}
}

// TestNextFireOnWallClock covers the slot choice after a fire. A timer early
// by clock slew moves to the next slot; any larger step back restarts from
// the wall clock, so the wait never exceeds one period.
func TestNextFireOnWallClock(t *testing.T) {
	period := 60 * time.Second
	phase := 5 * time.Second
	slot := time.UnixMilli(1_700_000_045_000) // offset 5 s inside a 60 s period

	assert.Equal(t, slot.Add(period), nextFire(period, phase, slot, slot.Add(-3*time.Millisecond)),
		"a timer that fires early must move to the next slot")
	assert.Equal(t, slot.Add(period), nextFire(period, phase, slot, slot.Add(2*time.Millisecond)),
		"a fire on time must move to the next slot")
	assert.Equal(t, slot.Add(period), nextFire(period, phase, slot, slot.Add(-earlyFireTolerance)),
		"a timer early by the tolerance must move to the next slot")
	assert.Equal(t, slot, nextFire(period, phase, slot, slot.Add(-earlyFireTolerance-time.Millisecond)),
		"a step back past the tolerance must restart from the wall clock")
	assert.Equal(t, slot, nextFire(period, phase, slot, slot.Add(-5*time.Second)),
		"a step back of 5 s must restart from the wall clock, not wait a period plus the step")
	assert.Equal(t, slot, nextFire(period, phase, slot, slot.Add(-30*time.Second)),
		"a step back of half a period must restart from the wall clock")
	assert.Equal(t, slot.Add(-period), nextFire(period, phase, slot, slot.Add(-90*time.Second)),
		"a step back of over a period must restart from the wall clock")
	assert.Equal(t, slot.Add(2*period), nextFire(period, phase, slot, slot.Add(period+time.Second)),
		"a wall clock stepped forward must skip the passed slots")
}

func TestReceiveTimeoutAndKeepAliveIdle(t *testing.T) {
	assert.Equal(t, 70*time.Second, ReceiveTimeout(time.Minute))
	assert.Equal(t, 2*time.Minute, TCPKeepAliveIdle(time.Minute))
}
