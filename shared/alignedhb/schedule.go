package alignedhb

import (
	"context"
	"time"
)

// earlyFireTolerance is how far the wall clock may be behind the slot when
// its timer fires for the fire to still count as that slot. The timer runs
// on the monotonic clock, so clock slew makes it fire a little early on the
// wall clock. A larger difference is a wall clock step back.
const earlyFireTolerance = time.Second

// NextDelay returns the time from now until the first unix millisecond
// strictly after now whose offset inside the period equals phase.
func NextDelay(period, phase time.Duration, now time.Time) time.Duration {
	p := period.Milliseconds()
	if p < 1 {
		p = 1
	}
	target := phase.Milliseconds()
	x := now.UnixMilli() + 1
	x += ((target-x)%p + p) % p
	return time.UnixMilli(x).Sub(now)
}

// Ticker returns a channel that fires on every period at phase, measured on
// the wall clock of now, until ctx is done. Each fire is computed from the
// clock, so the schedule does not drift. The channel holds one unread tick:
// a late reader still gets it, and ticks that fire while it waits are dropped.
func Ticker(ctx context.Context, period, phase time.Duration, now func() time.Time) <-chan time.Time {
	ch := make(chan time.Time, 1)
	go func() {
		start := now().Round(0)
		target := start.Add(NextDelay(period, phase, start))
		t := time.NewTimer(target.Sub(start))
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case fired := <-t.C:
				select {
				case ch <- fired:
				default:
				}
				// One reading for both, so a clock step between two
				// readings cannot stretch the wait.
				n := now().Round(0)
				target = nextFire(period, phase, target, n)
				t.Reset(target.Sub(n))
			}
		}
	}()
	return ch
}

// nextFire returns the slot after the one that fired at slot. Both times are
// read on the wall clock only, because the phase lives on the wall clock. A
// timer that fires early by up to earlyFireTolerance moves to the next slot.
// Any other position of the wall clock restarts the schedule from now: after
// a step back the next fire comes at most one period after this one, not one
// period plus the step.
func nextFire(period, phase time.Duration, slot, now time.Time) time.Time {
	slot, now = slot.Round(0), now.Round(0)
	base := now
	if early := slot.Sub(now); early > 0 && early <= earlyFireTolerance && early < period {
		base = slot
	}
	return base.Add(NextDelay(period, phase, base))
}
