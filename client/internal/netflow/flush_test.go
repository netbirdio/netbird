package netflow

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/netbirdio/netbird/client/internal/netflow/store"
	nftypes "github.com/netbirdio/netbird/client/internal/netflow/types"
)

func TestHeartbeatFlush_OnHeartbeat(t *testing.T) {
	tests := []struct {
		name         string
		interval     time.Duration
		period       time.Duration
		wantEvery    int
		wantFallback time.Duration
	}{
		{name: "interval equals the period", interval: time.Minute, period: time.Minute, wantEvery: 1, wantFallback: 70 * time.Second},
		{name: "interval below the period", interval: 30 * time.Second, period: time.Minute, wantEvery: 1, wantFallback: 70 * time.Second},
		{name: "interval of five periods", interval: 5 * time.Minute, period: time.Minute, wantEvery: 5, wantFallback: 310 * time.Second},
		{name: "interval between two periods rounds up", interval: 90 * time.Second, period: time.Minute, wantEvery: 2, wantFallback: 130 * time.Second},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			schedule := heartbeatFlush{interval: tc.interval}
			for round := 0; round < 2; round++ {
				for beat := 1; beat < tc.wantEvery; beat++ {
					due, fallback := schedule.onHeartbeat(tc.period)
					assert.False(t, due, "round %d, heartbeat %d is not due", round, beat)
					assert.Zero(t, fallback)
				}
				due, fallback := schedule.onHeartbeat(tc.period)
				assert.True(t, due, "round %d, heartbeat %d is due", round, tc.wantEvery)
				assert.Equal(t, tc.wantFallback, fallback, "the ticker waits for the next due heartbeat plus the margin")
			}
		})
	}
}

func TestHeartbeatFlush_HeartbeatOnStockStreamIsIgnored(t *testing.T) {
	schedule := heartbeatFlush{interval: 5 * time.Minute}
	for range 4 {
		due, _ := schedule.onHeartbeat(time.Minute)
		assert.False(t, due)
	}

	due, fallback := schedule.onHeartbeat(0)
	assert.False(t, due, "a heartbeat after the stream went stock is not due")
	assert.Zero(t, fallback)

	due, _ = schedule.onHeartbeat(time.Minute)
	assert.True(t, due, "the ignored heartbeat does not count")
}

func TestStartSender_HeartbeatAfterStreamWentStock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		flushes := &flushRecorder{}
		source := newFakeHeartbeats(time.Minute)
		m := &Manager{logger: flushes, eventsWithoutAcks: store.NewMemoryStore()}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		start := time.Now()
		go m.startSender(ctx, source, time.Minute)

		time.Sleep(30 * time.Second)
		source.beats <- struct{}{}
		synctest.Wait()

		// The stream reconnects to a receiver that answers stock, and the
		// sender reads a heartbeat signalled on the previous stream.
		source.period.Store(0)
		time.Sleep(20 * time.Second)
		source.beats <- struct{}{}
		synctest.Wait()

		time.Sleep(time.Until(start.Add(170 * time.Second)))
		synctest.Wait()

		// The ticker set at the last due heartbeat fires a period plus the
		// margin later, then every interval.
		assert.Equal(t, []time.Duration{30 * time.Second, 100 * time.Second, 160 * time.Second}, flushes.since(start))
	})
}

func TestStartSender(t *testing.T) {
	const period = time.Minute

	tests := []struct {
		name     string
		interval time.Duration
		// beats are the times after the start at which a receiver heartbeat
		// arrives.
		beats []time.Duration
		until time.Duration
		// want are the times after the start at which the events are flushed.
		want []time.Duration
	}{
		{
			name:     "stock stream flushes on the ticker",
			interval: time.Minute,
			until:    200 * time.Second,
			want:     []time.Duration{60 * time.Second, 120 * time.Second, 180 * time.Second},
		},
		{
			name:     "aligned stream flushes on each heartbeat, the ticker on missing ones",
			interval: time.Minute,
			beats:    []time.Duration{30 * time.Second, 90 * time.Second, 150 * time.Second},
			until:    300 * time.Second,
			// the ticker fires a period plus the margin after the last
			// heartbeat, then every interval.
			want: []time.Duration{30 * time.Second, 90 * time.Second, 150 * time.Second, 220 * time.Second, 280 * time.Second},
		},
		{
			name:     "long interval flushes on every fifth heartbeat",
			interval: 5 * time.Minute,
			beats: []time.Duration{
				10 * time.Second, 70 * time.Second, 130 * time.Second, 190 * time.Second, 250 * time.Second,
				310 * time.Second, 370 * time.Second, 430 * time.Second, 490 * time.Second, 550 * time.Second,
			},
			until: 900 * time.Second,
			want:  []time.Duration{250 * time.Second, 550 * time.Second, 860 * time.Second},
		},
		{
			name:     "ticker flush restarts the heartbeat count",
			interval: 5 * time.Minute,
			beats: []time.Duration{
				10 * time.Second, 70 * time.Second, 130 * time.Second,
				310 * time.Second, 370 * time.Second, 430 * time.Second, 490 * time.Second, 550 * time.Second,
			},
			until: 600 * time.Second,
			want:  []time.Duration{300 * time.Second, 550 * time.Second},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				flushes := &flushRecorder{}
				source := newFakeHeartbeats(period)
				m := &Manager{logger: flushes, eventsWithoutAcks: store.NewMemoryStore()}

				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				start := time.Now()
				go m.startSender(ctx, source, tc.interval)

				for _, beat := range tc.beats {
					time.Sleep(time.Until(start.Add(beat)))
					source.beats <- struct{}{}
					synctest.Wait()
				}
				time.Sleep(time.Until(start.Add(tc.until)))
				synctest.Wait()

				assert.Equal(t, tc.want, flushes.since(start))
			})
		})
	}
}

// flushRecorder is a flow logger that records when the events are flushed.
type flushRecorder struct {
	mu    sync.Mutex
	times []time.Time
}

func (f *flushRecorder) ResetAggregationWindow() nftypes.FlowEventAggregator {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.times = append(f.times, time.Now())
	return emptyAggregator{}
}

func (f *flushRecorder) since(start time.Time) []time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	var offsets []time.Duration
	for _, flushed := range f.times {
		offsets = append(offsets, flushed.Sub(start))
	}
	return offsets
}

func (f *flushRecorder) StoreEvent(nftypes.EventFields) {}
func (f *flushRecorder) Close()                         {}
func (f *flushRecorder) Enable()                        {}
func (f *flushRecorder) UpdateConfig(bool, bool)        {}

type emptyAggregator struct{}

func (emptyAggregator) ResetAggregationWindow() nftypes.FlowEventAggregator { return emptyAggregator{} }
func (emptyAggregator) GetAggregatedEvents() []*nftypes.Event               { return nil }

// fakeHeartbeats is a flow client on an aligned stream with a fixed period.
type fakeHeartbeats struct {
	beats  chan struct{}
	period atomic.Int64
}

func newFakeHeartbeats(period time.Duration) *fakeHeartbeats {
	f := &fakeHeartbeats{beats: make(chan struct{}, 1)}
	f.period.Store(int64(period))
	return f
}

func (f *fakeHeartbeats) Heartbeats() <-chan struct{} { return f.beats }

func (f *fakeHeartbeats) AlignedPeriod() time.Duration { return time.Duration(f.period.Load()) }
