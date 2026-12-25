package netflow

import (
	"time"

	"github.com/netbirdio/netbird/shared/alignedhb"
)

// heartbeatFlush decides which receiver heartbeats flush the aggregated
// events on an aligned stream, so the events leave inside the aligned burst at
// about the configured interval instead of on a ticker of their own.
type heartbeatFlush struct {
	interval time.Duration
	beats    int
}

// onHeartbeat counts a heartbeat on a stream with the given period. It reports
// whether the events are due, and if so how long the sender ticker should wait
// before it flushes on its own because the next due heartbeat did not come.
// A heartbeat read after the stream went stock (period zero) is ignored: it
// was signalled on the previous stream, and the ticker owns the stock one.
func (h *heartbeatFlush) onHeartbeat(period time.Duration) (due bool, fallback time.Duration) {
	if period <= 0 {
		return false, 0
	}
	every := h.heartbeatsPerFlush(period)
	h.beats++
	if h.beats < every {
		return false, 0
	}
	h.beats = 0
	return true, time.Duration(every)*period + alignedhb.ReceiveMargin
}

// reset restarts the count after the ticker flushed.
func (h *heartbeatFlush) reset() {
	h.beats = 0
}

// heartbeatsPerFlush returns the number of heartbeats that span at least the
// interval.
func (h *heartbeatFlush) heartbeatsPerFlush(period time.Duration) int {
	if h.interval <= period {
		return 1
	}
	return int((h.interval + period - 1) / period)
}
