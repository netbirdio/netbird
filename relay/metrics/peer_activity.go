package metrics

import (
	"sync/atomic"
	"time"
)

var activityEpoch = time.Now()

type PeerActivity struct {
	lastActive atomic.Int64
}

func NewPeerActivity() *PeerActivity {
	return &PeerActivity{}
}

func (a *PeerActivity) Mark() {
	a.lastActive.Store(int64(time.Since(activityEpoch)))
}

func (a *PeerActivity) Idle(now time.Time) bool {
	lastActive := a.lastActive.Load()
	if lastActive == 0 {
		return true
	}
	return now.Sub(activityEpoch)-time.Duration(lastActive) > idleTimeout
}
