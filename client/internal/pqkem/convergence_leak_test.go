package pqkem

import (
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type noopCallbacks struct{}

func (noopCallbacks) OnNewPSKReady(RemoteID, uint64, PSK) error { return nil }
func (noopCallbacks) OnRekeyFailed(RemoteID) error              { return nil }

func settledHeapBytes() uint64 {
	runtime.GC()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc
}

// A timed-out exchange must release its context. Each exchange derives one from the
// manager's root context, which keeps it registered until it is cancelled, so a router
// whose peers repeatedly fail to answer would grow without bound.
func TestTimedOutExchangesDoNotRetainContexts(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates tens of thousands of KEM offers")
	}

	m := NewManager("zzz", noopCallbacks{}, nil)
	m.retryInterval = time.Millisecond
	m.maxRetries = 1
	t.Cleanup(m.Stop)

	const (
		peers      = 345
		exchanges  = 20000
		maxGrowth  = 2 << 20
		settleWait = 100 * time.Millisecond
	)

	// "zzz" sorts after every peer ID below, so the local side is always the initiator.
	offer := func(i int) {
		_, err := m.SignalOffer(RemoteID(fmt.Sprintf("a%d", i%peers)))
		require.NoError(t, err)
	}

	for i := 0; i < peers; i++ {
		offer(i)
	}
	time.Sleep(settleWait)
	before := settledHeapBytes()

	for i := 0; i < exchanges; i++ {
		offer(i)
	}
	time.Sleep(settleWait)
	after := settledHeapBytes()

	growth := int64(after) - int64(before)
	require.Less(t, growth, int64(maxGrowth), "heap grew by %d bytes over %d timed-out exchanges", growth, exchanges)
}
