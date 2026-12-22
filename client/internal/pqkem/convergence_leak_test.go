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
		peers     = 345
		exchanges = 20000
		maxGrowth = 2 << 20
	)

	// SignalOffer returns the stored offer while a bootstrap awaits its answer, so a peer
	// is only offered again once its previous exchange has timed out and been dropped.
	exchangeGone := func(id RemoteID) bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.exchanges[id] == nil
	}

	// "zzz" sorts after every peer ID below, so the local side is always the initiator.
	offer := func(i int) {
		id := RemoteID(fmt.Sprintf("a%d", i%peers))
		require.Eventually(t, func() bool { return exchangeGone(id) }, 5*time.Second, time.Millisecond,
			"exchange for %s must time out before it is offered again", id)
		_, err := m.SignalOffer(id)
		require.NoError(t, err)
	}

	settle := func() {
		for i := 0; i < peers; i++ {
			id := RemoteID(fmt.Sprintf("a%d", i))
			require.Eventually(t, func() bool { return exchangeGone(id) }, 5*time.Second, time.Millisecond)
		}
	}

	for i := 0; i < peers; i++ {
		offer(i)
	}
	settle()
	before := settledHeapBytes()

	for i := 0; i < exchanges; i++ {
		offer(i)
	}
	settle()
	after := settledHeapBytes()

	growth := int64(after) - int64(before)
	require.Less(t, growth, int64(maxGrowth), "heap grew by %d bytes over %d timed-out exchanges", growth, exchanges)
}
