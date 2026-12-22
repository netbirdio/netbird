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

// A failed initiator exchange must release its context. Each exchange derives one from
// the manager's root context, which keeps it registered until it is cancelled, so a
// router whose peers repeatedly fail to complete an exchange would grow without bound.
func TestFailedExchangesDoNotRetainContexts(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates tens of thousands of KEM offers")
	}

	const (
		peers     = 345
		exchanges = 10000
		maxGrowth = 1 << 20
	)

	tests := []struct {
		name string
		// retry is the manager's retransmit interval, so the deadline is twice this.
		retry time.Duration
		// fail ends the exchange the manager just started for id.
		fail func(t *testing.T, m *Manager, id RemoteID)
	}{
		{
			name:  "no answer before the deadline",
			retry: time.Millisecond,
			// The retransmit loop drops the exchange on its own; by the time the peer comes
			// around again it is gone.
			fail: func(*testing.T, *Manager, RemoteID) {},
		},
		{
			name:  "answer that cannot be finished",
			retry: time.Minute,
			fail: func(t *testing.T, m *Manager, id RemoteID) {
				// An all-zero answer carries a low-order X25519 point, so Finish rejects it.
				answer, err := (&AnswerMsg{ExchangeID: currentExchangeID(m, id), KEMAnswer: make([]byte, AnswerSize)}).Encode()
				require.NoError(t, err)
				require.Error(t, m.SignalOnAnswer(id, answer), "Finish must reject the answer")
				require.True(t, exchangeGone(m, id), "a failed Finish must drop the exchange")
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := NewManager("zzz", noopCallbacks{}, nil)
			m.retryInterval = tc.retry
			m.maxRetries = 1
			t.Cleanup(m.Stop)

			// SignalOffer returns the stored offer while a bootstrap awaits its answer, so a
			// peer is only offered again once its previous exchange is gone. "zzz" sorts after
			// every peer ID, so the local side is always the initiator.
			run := func(n int) {
				for i := range n {
					id := RemoteID(fmt.Sprintf("a%d", i%peers))
					waitExchangeGone(t, m, id)
					_, err := m.SignalOffer(id)
					require.NoError(t, err)
					tc.fail(t, m, id)
				}
				for i := range peers {
					waitExchangeGone(t, m, RemoteID(fmt.Sprintf("a%d", i)))
				}
			}

			run(peers)
			before := settledHeapBytes()

			run(exchanges)
			after := settledHeapBytes()

			growth := int64(after) - int64(before)
			require.Less(t, growth, int64(maxGrowth), "heap grew by %d bytes over %d failed exchanges", growth, exchanges)
		})
	}
}

func waitExchangeGone(t *testing.T, m *Manager, id RemoteID) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !exchangeGone(m, id) {
		require.True(t, time.Now().Before(deadline), "exchange for %s did not time out", id)
		time.Sleep(200 * time.Microsecond)
	}
}

func exchangeGone(m *Manager, id RemoteID) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.exchanges[id] == nil
}

func currentExchangeID(m *Manager, id RemoteID) ExchangeID {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ex := m.exchanges[id]; ex != nil {
		return ex.id
	}
	return ExchangeID{}
}
