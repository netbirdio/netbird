package pqkem

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// attachedContexts is a root context that counts the child contexts still attached to it.
// It hides the parent's cancelCtx behind Value and implements AfterFunc, so
// context.WithCancel registers each child through AfterFunc and unregisters it when the
// child is cancelled.
type attachedContexts struct {
	context.Context
	attached atomic.Int64
}

func (c *attachedContexts) Value(any) any { return nil }

func (c *attachedContexts) AfterFunc(f func()) func() bool {
	c.attached.Add(1)
	stop := context.AfterFunc(c.Context, f)
	var once sync.Once
	return func() bool {
		once.Do(func() { c.attached.Add(-1) })
		return stop()
	}
}

type noopCallbacks struct{}

func (noopCallbacks) OnNewPSKReady(RemoteID, uint64, PSK) error { return nil }
func (noopCallbacks) OnRekeyFailed(RemoteID) error              { return nil }

type failingApplyCallbacks struct{ noopCallbacks }

func (failingApplyCallbacks) OnNewPSKReady(RemoteID, uint64, PSK) error {
	return errors.New("program the PSK")
}

// An initiator exchange derives a context from the manager's root context, which keeps it
// registered until it is cancelled. Every way an exchange can fail must release it, or a
// router whose peers keep failing to complete an exchange grows without bound.
func TestFailedExchangesReleaseTheirContext(t *testing.T) {
	const peer = RemoteID("a")

	// "zzz" sorts after the peer, so the local side is the initiator.
	newManager := func(t *testing.T, cb CallbackHandler) (*Manager, *attachedContexts) {
		m := NewManager("zzz", cb, nil)
		root := &attachedContexts{Context: m.rootCtx}
		m.rootCtx = root
		t.Cleanup(m.Stop)
		return m, root
	}

	startExchange := func(t *testing.T, m *Manager, root *attachedContexts) (ExchangeID, *OfferMsg) {
		raw, err := m.SignalOffer(peer)
		require.NoError(t, err)
		require.Equal(t, int64(1), root.attached.Load(), "a pending exchange holds its context")

		_, msg, err := Decode(raw)
		require.NoError(t, err)
		offer := msg.(*OfferMsg)
		return offer.ExchangeID, offer
	}

	exchangeDropped := func(m *Manager) bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.exchanges[peer] == nil
	}

	answerTo := func(t *testing.T, id ExchangeID, offer *OfferMsg) []byte {
		kemAnswer, _, err := Respond(offer.KEMOffer, Binding{LocalID: []byte(peer), RemoteID: []byte("zzz")})
		require.NoError(t, err)
		raw, err := (&AnswerMsg{ExchangeID: id, KEMAnswer: kemAnswer}).Encode()
		require.NoError(t, err)
		return raw
	}

	t.Run("no answer before the deadline", func(t *testing.T) {
		m, root := newManager(t, noopCallbacks{})
		m.retryInterval = time.Millisecond
		m.maxRetries = 1

		startExchange(t, m, root)

		require.Eventually(t, func() bool { return exchangeDropped(m) }, 5*time.Second, time.Millisecond,
			"the exchange must time out")
		require.Zero(t, root.attached.Load(), "a timed-out exchange must release its context")
	})

	t.Run("answer that cannot be finished", func(t *testing.T) {
		m, root := newManager(t, noopCallbacks{})
		id, _ := startExchange(t, m, root)

		// An all-zero answer carries a low-order X25519 point, so Finish rejects it.
		raw, err := (&AnswerMsg{ExchangeID: id, KEMAnswer: make([]byte, AnswerSize)}).Encode()
		require.NoError(t, err)

		require.Error(t, m.SignalOnAnswer(peer, raw), "Finish must reject the answer")
		require.True(t, exchangeDropped(m), "a failed Finish must drop the exchange")
		require.Zero(t, root.attached.Load(), "a failed Finish must release the exchange's context")
	})

	t.Run("answer whose key cannot be applied", func(t *testing.T) {
		m, root := newManager(t, failingApplyCallbacks{})
		id, offer := startExchange(t, m, root)

		require.Error(t, m.SignalOnAnswer(peer, answerTo(t, id, offer)), "applying the PSK must fail")
		require.True(t, exchangeDropped(m), "a failed apply must drop the exchange")
		require.Zero(t, root.attached.Load(), "a failed apply must release the exchange's context")
	})

	t.Run("converged exchange is released when the next one replaces it", func(t *testing.T) {
		m, root := newManager(t, noopCallbacks{})
		id, offer := startExchange(t, m, root)

		require.NoError(t, m.SignalOnAnswer(peer, answerTo(t, id, offer)))
		require.Equal(t, int64(1), root.attached.Load(), "a converged exchange waits for the next rekey")

		m.OnDataPathRekeyed(peer, 0)
		require.Equal(t, int64(1), root.attached.Load(), "the chained exchange replaces the converged one")
	})
}
