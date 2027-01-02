package pqkem

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// supersedingCallbacks runs onApply when a PSK is handed to the host, without the
// manager's lock held, and counts the failures reported through OnRekeyFailed.
type supersedingCallbacks struct {
	onApply     func() error
	rekeyFailed atomic.Int32
}

func (c *supersedingCallbacks) OnNewPSKReady(RemoteID, uint64, PSK) error { return c.onApply() }

func (c *supersedingCallbacks) OnRekeyFailed(RemoteID) error {
	c.rekeyFailed.Add(1)
	return nil
}

func currentExchangeID(m *Manager, peer RemoteID) ExchangeID {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ex := m.exchanges[peer]; ex != nil {
		return ex.id
	}
	return ExchangeID{}
}

func decodeOffer(t *testing.T, raw []byte) *OfferMsg {
	t.Helper()
	typ, msg, err := Decode(raw)
	require.NoError(t, err)
	require.Equal(t, MsgOffer, typ)
	return msg.(*OfferMsg)
}

// A failure to apply the PSK of an exchange that a newer one has already replaced says
// nothing about the newer exchange: it must neither count against the peer nor trigger
// the recovery the host runs on OnRekeyFailed, which would tear the newer one down.
func TestSupersededExchangeFailureIsIgnored(t *testing.T) {
	applyErr := errors.New("program the PSK")

	t.Run("initiator", func(t *testing.T) {
		const peer = RemoteID("a")

		cb := &supersedingCallbacks{}
		m := NewManager("zzz", cb, nil)
		m.maxRekeyFailures = 1
		t.Cleanup(m.Stop)

		raw, err := m.SignalOffer(peer)
		require.NoError(t, err)
		offer := decodeOffer(t, raw)

		kemAnswer, _, err := Respond(offer.KEMOffer, Binding{LocalID: []byte(peer), RemoteID: []byte("zzz")})
		require.NoError(t, err)
		answer, err := (&AnswerMsg{ExchangeID: offer.ExchangeID, KEMAnswer: kemAnswer}).Encode()
		require.NoError(t, err)

		// While the host applies the PSK of the first exchange, a signal re-bootstrap
		// replaces it.
		var newer ExchangeID
		cb.onApply = func() error {
			raw, err := m.SignalOffer(peer)
			require.NoError(t, err)
			newer = decodeOffer(t, raw).ExchangeID
			return applyErr
		}

		require.ErrorIs(t, m.SignalOnAnswer(peer, answer), applyErr)

		assert.Zero(t, cb.rekeyFailed.Load(), "the replaced exchange's failure must not raise recovery")
		assert.Equal(t, newer, currentExchangeID(m, peer), "the newer exchange must stay in flight")
		m.mu.Lock()
		defer m.mu.Unlock()
		assert.Zero(t, m.failures[peer], "the replaced exchange's failure must not count against the peer")
	})

	t.Run("responder", func(t *testing.T) {
		const peer = RemoteID("zzz")

		cb := &supersedingCallbacks{}
		// "a" sorts before the peer, so the local side is the responder.
		m := NewManager("a", cb, nil)
		m.maxRekeyFailures = 1
		t.Cleanup(m.Stop)

		firstInitiator := NewManager("zzz", noopCallbacks{}, nil)
		t.Cleanup(firstInitiator.Stop)
		secondInitiator := NewManager("zzz", noopCallbacks{}, nil)
		t.Cleanup(secondInitiator.Stop)

		first, err := firstInitiator.SignalOffer("a")
		require.NoError(t, err)
		second, err := secondInitiator.SignalOffer("a")
		require.NoError(t, err)

		// While the host applies the PSK of the first offer, the peer's next offer
		// replaces its exchange.
		calls := 0
		cb.onApply = func() error {
			calls++
			if calls > 1 {
				return nil
			}
			_, err := m.SignalOnOffer(peer, second)
			require.NoError(t, err)
			return applyErr
		}

		_, err = m.SignalOnOffer(peer, first)
		require.ErrorIs(t, err, applyErr)

		assert.Zero(t, cb.rekeyFailed.Load(), "the replaced exchange's failure must not raise recovery")
		assert.Equal(t, decodeOffer(t, second).ExchangeID, currentExchangeID(m, peer), "the newer exchange must stay in flight")
	})
}
