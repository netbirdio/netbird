package pqkem

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A rotation runs over the data path, so its answer must come back there. Delivering it
// over signalling must not complete the exchange: the same answer, delivered on the data
// path afterwards, still does.
func TestTransportBinding_RotationAnswerOverSignalDropped(t *testing.T) {
	dA, dB, wgA, wgB, lbB := pair(t)
	defer dA.Stop()
	defer dB.Stop()

	bootstrap(t, dA, dB)
	psk1 := wgB.psk("aaaa")
	require.NotEqual(t, PSK{}, psk1)

	// Keep B's retransmits off the wire so the test alone decides the channel.
	lbB.drop.Store(true)

	dB.mu.Lock()
	prevID := dB.exchanges["aaaa"].id
	dB.mu.Unlock()

	offerBytes, err := dB.startExchangeTest("aaaa", false, prevID)
	require.NoError(t, err)
	_, msg, err := Decode(offerBytes)
	require.NoError(t, err)
	answerBytes, err := dA.processOffer("bbbb", msg.(*OfferMsg), viaDataPathLabel, psk1[:])
	require.NoError(t, err)
	require.NotNil(t, answerBytes)

	require.NoError(t, dB.SignalOnAnswer("aaaa", answerBytes))
	assert.Equal(t, psk1, wgB.psk("aaaa"), "a rotation answer delivered over signal must not change the PSK")

	_, amsg, err := Decode(answerBytes)
	require.NoError(t, err)
	require.NoError(t, dB.processAnswer("aaaa", amsg.(*AnswerMsg), viaDataPathLabel))
	assert.NotEqual(t, psk1, wgB.psk("aaaa"), "the same answer over the data path must complete the rotation")
	assert.Equal(t, wgA.psk("bbbb"), wgB.psk("aaaa"), "both sides must converge on the rotated PSK")
}

// A bootstrap runs over signalling, so its answer must come back there too.
func TestTransportBinding_BootstrapAnswerOverDataPathDropped(t *testing.T) {
	dA, dB, wgA, wgB, _ := pair(t)
	defer dA.Stop()
	defer dB.Stop()

	offer, err := dB.SignalOffer("aaaa")
	require.NoError(t, err)
	answer, err := dA.SignalOnOffer("bbbb", offer)
	require.NoError(t, err)
	_, amsg, err := Decode(answer)
	require.NoError(t, err)

	require.NoError(t, dB.processAnswer("aaaa", amsg.(*AnswerMsg), viaDataPathLabel))
	assert.Equal(t, PSK{}, wgB.psk("aaaa"), "a bootstrap answer delivered on the data path must not set a PSK")

	require.NoError(t, dB.SignalOnAnswer("aaaa", answer))
	assert.Equal(t, wgA.psk("bbbb"), wgB.psk("aaaa"), "the same answer over signal must complete the bootstrap")
}

// Signalling only carries bootstraps. A rotation offer (non-zero AckID) arriving there is
// refused with an error marker and derives no PSK.
func TestTransportBinding_RotationOfferOverSignalRefused(t *testing.T) {
	wgA := newFakeWG()
	dA := NewManager("aaaa", wgA, nil)
	dA.Start(&loopback{ep: epA, sw: newSwitch()})
	defer dA.Stop()

	init, err := NewInitiator()
	require.NoError(t, err)
	var ack ExchangeID
	ack[0] = 1
	id, err := newExchangeID()
	require.NoError(t, err)
	offerBytes, err := (&OfferMsg{ExchangeID: id, AckID: ack, KEMOffer: init.Offer()}).Encode()
	require.NoError(t, err)

	answer, err := dA.SignalOnOffer("bbbb", offerBytes)
	assert.Error(t, err, "a rotation offer over signal must be refused")
	typ, _, decErr := Decode(answer)
	require.NoError(t, decErr)
	assert.Equal(t, MsgError, typ, "the refusal must be an error marker, not an empty answer")
	assert.Equal(t, PSK{}, wgA.psk("bbbb"), "a refused offer must not derive a PSK")
}
