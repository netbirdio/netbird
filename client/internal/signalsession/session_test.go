package signalsession

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	sProto "github.com/netbirdio/netbird/shared/signal/proto"
)

// nonces returns a nonce source handing out the given values in order.
func nonces(values ...uint64) func() uint64 {
	return func() uint64 {
		v := values[0]
		values = values[1:]
		return v
	}
}

func offer() *sProto.Body {
	return &sProto.Body{Type: sProto.Body_OFFER, Payload: "offer"}
}

// handshake runs the HELLO exchange between a and b by hand, a proposing first, and
// returns them in session.
func handshake(t *testing.T) (*peerSession, *peerSession) {
	t.Helper()
	a, b := &peerSession{}, &peerSession{}

	helloA := hello(a.propose(nonces(11)), 0)
	v, replyB := b.receive(helloA, nonces(22))
	require.Equal(t, drop, v, "a HELLO must never be delivered")
	require.Equal(t, uint64(22), replyB.GetSessionNonce(), "b must propose its own nonce")
	require.Equal(t, uint64(11), replyB.GetEchoNonce(), "b must echo a's nonce")

	v, confirm := a.receive(replyB, nonces())
	require.Equal(t, drop, v)
	require.True(t, a.established(), "a must switch when its nonce is echoed")
	require.NotNil(t, confirm, "a must confirm the session")

	// b's reply and its confirmation are the same HELLO, so a cannot tell whether b
	// switched: b switches now and confirms back once, and a HELLO inside the session
	// ends the exchange.
	v, back := b.receive(confirm, nonces())
	require.Equal(t, drop, v)
	require.True(t, b.established(), "b must switch on the confirmation")
	require.NotNil(t, back, "b confirms the session it switched to")
	v, none := a.receive(back, nonces())
	require.Equal(t, drop, v)
	require.Nil(t, none, "a HELLO inside the session must not be answered")
	return a, b
}

func TestHandshakeAgreesOneSession(t *testing.T) {
	a, b := handshake(t)
	assert.Equal(t, peerSession{mine: 11, theirs: 22}, *a, "a must hold its nonce and b's")
	assert.Equal(t, peerSession{mine: 22, theirs: 11}, *b, "b must hold the mirror session")
}

func TestBodyInSessionIsDeliveredOnce(t *testing.T) {
	a, b := handshake(t)
	body := offer()
	require.True(t, a.stamp(body))

	v, reply := b.receive(body, nonces())
	assert.Equal(t, deliver, v, "a body in the session must be delivered")
	assert.Nil(t, reply)

	v, reply = b.receive(body, nonces())
	assert.Equal(t, drop, v, "a replayed body must be dropped")
	assert.Nil(t, reply, "a replay inside the session must not move the session")
}

func TestOlderSequenceNumberIsDropped(t *testing.T) {
	a, b := handshake(t)
	first, second := offer(), offer()
	require.True(t, a.stamp(first))
	require.True(t, a.stamp(second))

	v, _ := b.receive(second, nonces())
	require.Equal(t, deliver, v)
	v, _ = b.receive(first, nonces())
	assert.Equal(t, drop, v, "a body below the last accepted sequence number must be dropped")
}

func TestReflectedBodyIsDropped(t *testing.T) {
	a, _ := handshake(t)
	body := offer()
	require.True(t, a.stamp(body))

	// The same body handed back to its sender: the nonces are crossed.
	v, reply := a.receive(body, nonces(33))
	assert.Equal(t, drop, v, "a reflected body must be dropped")
	assert.Equal(t, uint64(33), reply.GetSessionNonce(), "a body outside the session is answered with a new proposal")
}

func TestBodyFromAnOldSessionIsDroppedAndRekeys(t *testing.T) {
	a, b := handshake(t)
	old := offer()
	require.True(t, a.stamp(old))

	// a restarts and agrees a new session with b.
	a = &peerSession{}
	v, replyB := b.receive(hello(a.propose(nonces(44)), 0), nonces(55))
	require.Equal(t, drop, v)
	_, confirm := a.receive(replyB, nonces())
	_, _ = b.receive(confirm, nonces())
	require.Equal(t, peerSession{mine: 55, theirs: 44}, *b, "b must move to the new session")

	v, reply := b.receive(old, nonces(66))
	assert.Equal(t, drop, v, "a body of the old session must be dropped")
	assert.Equal(t, uint64(66), reply.GetSessionNonce(), "b proposes a new session to the replayed nonce")
	assert.Equal(t, peerSession{mine: 55, theirs: 44, pending: 66}, *b, "b keeps the current session until its proposal is echoed")
}

func TestCrossedHellosAgreeOneSession(t *testing.T) {
	a, b := &peerSession{}, &peerSession{}
	helloA := hello(a.propose(nonces(11)), 0)
	helloB := hello(b.propose(nonces(22)), 0)

	_, replyA := a.receive(helloB, nonces())
	_, replyB := b.receive(helloA, nonces())
	assert.Equal(t, uint64(11), replyA.GetSessionNonce(), "a must reuse its pending nonce")
	assert.Equal(t, uint64(22), replyB.GetSessionNonce(), "b must reuse its pending nonce")

	_, confirmA := a.receive(replyB, nonces())
	_, confirmB := b.receive(replyA, nonces())
	_, _ = a.receive(confirmB, nonces())
	_, _ = b.receive(confirmA, nonces())
	assert.Equal(t, peerSession{mine: 11, theirs: 22}, *a, "crossed HELLOs must converge for a")
	assert.Equal(t, peerSession{mine: 22, theirs: 11}, *b, "crossed HELLOs must converge for b")
}

func TestBodyEchoingThePendingNonceSwitchesAndDelivers(t *testing.T) {
	// The confirmation HELLO is lost: a's first body confirms the session instead.
	a, b := &peerSession{}, &peerSession{}
	_, replyB := b.receive(hello(a.propose(nonces(11)), 0), nonces(22))
	_, _ = a.receive(replyB, nonces())

	body := offer()
	require.True(t, a.stamp(body))
	v, _ := b.receive(body, nonces())
	assert.Equal(t, deliver, v, "a body echoing the pending nonce must switch and be delivered")
	assert.True(t, b.established())
}

func TestNoSessionMeansNoStamp(t *testing.T) {
	s := &peerSession{}
	assert.False(t, s.stamp(offer()), "nothing may be stamped before a session exists")
	s.pending = 11
	assert.False(t, s.stamp(offer()), "a proposed session is not a session yet")
}
