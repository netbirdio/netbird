package signalsession

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	signal "github.com/netbirdio/netbird/shared/signal/client"
	sProto "github.com/netbirdio/netbird/shared/signal/proto"
)

// wire is a Signal that hands every message to the Manager of its destination and
// records what that Manager lets through to the engine.
type wire struct {
	clock     fakeClock
	mu        sync.Mutex
	peers     map[string]*Manager
	delivered map[string][]*sProto.Message
	sent      []*sProto.Message
}

func newWire() *wire {
	return &wire{peers: map[string]*Manager{}, delivered: map[string][]*sProto.Message{}}
}

// endpoint is one peer's view of the wire: the Signal client its Manager wraps.
type endpoint struct {
	signal.Client
	w *wire
}

func (e endpoint) Send(msg *sProto.Message) error {
	e.w.mu.Lock()
	e.w.sent = append(e.w.sent, msg)
	dst := e.w.peers[msg.GetRemoteKey()]
	e.w.mu.Unlock()
	if dst != nil && dst.Accept(msg) {
		e.w.mu.Lock()
		e.w.delivered[msg.GetRemoteKey()] = append(e.w.delivered[msg.GetRemoteKey()], msg)
		e.w.mu.Unlock()
	}
	return nil
}

func (w *wire) deliveredTo(key string) []*sProto.Message {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]*sProto.Message(nil), w.delivered[key]...)
}

func (w *wire) sentOfType(kind sProto.Body_Type) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, msg := range w.sent {
		if msg.GetBody().GetType() == kind {
			n++
		}
	}
	return n
}

// join starts a Manager for key on w at localVersion, with the given peers reported
// at their versions.
func (w *wire) join(t *testing.T, key string, localVersion sProto.MessageVersion, peers map[string]sProto.MessageVersion) *Manager {
	t.Helper()
	m := NewManager(endpoint{w: w}, key, localVersion)
	m.now = w.clock.now
	var remote []*mgmProto.RemotePeerConfig
	for k, v := range peers {
		remote = append(remote, &mgmProto.RemotePeerConfig{WgPubKey: k, SignalMessageVersion: int32(v)})
	}
	m.SetPeers(remote)
	m.Start(context.Background())
	t.Cleanup(m.Stop)
	w.mu.Lock()
	w.peers[key] = m
	w.mu.Unlock()
	return m
}

func message(from, to string, kind sProto.Body_Type, payload string) *sProto.Message {
	return &sProto.Message{Key: from, RemoteKey: to, Body: &sProto.Body{Type: kind, Payload: payload}}
}

// TestSessionPeersExchangeOnlyStampedBodies sends a first message between two version
// 2 peers: it starts the session and is dropped (holding it is the guard's job), the
// next one arrives stamped, and its replay does not.
func TestSessionPeersExchangeOnlyStampedBodies(t *testing.T) {
	w := newWire()
	a := w.join(t, "a", sProto.MessageVersion2, map[string]sProto.MessageVersion{"b": sProto.MessageVersion2})
	w.join(t, "b", sProto.MessageVersion2, map[string]sProto.MessageVersion{"a": sProto.MessageVersion2})

	require.NoError(t, a.Send(message("a", "b", sProto.Body_CANDIDATE, "early")))
	require.Eventually(t, func() bool { return a.established("b") }, 5*time.Second, time.Millisecond, "the session must be agreed")
	assert.Empty(t, w.deliveredTo("b"), "a body sent before the session must not arrive")

	require.NoError(t, a.Send(message("a", "b", sProto.Body_CANDIDATE, "in session")))
	require.Eventually(t, func() bool { return len(w.deliveredTo("b")) == 1 }, 5*time.Second, time.Millisecond, "a body in the session must arrive")
	got := w.deliveredTo("b")[0]
	assert.Equal(t, "in session", got.GetBody().GetPayload())
	assert.NotZero(t, got.GetBody().GetSeq(), "a body in the session must carry its sequence number")

	assert.False(t, w.peers["b"].Accept(got), "a replayed body must not reach the engine")
	assert.Zero(t, len(w.deliveredTo("a")), "no HELLO may reach the engine")
}

// TestPeersOutsideVersion2PassThrough keeps the legacy path for a peer Management
// does not report at version 2, and for a local peer that does not speak it.
func TestPeersOutsideVersion2PassThrough(t *testing.T) {
	w := newWire()
	a := w.join(t, "a", sProto.MessageVersion2, map[string]sProto.MessageVersion{"b": sProto.MessageVersion1})
	w.join(t, "b", sProto.MessageVersion1, map[string]sProto.MessageVersion{"a": sProto.MessageVersion2})

	require.NoError(t, a.Send(message("a", "b", sProto.Body_OFFER, "legacy")))
	require.Len(t, w.deliveredTo("b"), 1, "a message to a version 1 peer must go out unchanged and at once")
	assert.Nil(t, w.deliveredTo("b")[0].GetBody().Seq, "a legacy body must carry no session")
	assert.Zero(t, w.sentOfType(sProto.Body_HELLO), "no HELLO may go to a peer outside version 2")
}

// A HELLO from a peer this side runs no session with, because one of the two sides is
// below version 2 or the netmaps disagree for a moment, must still never reach the
// engine, which would wake the lazy connection for it.
func TestHelloWithoutSessionNeverReachesTheEngine(t *testing.T) {
	nonce := uint64(7)
	hello := &sProto.Message{Key: "b", Body: &sProto.Body{Type: sProto.Body_HELLO, SessionNonce: &nonce, EchoNonce: new(uint64)}}
	offer := &sProto.Message{Key: "b", Body: &sProto.Body{Type: sProto.Body_OFFER}}

	for _, tc := range []struct {
		name          string
		local, remote sProto.MessageVersion
	}{
		{"remote below version 2", sProto.MessageVersion2, sProto.MessageVersion1},
		{"local below version 2", sProto.MessageVersion1, sProto.MessageVersion2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewManager(nil, "a", tc.local)
			m.SetPeers([]*mgmProto.RemotePeerConfig{{WgPubKey: "b", SignalMessageVersion: int32(tc.remote)}})

			assert.False(t, m.Accept(hello), "a HELLO without a session must be dropped")
			assert.True(t, m.Accept(offer), "an OFFER without a session passes through")
		})
	}
}

// TestRestartedPeerAgreesANewSession restarts one side and expects a new session,
// with bodies of the old one dropped.
func TestRestartedPeerAgreesANewSession(t *testing.T) {
	w := newWire()
	a := w.join(t, "a", sProto.MessageVersion2, map[string]sProto.MessageVersion{"b": sProto.MessageVersion2})
	b := w.join(t, "b", sProto.MessageVersion2, map[string]sProto.MessageVersion{"a": sProto.MessageVersion2})

	require.NoError(t, a.Send(message("a", "b", sProto.Body_CANDIDATE, "start")))
	require.Eventually(t, func() bool { return a.established("b") && b.established("a") }, 5*time.Second, time.Millisecond)
	require.NoError(t, a.Send(message("a", "b", sProto.Body_CANDIDATE, "old")))
	require.Eventually(t, func() bool { return len(w.deliveredTo("b")) == 1 }, 5*time.Second, time.Millisecond)
	old := w.deliveredTo("b")[0]

	a.Stop()
	// b proposed a session to a moments ago; its next proposal waits a second.
	w.clock.advance(proposalInterval)
	a = w.join(t, "a", sProto.MessageVersion2, map[string]sProto.MessageVersion{"b": sProto.MessageVersion2})
	require.NoError(t, a.Send(message("a", "b", sProto.Body_CANDIDATE, "restart")))
	require.Eventually(t, func() bool { return a.established("b") }, 5*time.Second, time.Millisecond, "the restarted peer must agree a new session")
	require.NoError(t, a.Send(message("a", "b", sProto.Body_CANDIDATE, "new")))
	require.Eventually(t, func() bool { return len(w.deliveredTo("b")) == 2 }, 5*time.Second, time.Millisecond, "a body in the new session must arrive")

	assert.False(t, b.Accept(old), "a body of the old session must be dropped")
}

// established reports whether m agreed a session with remoteKey.
func (m *Manager) established(remoteKey string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[remoteKey]
	return s != nil && s.established()
}

// recorder is a Signal that only records what it is asked to send.
type recorder struct {
	signal.Client
	mu   sync.Mutex
	sent []*sProto.Message
}

func (r *recorder) Send(msg *sProto.Message) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = append(r.sent, msg)
	return nil
}

func (r *recorder) messages() []*sProto.Message {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*sProto.Message(nil), r.sent...)
}

// TestOnlyTheFreshestOfferWaitsForTheSession sends two OFFERs before the session
// exists: only the second goes out, once the session is agreed, behind the HELLO that
// confirms it and stamped with the new session.
func TestOnlyTheFreshestOfferWaitsForTheSession(t *testing.T) {
	rec := &recorder{}
	var clock fakeClock
	a := NewManager(rec, "a", sProto.MessageVersion2)
	a.now = clock.now
	a.SetPeers([]*mgmProto.RemotePeerConfig{{WgPubKey: "b", SignalMessageVersion: int32(sProto.MessageVersion2)}})

	// Not started yet: drive the queue by hand so nothing races the session.
	a.sendQueued(message("a", "b", sProto.Body_OFFER, "stale"))
	a.sendQueued(message("a", "b", sProto.Body_OFFER, "fresh"))
	a.sendQueued(message("a", "b", sProto.Body_CANDIDATE, "early"))
	sent := rec.messages()
	require.Len(t, sent, 1, "one proposal per second, however many messages wait")
	require.Equal(t, sProto.Body_HELLO, sent[0].GetBody().GetType(), "nothing but HELLOs may leave before the session")
	pending := sent[0].GetBody().GetSessionNonce()

	// A message a second later proposes again, the same session.
	clock.advance(proposalInterval)
	a.sendQueued(message("a", "b", sProto.Body_CANDIDATE, "later"))
	sent = rec.messages()
	require.Len(t, sent, 2, "a proposal may repeat after the interval")
	assert.Equal(t, pending, sent[1].GetBody().GetSessionNonce(), "repeated HELLOs must propose the same session")

	// b answers the proposal.
	require.False(t, a.Accept(&sProto.Message{Key: "b", RemoteKey: "a", Body: hello(22, pending)}), "a HELLO must never reach the engine")
	a.Start(context.Background())
	t.Cleanup(a.Stop)

	require.Eventually(t, func() bool { return len(rec.messages()) == 4 }, 5*time.Second, time.Millisecond, "the confirmation and the waiting OFFER must go out")
	sent = rec.messages()[2:]
	assert.Equal(t, sProto.Body_HELLO, sent[0].GetBody().GetType(), "the confirmation must go first")
	assert.Equal(t, sProto.Body_OFFER, sent[1].GetBody().GetType())
	assert.Equal(t, "fresh", sent[1].GetBody().GetPayload(), "only the freshest OFFER may wait")
	assert.Equal(t, pending, sent[1].GetBody().GetSessionNonce(), "the OFFER must carry the new session")
	assert.Equal(t, uint64(22), sent[1].GetBody().GetEchoNonce())
	assert.Equal(t, uint64(1), sent[1].GetBody().GetSeq(), "the OFFER must be the first body of the session")
}

// fakeClock is a clock the test moves by hand.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.t.IsZero() {
		c.t = time.Unix(1_800_000_000, 0)
	}
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = now.Add(d)
}

// TestProposalsAnsweringStrayBodiesAreLimited replays bodies from outside the session
// at a peer: it answers the first with a proposal and the rest of that second with
// nothing, so a replay burst cannot make it flood Signal.
func TestProposalsAnsweringStrayBodiesAreLimited(t *testing.T) {
	var clock fakeClock
	b := NewManager(&recorder{}, "b", sProto.MessageVersion2)
	b.now = clock.now
	b.SetPeers([]*mgmProto.RemotePeerConfig{{WgPubKey: "a", SignalMessageVersion: int32(sProto.MessageVersion2)}})

	// Not started: every answer stays in the queue, where the test counts it.
	for i := uint64(1); i <= 50; i++ {
		require.False(t, b.Accept(&sProto.Message{Key: "a", RemoteKey: "b", Body: hello(i, 0)}))
	}
	require.Len(t, b.queue, 1, "a burst within one second must get one answer")

	clock.advance(proposalInterval)
	require.False(t, b.Accept(&sProto.Message{Key: "a", RemoteKey: "b", Body: hello(99, 0)}))
	require.Len(t, b.queue, 2, "a proposal may go again after the interval")

	first, second := <-b.queue, <-b.queue
	assert.Equal(t, first.GetBody().GetSessionNonce(), second.GetBody().GetSessionNonce(), "every answer must propose the same pending session")
}
