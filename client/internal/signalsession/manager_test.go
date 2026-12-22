package signalsession

import (
	"errors"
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
// at their versions. Its answers must stay asynchronous: on this synchronous wire a
// peer's Send holds its send lock while the remote answers, and an inline answer
// coming back to it would wait on that same lock.
func (w *wire) join(t *testing.T, key string, localVersion sProto.MessageVersion, peers map[string]sProto.MessageVersion) *Manager {
	t.Helper()
	m := NewManager(endpoint{w: w}, key, localVersion)
	m.now = w.clock.now
	var remote []*mgmProto.RemotePeerConfig
	for k, v := range peers {
		remote = append(remote, &mgmProto.RemotePeerConfig{WgPubKey: k, SignalMessageVersion: int32(v)})
	}
	m.SetPeers(remote)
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

	require.ErrorIs(t, a.Send(message("a", "b", sProto.Body_CANDIDATE, "early")), errNoSession, "a body without a session is refused")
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

	require.ErrorIs(t, a.Send(message("a", "b", sProto.Body_CANDIDATE, "start")), errNoSession)
	require.Eventually(t, func() bool { return a.established("b") && b.established("a") }, 5*time.Second, time.Millisecond)
	require.NoError(t, a.Send(message("a", "b", sProto.Body_CANDIDATE, "old")))
	require.Eventually(t, func() bool { return len(w.deliveredTo("b")) == 1 }, 5*time.Second, time.Millisecond)
	old := w.deliveredTo("b")[0]

	a.Stop()
	// b proposed a session to a moments ago; its next proposal waits a second.
	w.clock.advance(proposalInterval)
	a = w.join(t, "a", sProto.MessageVersion2, map[string]sProto.MessageVersion{"b": sProto.MessageVersion2})
	require.ErrorIs(t, a.Send(message("a", "b", sProto.Body_CANDIDATE, "restart")), errNoSession)
	require.Eventually(t, func() bool { return a.established("b") }, 5*time.Second, time.Millisecond, "the restarted peer must agree a new session")
	require.NoError(t, a.Send(message("a", "b", sProto.Body_CANDIDATE, "new")))
	require.Eventually(t, func() bool { return len(w.deliveredTo("b")) == 2 }, 5*time.Second, time.Millisecond, "a body in the new session must arrive")

	assert.False(t, b.Accept(old), "a body of the old session must be dropped")
}

// renewals records the peers a Manager reports as renewed.
type renewals struct {
	mu   sync.Mutex
	keys []string
}

func (r *renewals) add(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys = append(r.keys, key)
}

func (r *renewals) get() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.keys...)
}

// TestARenewedSessionIsReported covers the lazy connection waking a restarted peer:
// a still holds the old session and sends its OFFER in it, b drops it, and the two
// agree a new session. Nothing resends that OFFER on its own, so a must report the
// renewal for the guard to offer again. b only agreed its first session and reports
// nothing.
func TestARenewedSessionIsReported(t *testing.T) {
	w := newWire()
	a := w.join(t, "a", sProto.MessageVersion2, map[string]sProto.MessageVersion{"b": sProto.MessageVersion2})
	b := w.join(t, "b", sProto.MessageVersion2, map[string]sProto.MessageVersion{"a": sProto.MessageVersion2})
	var aRenewed, bRenewed renewals
	a.SetOnRenewed(aRenewed.add)
	b.SetOnRenewed(bRenewed.add)

	require.ErrorIs(t, a.Send(message("a", "b", sProto.Body_CANDIDATE, "start")), errNoSession)
	require.Eventually(t, func() bool { return a.established("b") && b.established("a") }, 5*time.Second, time.Millisecond)
	require.Empty(t, aRenewed.get(), "a first session is not a renewal")

	b.Stop()
	w.clock.advance(proposalInterval)
	b = w.join(t, "b", sProto.MessageVersion2, map[string]sProto.MessageVersion{"a": sProto.MessageVersion2})
	b.SetOnRenewed(bRenewed.add)

	require.NoError(t, a.Send(message("a", "b", sProto.Body_OFFER, "stale session")), "a still sends in the old session")
	require.Eventually(t, func() bool { return len(aRenewed.get()) == 1 }, 5*time.Second, time.Millisecond, "a must report the renewed session")
	assert.Equal(t, []string{"b"}, aRenewed.get(), "the renewal must name the peer")
	assert.Empty(t, w.deliveredTo("b"), "the OFFER of the old session must have been dropped")

	// b would have started its report before sending the confirmation a switched on,
	// so a body delivered now gives that report time to land.
	require.NoError(t, a.Send(message("a", "b", sProto.Body_OFFER, "fresh")))
	require.Eventually(t, func() bool { return len(w.deliveredTo("b")) == 1 }, 5*time.Second, time.Millisecond, "the fresh OFFER must arrive")
	assert.Empty(t, bRenewed.get(), "a peer agreeing its first session reports no renewal")
}

// established reports whether m agreed a session with remoteKey.
func (m *Manager) established(remoteKey string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.sessions[remoteKey]
	return p != nil && p.session.established()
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
	a.async = func(f func()) { f() }
	a.SetPeers([]*mgmProto.RemotePeerConfig{{WgPubKey: "b", SignalMessageVersion: int32(sProto.MessageVersion2)}})

	assert.NoError(t, a.Send(message("a", "b", sProto.Body_OFFER, "stale")), "an OFFER waits for the session")
	assert.NoError(t, a.Send(message("a", "b", sProto.Body_OFFER, "fresh")), "an OFFER waits for the session")
	assert.ErrorIs(t, a.Send(message("a", "b", sProto.Body_CANDIDATE, "early")), errNoSession, "any other body is refused")
	sent := rec.messages()
	require.Len(t, sent, 1, "one proposal per second, however many messages wait")
	require.Equal(t, sProto.Body_HELLO, sent[0].GetBody().GetType(), "nothing but HELLOs may leave before the session")
	pending := sent[0].GetBody().GetSessionNonce()

	// A message a second later proposes again, the same session.
	clock.advance(proposalInterval)
	assert.ErrorIs(t, a.Send(message("a", "b", sProto.Body_CANDIDATE, "later")), errNoSession)
	sent = rec.messages()
	require.Len(t, sent, 2, "a proposal may repeat after the interval")
	assert.Equal(t, pending, sent[1].GetBody().GetSessionNonce(), "repeated HELLOs must propose the same session")

	// b answers the proposal.
	require.False(t, a.Accept(&sProto.Message{Key: "b", RemoteKey: "a", Body: hello(22, pending)}), "a HELLO must never reach the engine")

	sent = rec.messages()
	require.Len(t, sent, 4, "the confirmation and the waiting OFFER must go out")
	sent = sent[2:]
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
	rec := &recorder{}
	b := NewManager(rec, "b", sProto.MessageVersion2)
	b.now = clock.now
	b.async = func(f func()) { f() }
	b.SetPeers([]*mgmProto.RemotePeerConfig{{WgPubKey: "a", SignalMessageVersion: int32(sProto.MessageVersion2)}})

	for i := uint64(1); i <= 50; i++ {
		require.False(t, b.Accept(&sProto.Message{Key: "a", RemoteKey: "b", Body: hello(i, 0)}))
	}
	require.Len(t, rec.messages(), 1, "a burst within one second must get one answer")

	clock.advance(proposalInterval)
	require.False(t, b.Accept(&sProto.Message{Key: "a", RemoteKey: "b", Body: hello(99, 0)}))
	sent := rec.messages()
	require.Len(t, sent, 2, "a proposal may go again after the interval")
	assert.Equal(t, sent[0].GetBody().GetSessionNonce(), sent[1].GetBody().GetSessionNonce(), "every answer must propose the same pending session")
}

// blockingSignal holds every Send to one peer until released, and records the rest.
type blockingSignal struct {
	recorder
	slowKey string
	entered chan struct{}
	release chan struct{}
}

func (b *blockingSignal) Send(msg *sProto.Message) error {
	if msg.GetRemoteKey() == b.slowKey {
		b.entered <- struct{}{}
		<-b.release
	}
	return b.recorder.Send(msg)
}

// TestASlowPeerDoesNotHoldBackTheOthers blocks the Signal send to one session peer and
// expects a body to another session peer to go out at once, in the caller's goroutine.
func TestASlowPeerDoesNotHoldBackTheOthers(t *testing.T) {
	sig := &blockingSignal{slowKey: "slow", entered: make(chan struct{}, 1), release: make(chan struct{})}
	a := NewManager(sig, "a", sProto.MessageVersion2)
	a.SetPeers([]*mgmProto.RemotePeerConfig{
		{WgPubKey: "slow", SignalMessageVersion: int32(sProto.MessageVersion2)},
		{WgPubKey: "fast", SignalMessageVersion: int32(sProto.MessageVersion2)},
	})
	for _, k := range []string{"slow", "fast"} {
		a.sessions[k].session.mine, a.sessions[k].session.theirs = 1, 2
	}

	var once sync.Once
	release := func() { once.Do(func() { close(sig.release) }) }
	t.Cleanup(release)

	slowDone := make(chan error, 1)
	go func() { slowDone <- a.Send(message("a", "slow", sProto.Body_CANDIDATE, "slow")) }()
	select {
	case <-sig.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("precondition: the send to the slow peer never reached Signal")
	}

	fastDone := make(chan error, 1)
	go func() { fastDone <- a.Send(message("a", "fast", sProto.Body_CANDIDATE, "fast")) }()
	select {
	case err := <-fastDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the body to the fast peer waited for the slow one")
	}
	sent := sig.messages()
	require.Len(t, sent, 1, "the body to the fast peer must go out while the slow one hangs")
	assert.Equal(t, "fast", sent[0].GetRemoteKey())

	release()
	select {
	case err := <-slowDone:
		assert.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the send to the slow peer never returned")
	}
}

// failingSignal fails every Send.
type failingSignal struct{ signal.Client }

var errSignalDown = errors.New("signal down")

func (failingSignal) Send(*sProto.Message) error { return errSignalDown }

// TestSendReportsTheSignalError returns the Signal error of a session send to the
// caller, which logs it and backs off on it.
func TestSendReportsTheSignalError(t *testing.T) {
	a := NewManager(failingSignal{}, "a", sProto.MessageVersion2)
	a.SetPeers([]*mgmProto.RemotePeerConfig{{WgPubKey: "b", SignalMessageVersion: int32(sProto.MessageVersion2)}})
	a.sessions["b"].session.mine, a.sessions["b"].session.theirs = 1, 2

	assert.ErrorIs(t, a.Send(message("a", "b", sProto.Body_OFFER, "x")), errSignalDown, "a session send must report the Signal error")

	a.Stop()
	assert.ErrorIs(t, a.Send(message("a", "b", sProto.Body_OFFER, "x")), errStopped, "a stopped manager must refuse session sends")
}

// establish puts m in an agreed session with remoteKey, as if the HELLOs had run.
func establish(m *Manager, remoteKey string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[remoteKey].session.mine, m.sessions[remoteKey].session.theirs = 1, 2
}

// TestAnswersToASlowPeerAreCoalesced keeps the Signal send to a peer blocked while it
// keeps proposing sessions: one goroutine answers it, and once Signal recovers only the
// latest answer goes out, so a degraded Signal cannot pile up goroutines.
func TestAnswersToASlowPeerAreCoalesced(t *testing.T) {
	var clock fakeClock
	sig := &blockingSignal{slowKey: "a", entered: make(chan struct{}, 1), release: make(chan struct{})}
	b := NewManager(sig, "b", sProto.MessageVersion2)
	b.now = clock.now
	var answers sync.WaitGroup
	var started int
	b.async = func(f func()) {
		started++
		answers.Add(1)
		go func() { defer answers.Done(); f() }()
	}
	b.SetPeers([]*mgmProto.RemotePeerConfig{{WgPubKey: "a", SignalMessageVersion: int32(sProto.MessageVersion2)}})

	require.False(t, b.Accept(&sProto.Message{Key: "a", RemoteKey: "b", Body: hello(1, 0)}))
	select {
	case <-sig.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("precondition: the first answer never reached Signal")
	}
	for i := uint64(2); i <= 50; i++ {
		clock.advance(proposalInterval)
		require.False(t, b.Accept(&sProto.Message{Key: "a", RemoteKey: "b", Body: hello(i, 0)}))
	}
	assert.Equal(t, 1, started, "one goroutine must answer a peer at a time")

	close(sig.release)
	answers.Wait()
	sent := sig.messages()
	require.Len(t, sent, 2, "the answers queued behind the blocked one must collapse into one")
	assert.Equal(t, uint64(50), sent[1].GetBody().GetEchoNonce(), "the latest answer must be the one sent")
}

// TestStopDoesNotWaitForASend stops the Manager while a Signal send hangs: Stop runs
// under the engine lock, so it must return at once and refuse what arrives after it.
func TestStopDoesNotWaitForASend(t *testing.T) {
	sig := &blockingSignal{slowKey: "b", entered: make(chan struct{}, 1), release: make(chan struct{})}
	t.Cleanup(func() { close(sig.release) })
	a := NewManager(sig, "a", sProto.MessageVersion2)
	a.SetPeers([]*mgmProto.RemotePeerConfig{{WgPubKey: "b", SignalMessageVersion: int32(sProto.MessageVersion2)}})
	establish(a, "b")

	go func() { _ = a.Send(message("a", "b", sProto.Body_CANDIDATE, "hangs")) }()
	select {
	case <-sig.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("precondition: the send never reached Signal")
	}

	stopped := make(chan struct{})
	go func() { a.Stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop waited for the Signal send in flight")
	}
	assert.False(t, a.Accept(message("b", "a", sProto.Body_OFFER, "late")), "a stopped manager must let nothing through")
}

// TestAWaitingOfferNeverOvertakesANewerOne agrees a session while an OFFER waits for
// it, and lets a fresh OFFER go out before the answer runs: the stale one must then
// never follow, or the remote peer would act on it in place of the fresh one.
func TestAWaitingOfferNeverOvertakesANewerOne(t *testing.T) {
	rec := &recorder{}
	a := NewManager(rec, "a", sProto.MessageVersion2)
	var answer func()
	a.async = func(f func()) { answer = f }
	a.SetPeers([]*mgmProto.RemotePeerConfig{{WgPubKey: "b", SignalMessageVersion: int32(sProto.MessageVersion2)}})

	require.NoError(t, a.Send(message("a", "b", sProto.Body_OFFER, "stale")))
	pending := rec.messages()[0].GetBody().GetSessionNonce()
	require.False(t, a.Accept(&sProto.Message{Key: "b", RemoteKey: "a", Body: hello(22, pending)}))
	require.NotNil(t, answer, "precondition: the switch must start an answer")

	require.NoError(t, a.Send(message("a", "b", sProto.Body_OFFER, "fresh")))
	answer()

	var offers []string
	for _, msg := range rec.messages() {
		if msg.GetBody().GetType() == sProto.Body_OFFER {
			offers = append(offers, msg.GetBody().GetPayload())
		}
	}
	assert.Equal(t, []string{"fresh"}, offers, "only the fresh OFFER may go out")
}
