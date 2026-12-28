package client

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/relay/client/dialer"
	"github.com/netbirdio/netbird/shared/relay/messages"
)

// idleTransport is a relay transport that takes every write and can be closed.
type idleTransport struct {
	dialer.Conn
}

func (idleTransport) Protocol() string {
	return "idle"
}

func (idleTransport) Write(b []byte) (int, error) {
	return len(b), nil
}

func (idleTransport) Close() error {
	return nil
}

// gatedRelayedConn stands in for a stuck relay: every write blocks until the gate
// is released, then it is recorded and passed on to next when there is one.
type gatedRelayedConn struct {
	next relayedConnWriter
	gate chan struct{}
	once sync.Once

	mu       sync.Mutex
	attempts int
	writes   [][]byte
}

func newGatedRelayedConn(t *testing.T, next relayedConnWriter) *gatedRelayedConn {
	t.Helper()

	g := &gatedRelayedConn{
		next: next,
		gate: make(chan struct{}),
	}
	t.Cleanup(g.release)
	return g
}

func (g *gatedRelayedConn) Write(p []byte) (int, error) {
	g.mu.Lock()
	g.attempts++
	g.mu.Unlock()

	<-g.gate

	g.mu.Lock()
	g.writes = append(g.writes, slices.Clone(p))
	g.mu.Unlock()

	if g.next == nil {
		return len(p), nil
	}
	return g.next.Write(p)
}

func (g *gatedRelayedConn) release() {
	g.once.Do(func() {
		close(g.gate)
	})
}

func (g *gatedRelayedConn) attempted() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.attempts
}

func (g *gatedRelayedConn) written() [][]byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.writes)
}

// newUnsubscribeTestSession returns a session whose subscription messages go to a
// gated writer, while the transport of the relayed data stays free.
func newUnsubscribeTestSession(t *testing.T) (*session, *gatedRelayedConn) {
	t.Helper()

	s := newBatchTestSession(t, idleTransport{})
	gate := newGatedRelayedConn(t, nil)
	s.stateSubscription.relayConn = gate
	return s, gate
}

func unsubscribePending(s *session, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.unsubscribing[messages.HashID(id)]
	return ok
}

func hasSessionConn(s *session, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.conns[messages.HashID(id)]
	return ok
}

func waitingForOnline(s *session, id string) bool {
	s.stateSubscription.mu.Lock()
	defer s.stateSubscription.mu.Unlock()
	_, ok := s.stateSubscription.waitingPeers[messages.HashID(id)]
	return ok
}

// closeWithBlockedUnsubscribe closes the connection and returns once its
// unsubscribe write is stuck in the gate.
func closeWithBlockedUnsubscribe(t *testing.T, conn *Conn, gate *gatedRelayedConn) {
	t.Helper()

	require.NoError(t, conn.Close())
	require.Eventually(t, func() bool {
		return gate.attempted() == 1
	}, 2*time.Second, 5*time.Millisecond, "the unsubscribe write must start")
}

func TestCloseConn_ReturnsWhileUnsubscribeIsBlocked(t *testing.T) {
	s, gate := newUnsubscribeTestSession(t)
	toBob := addBatchTestConn(s, "bob")

	closed := make(chan error, 1)
	go func() {
		closed <- toBob.Close()
	}()

	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("the close must not wait for the unsubscribe write")
	}

	assert.True(t, isClosed(toBob), "the connection must be closed right away")
	assert.False(t, hasSessionConn(s, "bob"), "the session must no longer track the peer")

	require.Eventually(t, func() bool {
		return gate.attempted() == 1
	}, 2*time.Second, 5*time.Millisecond, "the unsubscribe write must start")
	assert.True(t, unsubscribePending(s, "bob"), "the unsubscribe must be pending while its write is blocked")
	assert.Empty(t, gate.written(), "nothing must be written while the gate is closed")

	gate.release()

	require.Eventually(t, func() bool {
		return !unsubscribePending(s, "bob")
	}, 2*time.Second, 5*time.Millisecond, "the pending mark must go once the unsubscribe is written")

	writes := gate.written()
	require.Len(t, writes, 1, "exactly the unsubscribe must be written")
	ids, err := messages.UnmarshalUnsubPeerStateMsg(writes[0])
	require.NoError(t, err)
	assert.Equal(t, []messages.PeerID{messages.HashID("bob")}, ids, "the closed peer must be unsubscribed")
}

func TestCloseConnExcept_OtherPeerDoesNotWaitForBlockedUnsubscribe(t *testing.T) {
	s, gate := newUnsubscribeTestSession(t)
	// closeConnExcept finds the session through its client.
	s.client.mu.Lock()
	s.client.session = s
	s.client.mu.Unlock()

	toBob := addBatchTestConn(s, "bob")
	toCarol := addBatchTestConn(s, "carol")
	closeWithBlockedUnsubscribe(t, toBob, gate)

	lookedUp := make(chan bool, 1)
	go func() {
		lookedUp <- s.client.closeConnExcept("carol", toCarol)
	}()

	select {
	case closedConn := <-lookedUp:
		assert.False(t, closedConn, "the kept connection must not be closed")
	case <-time.After(2 * time.Second):
		t.Fatal("a lookup for another peer must not wait for the blocked unsubscribe")
	}

	n, err := toCarol.Write([]byte("payload"))
	require.NoError(t, err, "data to another peer must still be written")
	assert.Equal(t, len("payload"), n, "the whole payload must be written")
	assert.False(t, isClosed(toCarol), "the connection to the other peer must stay open")
}

func TestOpenConn_WaitsForPendingUnsubscribeOfSamePeer(t *testing.T) {
	s, gate := newUnsubscribeTestSession(t)
	bobID := messages.HashID("bob")
	toBob := addBatchTestConn(s, "bob")
	closeWithBlockedUnsubscribe(t, toBob, gate)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	results := make(chan openResult, 1)
	go func() {
		conn, err := s.OpenConn(ctx, bobID)
		results <- openResult{conn: conn, err: err}
	}()

	select {
	case res := <-results:
		t.Fatalf("the open must wait for the pending unsubscribe, got: %v", res.err)
	case <-time.After(200 * time.Millisecond):
	}
	assert.False(t, hasSessionConn(s, "bob"), "the open must not track the peer before the unsubscribe is written")
	assert.Equal(t, 1, gate.attempted(), "the subscribe must not be written before the unsubscribe")

	gate.release()

	require.Eventually(t, func() bool {
		return waitingForOnline(s, "bob")
	}, 2*time.Second, 5*time.Millisecond, "the open must subscribe once the unsubscribe is written")
	s.stateSubscription.OnPeersOnline([]messages.PeerID{bobID})

	res := waitOpenResult(t, results)
	require.NoError(t, res.err)
	assert.False(t, isClosed(res.conn), "the new connection must be open")

	writes := gate.written()
	require.Len(t, writes, 2, "the unsubscribe and the subscribe must be written")
	first, err := messages.DetermineClientMessageType(writes[0])
	require.NoError(t, err)
	second, err := messages.DetermineClientMessageType(writes[1])
	require.NoError(t, err)
	assert.Equal(t, messages.MsgType(messages.MsgTypeUnsubscribePeerState), first, "the unsubscribe must be written first")
	assert.Equal(t, messages.MsgType(messages.MsgTypeSubscribePeerState), second, "the subscribe must follow the unsubscribe")
}

func TestOpenConn_CancelledWhileUnsubscribeIsPending(t *testing.T) {
	s, gate := newUnsubscribeTestSession(t)
	toBob := addBatchTestConn(s, "bob")
	closeWithBlockedUnsubscribe(t, toBob, gate)

	waitCtx, waitCancel := context.WithCancel(context.Background())
	t.Cleanup(waitCancel)
	results := make(chan openResult, 1)
	go func() {
		conn, err := s.OpenConn(waitCtx, messages.HashID("bob"))
		results <- openResult{conn: conn, err: err}
	}()

	select {
	case res := <-results:
		t.Fatalf("the open must wait for the pending unsubscribe, got: %v", res.err)
	case <-time.After(200 * time.Millisecond):
	}
	waitCancel()

	res := waitOpenResult(t, results)
	require.ErrorIs(t, res.err, context.Canceled)
	assert.False(t, hasSessionConn(s, "bob"), "a cancelled open must not track the peer")
	assert.Equal(t, 1, gate.attempted(), "a cancelled open must not write a subscribe")
}

func TestOpenConn_FailsWhenSessionEndsDuringPendingUnsubscribe(t *testing.T) {
	s, gate := newUnsubscribeTestSession(t)
	toBob := addBatchTestConn(s, "bob")
	closeWithBlockedUnsubscribe(t, toBob, gate)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	results := make(chan openResult, 1)
	go func() {
		conn, err := s.OpenConn(ctx, messages.HashID("bob"))
		results <- openResult{conn: conn, err: err}
	}()

	select {
	case res := <-results:
		t.Fatalf("the open must wait for the pending unsubscribe, got: %v", res.err)
	case <-time.After(200 * time.Millisecond):
	}

	require.NoError(t, s.Close(false))
	// A closed transport fails the blocked write; releasing the gate stands in for that.
	gate.release()

	res := waitOpenResult(t, results)
	require.Error(t, res.err, "an open on an ended session must fail")
	assert.False(t, hasSessionConn(s, "bob"), "an ended session must not track the peer")
	assert.False(t, unsubscribePending(s, "bob"), "the pending mark must go once the write returned")
}

func TestCloseConnsByPeerID_UnsubscribesInBackground(t *testing.T) {
	s, gate := newUnsubscribeTestSession(t)
	bobID := messages.HashID("bob")
	carolID := messages.HashID("carol")
	toBob := addBatchTestConn(s, "bob")
	toCarol := addBatchTestConn(s, "carol")

	// The read loop calls this for a peer offline notification, so it must not
	// wait for the relay to take the unsubscribe.
	returned := make(chan struct{})
	go func() {
		s.closeConnsByPeerID([]messages.PeerID{bobID, carolID})
		close(returned)
	}()

	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("the offline handling must not wait for the unsubscribe write")
	}

	assert.ErrorIs(t, context.Cause(toBob.Context()), ErrPeerDisconnected, "the connection must end with the peer disconnect cause")
	assert.ErrorIs(t, context.Cause(toCarol.Context()), ErrPeerDisconnected, "the connection must end with the peer disconnect cause")
	assert.True(t, unsubscribePending(s, "bob"), "the unsubscribe must be pending while its write is blocked")
	assert.True(t, unsubscribePending(s, "carol"), "the unsubscribe must be pending while its write is blocked")

	gate.release()

	require.Eventually(t, func() bool {
		return !unsubscribePending(s, "bob") && !unsubscribePending(s, "carol")
	}, 2*time.Second, 5*time.Millisecond, "the pending marks must go once the unsubscribe is written")

	writes := gate.written()
	require.Len(t, writes, 1, "one message must unsubscribe the whole batch")
	ids, err := messages.UnmarshalUnsubPeerStateMsg(writes[0])
	require.NoError(t, err)
	assert.ElementsMatch(t, []messages.PeerID{bobID, carolID}, ids, "every offline peer must be unsubscribed")
}
