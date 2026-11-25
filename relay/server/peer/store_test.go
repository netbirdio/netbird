package peer

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/relay/messages"
)

const storeWaitTimeout = 2 * time.Second

var errWriteFailed = errors.New("write failed")

type fakeConn struct {
	closed     atomic.Bool
	writes     atomic.Int32
	failWrites bool
	entered    chan struct{}
	release    chan struct{}
}

func (c *fakeConn) Read(ctx context.Context, _ []byte) (int, error) {
	<-ctx.Done()
	return 0, ctx.Err()
}

func (c *fakeConn) Write(_ context.Context, b []byte) (int, error) {
	if c.failWrites {
		return 0, errWriteFailed
	}
	c.writes.Add(1)
	return len(b), nil
}

func (c *fakeConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{}
}

func (c *fakeConn) Close() error {
	c.closed.Store(true)
	if c.entered == nil {
		return nil
	}
	close(c.entered)
	<-c.release
	return nil
}

func (c *fakeConn) Protocol() string {
	return "fake"
}

func (c *fakeConn) MaxMessageSize() int {
	return messages.MaxMessageSize
}

func TestStore_DeletePeer(t *testing.T) {
	s := NewStore()

	pID := messages.HashID("peer_one")
	p := newTestPeer(pID, false, &fakeConn{})
	_, _ = s.AddPeer(p)
	s.DeletePeer(p)
	if _, ok := s.Peer(pID); ok {
		t.Errorf("peer was not deleted")
	}
}

func TestStore_DeleteDeprecatedPeer(t *testing.T) {
	s := NewStore()

	pID1 := messages.HashID("peer_one")
	pID2 := messages.HashID("peer_one")

	p1 := newTestPeer(pID1, false, &fakeConn{})
	p2 := newTestPeer(pID2, false, &fakeConn{})

	_, _ = s.AddPeer(p1)
	_, _ = s.AddPeer(p2)
	s.DeletePeer(p1)

	if _, ok := s.Peer(pID2); !ok {
		t.Errorf("second peer was deleted")
	}
}

func TestStore_AuthenticatedPeerIsNotTakenOver(t *testing.T) {
	id := messages.HashID("peer_one")

	tests := []struct {
		name                               string
		oldAuthenticated, newAuthenticated bool
		wantReplaced                       bool
	}{
		{"legacy replaces legacy", false, false, true},
		{"authenticated replaces legacy", false, true, true},
		{"authenticated replaces authenticated", true, true, true},
		{"legacy cannot replace authenticated", true, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := NewStore()
			oldConn := &fakeConn{}
			oldPeer := newTestPeer(id, tc.oldAuthenticated, oldConn)
			newPeer := newTestPeer(id, tc.newAuthenticated, &fakeConn{})
			_, err := s.AddPeer(oldPeer)
			require.NoError(t, err)

			replaced, err := s.AddPeer(newPeer)
			stored, _ := s.Peer(id)
			if !tc.wantReplaced {
				assert.ErrorIs(t, err, ErrAuthenticatedPeerExists)
				assert.Same(t, oldPeer, stored, "the authenticated peer must stay")
				assert.False(t, oldConn.closed.Load(), "the authenticated peer must not be closed")
				return
			}
			require.NoError(t, err)
			assert.True(t, replaced, "the second peer is a reconnection")
			assert.Same(t, newPeer, stored, "the new peer must replace the old one")
			assert.True(t, oldConn.closed.Load(), "the replaced peer must be closed")
		})
	}
}

func TestStore_AddPeerClosesReplacedPeerOutsideLock(t *testing.T) {
	s := NewStore()

	id := messages.HashID("peer_one")
	oldConn := &fakeConn{entered: make(chan struct{}), release: make(chan struct{})}
	old := newTestPeer(id, false, oldConn)
	releaseOld := sync.OnceFunc(func() { close(oldConn.release) })
	t.Cleanup(releaseOld)
	replacement := newTestPeer(id, false, &fakeConn{})
	_, err := s.AddPeer(old)
	require.NoError(t, err)

	replaced := make(chan bool, 1)
	go func() {
		ok, _ := s.AddPeer(replacement)
		replaced <- ok
	}()
	select {
	case <-oldConn.entered:
	case <-time.After(storeWaitTimeout):
		require.Fail(t, "the replaced peer must be closed")
	}

	stored := make(chan *Peer, 1)
	go func() {
		p, _ := s.Peer(id)
		bystander := newTestPeer(messages.HashID("bystander"), false, &fakeConn{})
		_, _ = s.AddPeer(bystander)
		s.DeletePeer(bystander)
		stored <- p
	}()
	select {
	case p := <-stored:
		assert.Same(t, replacement, p, "the replacement must be stored before the old peer is closed")
	case <-time.After(storeWaitTimeout):
		assert.Fail(t, "the store must stay usable while a replaced peer is closing")
	}

	releaseOld()
	select {
	case wasReplaced := <-replaced:
		assert.True(t, wasReplaced, "replacing a peer must be reported")
	case <-time.After(storeWaitTimeout):
		assert.Fail(t, "adding the peer must finish once the replaced peer is closed")
	}
}

func newTestPeer(id messages.PeerID, authenticated bool, conn *fakeConn) *Peer {
	peers := NewStore()
	return New(nil, id, messages.CurrentProtocolVersion, authenticated, conn, NewRouter(peers), peers, NewNotifier())
}
