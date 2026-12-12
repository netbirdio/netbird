package inactivity

import (
	"context"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/lazyconn"
	"github.com/netbirdio/netbird/monotime"
)

type mockWgInterface struct {
	lastActivities map[string]monotime.Time
}

func (m *mockWgInterface) LastActivities() map[string]monotime.Time {
	return m.lastActivities
}

func TestPeerTriggersInactivity(t *testing.T) {
	peerID := "peer1"

	wgMock := &mockWgInterface{
		lastActivities: map[string]monotime.Time{
			peerID: monotime.Time(int64(monotime.Now()) - int64(20*time.Minute)),
		},
	}

	fakeTick := make(chan time.Time, 1)
	newTicker = func(d time.Duration) Ticker {
		return &fakeTickerMock{CChan: fakeTick}
	}

	peerLog := log.WithField("peer", peerID)
	peerCfg := &lazyconn.PeerConfig{
		PublicKey: peerID,
		Log:       peerLog,
	}

	manager := NewManager(wgMock, nil)
	manager.AddPeer(peerCfg)
	backdateWatchStart(manager, peerID, 20*time.Minute)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Start the manager in a goroutine
	go manager.Start(ctx)

	// Send a tick to simulate time passage
	fakeTick <- time.Now()

	// Check if peer appears on inactivePeersChan
	select {
	case inactivePeers := <-manager.inactivePeersChan:
		assert.Contains(t, inactivePeers, peerID, "expected peer to be marked inactive")
	case <-time.After(1 * time.Second):
		t.Fatal("expected inactivity event, but none received")
	}
}

func TestPeerTriggersActivity(t *testing.T) {
	peerID := "peer1"

	wgMock := &mockWgInterface{
		lastActivities: map[string]monotime.Time{
			peerID: monotime.Time(int64(monotime.Now()) - int64(5*time.Minute)),
		},
	}

	fakeTick := make(chan time.Time, 1)
	newTicker = func(d time.Duration) Ticker {
		return &fakeTickerMock{CChan: fakeTick}
	}

	peerLog := log.WithField("peer", peerID)
	peerCfg := &lazyconn.PeerConfig{
		PublicKey: peerID,
		Log:       peerLog,
	}

	manager := NewManager(wgMock, nil)
	manager.AddPeer(peerCfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Start the manager in a goroutine
	go manager.Start(ctx)

	// Send a tick to simulate time passage
	fakeTick <- time.Now()

	// Check if peer appears on inactivePeersChan
	select {
	case <-manager.inactivePeersChan:
		t.Fatal("expected inactive peer to be marked inactive")
	case <-time.After(1 * time.Second):
		// No inactivity event should be received
	}
}

// fakeTickerMock implements Ticker interface for testing
type fakeTickerMock struct {
	CChan chan time.Time
}

func (f *fakeTickerMock) C() <-chan time.Time {
	return f.CChan
}

func (f *fakeTickerMock) Stop() {}

// A peer woken from idle keeps the activity record that was created when its idle
// endpoint was installed, so its last activity can be older than the threshold at the
// moment it is added. The first check after the wake must not report it idle before
// it had a chance to carry traffic.
func TestPeerAddedWithStaleActivityIsNotIdle(t *testing.T) {
	peerID := "peer1"

	wgMock := &mockWgInterface{
		lastActivities: map[string]monotime.Time{
			peerID: monotime.Time(int64(monotime.Now()) - int64(20*time.Minute)),
		},
	}

	manager := NewManager(wgMock, nil)
	manager.AddPeer(&lazyconn.PeerConfig{
		PublicKey: peerID,
		Log:       log.WithField("peer", peerID),
	})

	idlePeers, err := manager.checkStats()
	require.NoError(t, err)
	assert.NotContains(t, idlePeers, peerID, "peer added just now must get a full threshold before it is idle")
}

// Once the peer has been watched for longer than the threshold without any activity,
// the stale record no longer protects it.
func TestPeerWatchedPastThresholdWithStaleActivityIsIdle(t *testing.T) {
	peerID := "peer1"

	wgMock := &mockWgInterface{
		lastActivities: map[string]monotime.Time{
			peerID: monotime.Time(int64(monotime.Now()) - int64(30*time.Minute)),
		},
	}

	manager := NewManager(wgMock, nil)
	manager.AddPeer(&lazyconn.PeerConfig{
		PublicKey: peerID,
		Log:       log.WithField("peer", peerID),
	})
	backdateWatchStart(manager, peerID, 20*time.Minute)

	idlePeers, err := manager.checkStats()
	require.NoError(t, err)
	assert.Contains(t, idlePeers, peerID, "peer watched past the threshold with no activity must be idle")
}

// Activity newer than the watch start is what counts.
func TestPeerRecentActivityAfterWatchStartIsNotIdle(t *testing.T) {
	peerID := "peer1"

	wgMock := &mockWgInterface{
		lastActivities: map[string]monotime.Time{
			peerID: monotime.Time(int64(monotime.Now()) - int64(time.Minute)),
		},
	}

	manager := NewManager(wgMock, nil)
	manager.AddPeer(&lazyconn.PeerConfig{
		PublicKey: peerID,
		Log:       log.WithField("peer", peerID),
	})
	backdateWatchStart(manager, peerID, 20*time.Minute)

	idlePeers, err := manager.checkStats()
	require.NoError(t, err)
	assert.NotContains(t, idlePeers, peerID, "peer with activity inside the threshold must not be idle")
}

// backdateWatchStart moves the peer's watch start into the past, as if it had been
// added to the manager that long ago.
func backdateWatchStart(m *Manager, peerID string, ago time.Duration) {
	peer := m.interestedPeers[peerID]
	peer.addedAt = monotime.Time(int64(monotime.Now()) - int64(ago))
	m.interestedPeers[peerID] = peer
}
