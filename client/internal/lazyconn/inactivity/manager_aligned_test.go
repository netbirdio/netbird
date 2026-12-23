package inactivity

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"

	"github.com/netbirdio/netbird/client/internal/lazyconn"
	"github.com/netbirdio/netbird/monotime"
)

// TestTickClosesIdlePeerAfterThreshold checks that on mobile an idle link
// closes on the aligned tick after the aligned threshold, in a wake the
// device has anyway, not on the 15 min timer.
func TestTickClosesIdlePeerAfterThreshold(t *testing.T) {
	peerID := "peer1"
	wgMock := &mockWgInterface{lastActivities: map[string]monotime.Time{
		peerID: monotime.Time(int64(monotime.Now()) - int64(time.Hour)),
	}}

	tick, subscribe := fakeTickSubscriber(t)

	manager := NewManager(wgMock, nil, alwaysConnected, subscribe)
	peerLog := log.WithField("peer", peerID)
	manager.AddPeer(&lazyconn.PeerConfig{PublicKey: peerID, Log: peerLog})
	// One second past the threshold after the open, on the manager clock.
	base := monotime.Now()
	manager.now = func() monotime.Time { return base + monotime.Time(DefaultAlignedInactivityThreshold+time.Second) }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go manager.Start(ctx)
	(<-tick)(time.Minute)
	select {
	case inactivePeers := <-manager.inactivePeersChan:
		assert.Contains(t, inactivePeers, peerID)
	case <-time.After(5 * time.Second):
		t.Fatal("expected the idle peer to close on the tick")
	}
}

// TestTickNeverClosesBeforeThresholdAfterOpen covers the open-time floor: the
// interface keeps the last activity across a lazy close, so a just-opened
// link with an old activity stamp must get the full aligned threshold. The
// tick comes just under the threshold after the open, on the manager clock.
func TestTickNeverClosesBeforeThresholdAfterOpen(t *testing.T) {
	peerID := "peer1"
	wgMock := &mockWgInterface{lastActivities: map[string]monotime.Time{
		peerID: monotime.Time(int64(monotime.Now()) - int64(time.Hour)),
	}}

	tick, subscribe := fakeTickSubscriber(t)

	manager := NewManager(wgMock, nil, alwaysConnected, subscribe)
	opened := monotime.Now()
	manager.now = func() monotime.Time { return opened }
	peerLog := log.WithField("peer", peerID)
	manager.AddPeer(&lazyconn.PeerConfig{PublicKey: peerID, Log: peerLog})
	manager.now = func() monotime.Time {
		return opened + monotime.Time(DefaultAlignedInactivityThreshold-time.Millisecond)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go manager.Start(ctx)
	(<-tick)(time.Minute)
	select {
	case inactivePeers := <-manager.inactivePeersChan:
		t.Fatalf("a link must not close before %s after the open, got %v", DefaultAlignedInactivityThreshold, inactivePeers)
	case <-time.After(300 * time.Millisecond):
	}
}

// TestTimerCheckKeepsStockIdleTime covers the fallback timer on mobile, which
// runs while no aligned tick arrives: it must judge a peer as stock, with the
// stock threshold from the later of its last activity and its open, so a link
// idle past the short aligned threshold stays open on the timer.
func TestTimerCheckKeepsStockIdleTime(t *testing.T) {
	peerID := "peer1"
	wgMock := &mockWgInterface{lastActivities: map[string]monotime.Time{
		peerID: monotime.Time(int64(monotime.Now()) - int64(time.Hour)),
	}}

	timer := make(chan time.Time)
	prev := newTicker
	newTicker = func(time.Duration) Ticker { return &fakeTickerMock{CChan: timer} }
	t.Cleanup(func() { newTicker = prev })
	noTicks := func(func(time.Duration)) func() { return func() {} }

	manager := NewManager(wgMock, nil, alwaysConnected, noTicks)
	opened := monotime.Now()
	var clock atomic.Int64
	clock.Store(int64(opened))
	manager.now = func() monotime.Time { return monotime.Time(clock.Load()) }
	manager.AddPeer(&lazyconn.PeerConfig{PublicKey: peerID, Log: log.WithField("peer", peerID)})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go manager.Start(ctx)

	clock.Store(int64(opened) + int64(DefaultInactivityThreshold-time.Second))
	timer <- time.Now()
	select {
	case inactivePeers := <-manager.inactivePeersChan:
		t.Fatalf("the timer check must keep the stock threshold from the open, got %v", inactivePeers)
	case <-time.After(300 * time.Millisecond):
	}

	clock.Store(int64(opened) + int64(DefaultInactivityThreshold+time.Second))
	timer <- time.Now()
	select {
	case inactivePeers := <-manager.inactivePeersChan:
		assert.Contains(t, inactivePeers, peerID, "the timer check closes the peer after the stock threshold")
	case <-time.After(5 * time.Second):
		t.Fatal("expected the peer to close on the timer check after the stock threshold")
	}
}

// fakeTickSubscriber replaces the timer with one that never fires and returns
// the tick function the manager subscribes, handed over once Start runs.
func fakeTickSubscriber(t *testing.T) (<-chan func(time.Duration), TickSubscriber) {
	t.Helper()
	prev := newTicker
	newTicker = func(time.Duration) Ticker { return &fakeTickerMock{CChan: make(chan time.Time)} }
	t.Cleanup(func() { newTicker = prev })

	tick := make(chan func(time.Duration), 1)
	return tick, func(f func(time.Duration)) func() {
		tick <- f
		return func() {}
	}
}
