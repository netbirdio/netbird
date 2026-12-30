package inactivity

import (
	"context"
	"io"
	"strconv"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal/lazyconn"
	"github.com/netbirdio/netbird/monotime"
)

// The lazy manager adds and removes peers from its event loop while the inactivity
// manager's ticker goroutine iterates the same peer set. Run with -race.
func TestAddRemoveWhileCheckingStats(t *testing.T) {
	prevTicker := newTicker
	t.Cleanup(func() { newTicker = prevTicker })

	fakeTick := make(chan time.Time)
	newTicker = func(time.Duration) Ticker {
		return &fakeTickerMock{CChan: fakeTick}
	}

	logger := log.New()
	logger.SetOutput(io.Discard)

	manager := NewManager(&mockWgInterface{lastActivities: map[string]monotime.Time{}}, nil, alwaysConnected, nil)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go manager.Start(ctx)

	const rounds = 500

	ticksDone := make(chan struct{})
	go func() {
		defer close(ticksDone)
		for range rounds {
			select {
			case fakeTick <- time.Now():
			case <-ctx.Done():
				return
			}
		}
	}()

	for i := range rounds {
		id := "peer" + strconv.Itoa(i)
		manager.AddPeer(&lazyconn.PeerConfig{PublicKey: id, Log: logger.WithField("peer", id)})
		manager.RemovePeer(id)
	}
	<-ticksDone
}
