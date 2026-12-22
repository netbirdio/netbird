package guard

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/peer/ice"
)

// newSessionTestGuard builds a guard whose ticks are seconds apart, as in production.
func newSessionTestGuard(status connStatusFunc) *Guard {
	srw := NewSRWatcher(nil, nil, nil, ice.Config{})
	return NewGuard(log.WithField("test", "guard"), status, 30*time.Second, srw, nil)
}

// TestGuard_OffersAtOnceWhenTheSignalSessionIsRenewed covers a peer that restarted:
// it dropped the OFFER sent in the old Signal session, and the guard's next tick is
// seconds away. The renewal must trigger an offer before even the reset ticker's
// first tick, 800ms out.
func TestGuard_OffersAtOnceWhenTheSignalSessionIsRenewed(t *testing.T) {
	var checks, attempts atomic.Int32
	g := newSessionTestGuard(func() ConnStatus {
		checks.Add(1)
		return ConnStatusDisconnected
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go g.Start(ctx, func() { attempts.Add(1) })

	// The initial ticker fires once at start, then waits 3s.
	firstCtx, stopFirst := context.WithTimeout(ctx, 2*time.Second)
	defer stopFirst()
	select {
	case <-firstCtx.Done():
		t.Fatal("the guard did not make its first attempt")
	case <-pollUntil(firstCtx, func() bool { return attempts.Load() == 1 }):
	}

	g.SetSignalSessionRenewed()

	renewCtx, stopRenew := context.WithTimeout(ctx, 400*time.Millisecond)
	defer stopRenew()
	select {
	case <-renewCtx.Done():
		t.Fatalf("no offer within 400ms of the Signal session renewal, attempts=%d", attempts.Load())
	case <-pollUntil(renewCtx, func() bool { return attempts.Load() == 2 }):
	}
}

// renewAndWait reports a renewal and waits until the guard checked the connection
// for it, which also means it finished handling the renewal before.
func renewAndWait(t *testing.T, ctx context.Context, g *Guard, checks *atomic.Int32) {
	t.Helper()
	want := checks.Load() + 1
	g.SetSignalSessionRenewed()
	waitCtx, stop := context.WithTimeout(ctx, 400*time.Millisecond)
	defer stop()
	select {
	case <-waitCtx.Done():
		t.Fatalf("the guard did not check the connection after renewal %d", want-1)
	case <-pollUntil(waitCtx, func() bool { return checks.Load() >= want }):
	}
}

// startCounting starts g with status and waits for its first check at start.
func startCounting(t *testing.T, status ConnStatus) (*Guard, context.Context, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	checks, attempts := new(atomic.Int32), new(atomic.Int32)
	g := newSessionTestGuard(func() ConnStatus {
		checks.Add(1)
		return status
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go g.Start(ctx, func() { attempts.Add(1) })

	startCtx, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	select {
	case <-startCtx.Done():
		t.Fatal("the guard did not check the connection at start")
	case <-pollUntil(startCtx, func() bool { return checks.Load() == 1 }):
	}
	return g, ctx, checks, attempts
}

// TestGuard_SignalSessionRenewalLeavesAConnectedPeerAlone checks that a renewal does
// not offer to a peer that is connected on every way.
func TestGuard_SignalSessionRenewalLeavesAConnectedPeerAlone(t *testing.T) {
	g, ctx, checks, attempts := startCounting(t, ConnStatusConnected)

	renewAndWait(t, ctx, g, checks)
	// The second renewal is only checked once the first was handled in full.
	renewAndWait(t, ctx, g, checks)
	assert.Zero(t, attempts.Load(), "a renewal must not offer to a connected peer")
}

// Whoever controls Signal delivery can force a renewal every second by replaying an
// old body. For a peer whose relay is up and ICE keeps failing, as behind a hard NAT,
// renewals must spend the same three ICE retries a tick would, not reset them.
func TestGuard_SignalSessionRenewalsKeepTheICERetryBudget(t *testing.T) {
	g, ctx, checks, attempts := startCounting(t, ConnStatusPartiallyConnected)
	require.Equal(t, int32(1), attempts.Load(), "the first tick spends one ICE retry")

	for range 2 * maxICERetries {
		renewAndWait(t, ctx, g, checks)
	}
	renewAndWait(t, ctx, g, checks)
	assert.Equal(t, int32(maxICERetries), attempts.Load(), "renewals must not offer past the ICE retry budget")
}

// TestGuard_SignalSessionRenewalLeavesHourlyRetriesToTheTicker covers the hourly mode a
// spent budget switches to, where a forced renewal must not offer either.
func TestGuard_SignalSessionRenewalLeavesHourlyRetriesToTheTicker(t *testing.T) {
	var attempts int
	g := newSessionTestGuard(func() ConnStatus { return ConnStatusPartiallyConnected })
	iceState := &iceRetryState{log: g.log}
	iceState.enterHourlyMode()
	defer iceState.reset()

	g.offerOnRenewal(iceState, func() { attempts++ })
	assert.Zero(t, attempts, "a renewal must not offer in hourly mode")
}
