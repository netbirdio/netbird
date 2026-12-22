package guard

import (
	"context"
	"time"

	"github.com/cenkalti/backoff/v4"
	log "github.com/sirupsen/logrus"
)

// ConnStatus represents the connection state as seen by the guard.
type ConnStatus int

const (
	// ConnStatusDisconnected means neither ICE nor Relay is connected.
	ConnStatusDisconnected ConnStatus = iota
	// ConnStatusPartiallyConnected means one transport is usable and the other is not:
	// relay connected with ICE down, or ICE connected with the shared relay transport down.
	ConnStatusPartiallyConnected
	// ConnStatusConnected means all required connections are established.
	ConnStatusConnected
)

type connStatusFunc func() ConnStatus

// NetworkWatcher is the availability view the guard gates reconnects on.
type NetworkWatcher interface {
	IsOnline() bool
	Changed() <-chan struct{}
}

// Guard is responsible for the reconnection logic.
// It will trigger to send an offer to the peer then has connection issues.
// Watch these events:
// - Relay client reconnected to home server
// - Signal server connection state changed
// - ICE connection disconnected
// - Relayed connection disconnected
// - ICE candidate changes
// - Signal session with the peer renewed
type Guard struct {
	log                 *log.Entry
	isConnectedOnAllWay connStatusFunc
	timeout             time.Duration
	srWatcher           *SRWatcher
	// netWatcher gates reconnect attempts on OS-reported network availability;
	// nil disables gating.
	netWatcher              NetworkWatcher
	relayedConnDisconnected chan struct{}
	iCEConnDisconnected     chan struct{}
	signalSessionRenewed    chan struct{}
}

// NewGuard creates a reconnection guard for a peer connection. A nil netWatcher
// disables network availability gating.
func NewGuard(log *log.Entry, isConnectedFn connStatusFunc, timeout time.Duration, srWatcher *SRWatcher, netWatcher NetworkWatcher) *Guard {
	return &Guard{
		log:                     log,
		isConnectedOnAllWay:     isConnectedFn,
		timeout:                 timeout,
		srWatcher:               srWatcher,
		netWatcher:              netWatcher,
		relayedConnDisconnected: make(chan struct{}, 1),
		iCEConnDisconnected:     make(chan struct{}, 1),
		signalSessionRenewed:    make(chan struct{}, 1),
	}
}

func (g *Guard) Start(ctx context.Context, eventCallback func()) {
	g.log.Infof("starting guard for reconnection with MaxInterval: %s", g.timeout)
	g.reconnectLoopWithRetry(ctx, eventCallback)
}

func (g *Guard) SetRelayedConnDisconnected() {
	select {
	case g.relayedConnDisconnected <- struct{}{}:
	default:
	}
}

func (g *Guard) SetICEConnDisconnected() {
	select {
	case g.iCEConnDisconnected <- struct{}{}:
	default:
	}
}

// SetSignalSessionRenewed reports that the Signal session with the peer was agreed
// again. The peer dropped the bodies sent in the old session, so the guard offers
// again at once instead of waiting for its next tick, within the usual limits.
func (g *Guard) SetSignalSessionRenewed() {
	select {
	case g.signalSessionRenewed <- struct{}{}:
	default:
	}
}

// reconnectLoopWithRetry periodically checks the connection status and sends offers to re-establish connectivity.
//
// Behavior depends on the connection state reported by isConnectedOnAllWay:
//   - Connected: no action, the peer is fully reachable.
//   - Disconnected (neither ICE nor Relay): retries aggressively with exponential backoff (800ms doubling
//     up to timeout), never gives up. This ensures rapid recovery when the peer has no connectivity at all.
//   - PartiallyConnected (one transport usable, the other not): retries up to 3 times
//     with exponential backoff, then switches to one attempt per hour. This limits
//     signaling traffic while the peer still has a working path.
//
// External events (relay/ICE disconnect, signal/relay reconnect, candidate changes) reset the retry
// counter and backoff ticker, giving ICE a fresh chance after network conditions change.
func (g *Guard) reconnectLoopWithRetry(ctx context.Context, callback func()) {
	srReconnectedChan := g.srWatcher.NewListener()
	defer g.srWatcher.RemoveListener(srReconnectedChan)

	ticker := g.initialTicker(ctx)
	defer func() {
		// If backoff.Ticker.send is blocked, context.Done will not close the Ticker goroutine.
		// We have to explicitly call Stop, even if we use backoff.WithContext.
		ticker.Stop()
	}()

	tickerChannel := ticker.C

	iceState := &iceRetryState{log: g.log}
	defer iceState.reset()

	var netChanged <-chan struct{}
	if g.netWatcher != nil {
		netChanged = g.netWatcher.Changed()
	}

	// Whoever controls Signal delivery can force a renewal every second, so a renewal
	// offers at most once between two ticks and keeps the backoff and the ICE budget.
	renewalOffered := false

	for {
		select {
		case <-tickerChannel:
			renewalOffered = false
			// skip attempts while the OS reports no usable network; the
			// netChanged case below resumes the loop once it returns
			if g.netWatcher != nil && !g.netWatcher.IsOnline() {
				continue
			}
			switch g.isConnectedOnAllWay() {
			case ConnStatusConnected:
				// all good, nothing to do
			case ConnStatusDisconnected:
				callback()
			case ConnStatusPartiallyConnected:
				if iceState.shouldRetry() {
					callback()
				} else {
					iceState.enterHourlyMode()
					ticker.Stop()
					tickerChannel = iceState.hourlyC()
				}
			}

		case <-g.relayedConnDisconnected:
			g.log.Debugf("Relay connection changed, reset reconnection ticker")
			ticker.Stop()
			ticker = g.newReconnectTicker(ctx)
			tickerChannel = ticker.C
			iceState.reset()

		case <-g.iCEConnDisconnected:
			g.log.Debugf("ICE connection changed, reset reconnection ticker")
			ticker.Stop()
			ticker = g.newReconnectTicker(ctx)
			tickerChannel = ticker.C
			iceState.reset()

		case <-g.signalSessionRenewed:
			if renewalOffered {
				continue
			}
			g.log.Debugf("Signal session renewed, offer again if not connected")
			renewalOffered = g.offerOnRenewal(iceState, callback)

		case <-srReconnectedChan:
			g.log.Debugf("has network changes, reset reconnection ticker")
			ticker.Stop()
			ticker = g.newReconnectTicker(ctx)
			tickerChannel = ticker.C
			iceState.reset()

		case <-netChanged:
			// Re-arm for the next transition before acting on this one.
			netChanged = g.netWatcher.Changed()
			if !g.netWatcher.IsOnline() {
				continue
			}
			// Ticks skipped while offline drove the backoff towards its
			// maximum without ever attempting, and left the ICE budget
			// frozen — possibly in hourly mode. Recover on our own so the
			// peer does not depend on a signal or relay event that never
			// comes when both stayed up across the outage.
			g.log.Debugf("network is back, reset reconnection ticker")
			ticker.Stop()
			ticker = g.newReconnectTicker(ctx)
			tickerChannel = ticker.C
			iceState.reset()

		case <-ctx.Done():
			g.log.Debugf("context is done, stop reconnect loop")
			return
		}
	}
}

// offerOnRenewal offers as a tick would while the peer is disconnected or has ICE
// retries left, and reports whether it did. Once the budget is spent it leaves the
// hourly retries to the ticker.
func (g *Guard) offerOnRenewal(iceState *iceRetryState, callback func()) bool {
	if g.netWatcher != nil && !g.netWatcher.IsOnline() {
		return false
	}
	switch g.isConnectedOnAllWay() {
	case ConnStatusDisconnected:
		callback()
		return true
	case ConnStatusPartiallyConnected:
		if iceState.hourly == nil && iceState.shouldRetry() {
			callback()
			return true
		}
	}
	return false
}

// initialTicker give chance to the peer to establish the initial connection.
func (g *Guard) initialTicker(ctx context.Context) *backoff.Ticker {
	bo := backoff.WithContext(&backoff.ExponentialBackOff{
		InitialInterval:     3 * time.Second,
		RandomizationFactor: 0.1,
		Multiplier:          2,
		MaxInterval:         g.timeout,
		Stop:                backoff.Stop,
		Clock:               backoff.SystemClock,
	}, ctx)

	return backoff.NewTicker(bo)
}

func (g *Guard) newReconnectTicker(ctx context.Context) *backoff.Ticker {
	bo := backoff.WithContext(&backoff.ExponentialBackOff{
		InitialInterval:     800 * time.Millisecond,
		RandomizationFactor: 0.1,
		Multiplier:          2,
		MaxInterval:         g.timeout,
		Stop:                backoff.Stop,
		Clock:               backoff.SystemClock,
	}, ctx)

	ticker := backoff.NewTicker(bo)
	<-ticker.C // consume the initial tick what is happening right after the ticker has been created

	return ticker
}
