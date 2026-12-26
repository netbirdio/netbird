package inactivity

import (
	"context"
	"fmt"
	"maps"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal/lazyconn"
	"github.com/netbirdio/netbird/monotime"
)

const (
	checkInterval = 1 * time.Minute
	// tickSlack is how long past the expected aligned tick the fallback
	// check waits, so a tick that arrives a little late still runs the
	// check.
	tickSlack = 10 * time.Second

	// connectTimeout is how long a watched peer may go without a connection and without
	// receiving data before it is reported inactive, so a wake that cannot connect stops
	// retrying instead of waiting out the inactivity threshold.
	connectTimeout = 1 * time.Minute

	DefaultInactivityThreshold = 15 * time.Minute
	MinimumInactivityThreshold = 1 * time.Minute

	// DefaultAlignedInactivityThreshold applies to the check on the aligned
	// heartbeat tick, which only mobile clients get. An idle peer there
	// wakes the phone with its keepalives, so it is closed after a minute
	// without traffic instead of 15. The minimum matches the resolution of
	// the interface activity recorder.
	DefaultAlignedInactivityThreshold = 1 * time.Minute
	MinimumAlignedInactivityThreshold = 5 * time.Second
)

var (
	stockLimits   = thresholdLimits{def: DefaultInactivityThreshold, min: MinimumInactivityThreshold}
	alignedLimits = thresholdLimits{def: DefaultAlignedInactivityThreshold, min: MinimumAlignedInactivityThreshold}
)

type WgInterface interface {
	LastActivities() map[string]monotime.Time
}

// ConnStateFunc reports whether the connection to the peer with the given public key is
// up. It is called from the manager's check goroutine without any manager lock held.
type ConnStateFunc func(peerKey string) bool

// TickSubscriber registers f to run on every aligned heartbeat tick, with
// the heartbeat period. f must not block. The returned func unregisters it.
type TickSubscriber func(f func(period time.Duration)) (unsubscribe func())

type interestedPeer struct {
	cfg *lazyconn.PeerConfig
	// addedAt is when the peer started being watched. Activity older than this does not
	// count against the peer, so it gets a full threshold from the moment it is added.
	addedAt monotime.Time
}

type Manager struct {
	inactivePeersChan chan map[string]struct{}

	iface       WgInterface
	isConnected ConnStateFunc
	// interestedPeers is guarded by interestedPeersMu: AddPeer and RemovePeer may run on any
	// goroutine, and checkStats reads it on the ticker goroutine.
	interestedPeers   map[string]interestedPeer
	interestedPeersMu sync.Mutex
	// inactivityThreshold applies to the timer check, tickThreshold to the
	// check on the aligned heartbeat tick.
	inactivityThreshold time.Duration
	tickThreshold       time.Duration
	subscribeTick       TickSubscriber

	// now is the clock for add times and idle checks, replaced in tests.
	now func() monotime.Time
}

// tickFeed carries the aligned heartbeat ticks into the Start loop. A nil c
// never delivers, so without a subscriber only the timer runs.
type tickFeed struct {
	c    chan time.Duration
	stop func()
}

type thresholdLimits struct {
	def time.Duration
	min time.Duration
}

// NewManager creates an inactivity manager that checks once per
// checkInterval with the stock threshold. isConnected must not be nil.
// With a subscribeTick it also checks on each aligned heartbeat tick,
// inside a wake the device has anyway, with the short aligned threshold.
// The timer then fires only while no tick arrives, so a client whose
// servers send no aligned heartbeat behaves as stock.
func NewManager(iface WgInterface, configuredThreshold *time.Duration, isConnected ConnStateFunc, subscribeTick TickSubscriber) *Manager {
	inactivityThreshold := stockLimits.resolve(configuredThreshold)
	var tickThreshold time.Duration
	if subscribeTick != nil {
		tickThreshold = alignedLimits.resolve(configuredThreshold)
	}

	log.Infof("inactivity threshold configured: %v, on aligned tick: %v", inactivityThreshold, tickThreshold)
	return &Manager{
		inactivePeersChan:   make(chan map[string]struct{}, 1),
		iface:               iface,
		isConnected:         isConnected,
		interestedPeers:     make(map[string]interestedPeer),
		inactivityThreshold: inactivityThreshold,
		tickThreshold:       tickThreshold,
		subscribeTick:       subscribeTick,
		now:                 monotime.Now,
	}
}

func (m *Manager) InactivePeersChan() chan map[string]struct{} {
	if m == nil {
		// return a nil channel that blocks forever
		return nil
	}

	return m.inactivePeersChan
}

func (m *Manager) AddPeer(peerCfg *lazyconn.PeerConfig) {
	if m == nil {
		return
	}

	m.interestedPeersMu.Lock()
	defer m.interestedPeersMu.Unlock()

	if _, exists := m.interestedPeers[peerCfg.PublicKey]; exists {
		return
	}

	peerCfg.Log.Infof("adding peer to inactivity manager")
	m.interestedPeers[peerCfg.PublicKey] = interestedPeer{cfg: peerCfg, addedAt: m.now()}
}

func (m *Manager) RemovePeer(peer string) {
	if m == nil {
		return
	}

	m.interestedPeersMu.Lock()
	defer m.interestedPeersMu.Unlock()

	pi, ok := m.interestedPeers[peer]
	if !ok {
		return
	}

	pi.cfg.Log.Debugf("remove peer from inactivity manager")
	delete(m.interestedPeers, peer)
}

func (m *Manager) Start(ctx context.Context) {
	if m == nil {
		return
	}

	ticker := newTicker(checkInterval)
	defer ticker.Stop()

	ticks := m.startTicks()
	defer ticks.stop()

	for {
		threshold := m.inactivityThreshold
		select {
		case <-ctx.Done():
			return
		case <-ticker.C():
		case period := <-ticks.c:
			// Push the fallback check out past the next expected tick, so
			// it only fires while the ticks stop.
			ticker.Reset(period + tickSlack)
			threshold = m.tickThreshold
		}

		idlePeers, err := m.checkStats(threshold)
		if err != nil {
			log.Errorf("error checking stats: %v", err)
			return
		}

		if len(idlePeers) == 0 {
			continue
		}

		m.notifyInactivePeers(ctx, idlePeers)
	}
}

func (m *Manager) startTicks() tickFeed {
	if m.subscribeTick == nil {
		return tickFeed{stop: func() {}}
	}
	c := make(chan time.Duration, 1)
	unsubscribe := m.subscribeTick(func(period time.Duration) {
		if period <= 0 {
			return
		}
		// A check still waiting covers this tick too.
		select {
		case c <- period:
		default:
		}
	})
	return tickFeed{c: c, stop: unsubscribe}
}

func (m *Manager) notifyInactivePeers(ctx context.Context, inactivePeers map[string]struct{}) {
	select {
	case m.inactivePeersChan <- inactivePeers:
	case <-ctx.Done():
		return
	default:
		return
	}
}

func (m *Manager) checkStats(threshold time.Duration) (map[string]struct{}, error) {
	lastActivities := m.iface.LastActivities()

	m.interestedPeersMu.Lock()
	peers := maps.Clone(m.interestedPeers)
	m.interestedPeersMu.Unlock()

	idlePeers := make(map[string]struct{})

	checkTime := time.Now()
	checkMono := m.now()
	for peerID, peer := range peers {
		lastActive, ok := lastActivities[peerID]
		if (!ok || lastActive < peer.addedAt) && m.connectTimedOut(peerID, peer, checkMono) {
			idlePeers[peerID] = struct{}{}
			continue
		}

		if !ok {
			// when peer is in connecting state
			peer.cfg.Log.Warnf("peer not found in wg stats")
			continue
		}

		if lastActive < peer.addedAt {
			peer.cfg.Log.Tracef("last activity predates watch start, measuring inactivity from watch start")
			lastActive = peer.addedAt
		}

		since := time.Duration(checkMono - lastActive)
		if since > threshold {
			peer.cfg.Log.Infof("peer is inactive since time: %s", checkTime.Add(-since).String())
			idlePeers[peerID] = struct{}{}
		}
	}

	return idlePeers, nil
}

// connectTimedOut reports whether a peer that has received no data since it started being
// watched has also gone without a connection for longer than connectTimeout at now.
func (m *Manager) connectTimedOut(peerID string, peer interestedPeer, now monotime.Time) bool {
	waited := time.Duration(now - peer.addedAt)
	if waited <= connectTimeout || m.isConnected(peerID) {
		return false
	}

	peer.cfg.Log.Infof("peer not connected and no traffic received %s after watch start, marking inactive", waited.Round(time.Second))
	return true
}

// resolve validates a configured threshold against the limits, falling back
// to the default. A nil threshold yields the default.
func (l thresholdLimits) resolve(configuredThreshold *time.Duration) time.Duration {
	threshold, err := l.validate(configuredThreshold)
	if err != nil {
		log.Warnf("invalid inactivity threshold configured: %v, using default: %v", err, l.def)
		return l.def
	}
	return threshold
}

func (l thresholdLimits) validate(configuredThreshold *time.Duration) (time.Duration, error) {
	if configuredThreshold == nil {
		return l.def, nil
	}
	if *configuredThreshold < l.min {
		return 0, fmt.Errorf("configured inactivity threshold %v is too low, minimum %v", *configuredThreshold, l.min)
	}
	return *configuredThreshold, nil
}
