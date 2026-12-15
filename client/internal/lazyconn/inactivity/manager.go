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

	// connectTimeout is how long a watched peer may go without a connection and without
	// receiving data before it is reported inactive, so a wake that cannot connect stops
	// retrying instead of waiting out the inactivity threshold.
	connectTimeout = 1 * time.Minute

	DefaultInactivityThreshold = 15 * time.Minute
	MinimumInactivityThreshold = 1 * time.Minute
)

type WgInterface interface {
	LastActivities() map[string]monotime.Time
}

// ConnStateFunc reports whether the connection to the peer with the given public key is
// up. It is called from the manager's check goroutine without any manager lock held.
type ConnStateFunc func(peerKey string) bool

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
	interestedPeers     map[string]interestedPeer
	interestedPeersMu   sync.Mutex
	inactivityThreshold time.Duration
}

// NewManager creates an inactivity manager. isConnected must not be nil.
func NewManager(iface WgInterface, configuredThreshold *time.Duration, isConnected ConnStateFunc) *Manager {
	inactivityThreshold, err := validateInactivityThreshold(configuredThreshold)
	if err != nil {
		inactivityThreshold = DefaultInactivityThreshold
		log.Warnf("invalid inactivity threshold configured: %v, using default: %v", err, DefaultInactivityThreshold)
	}

	log.Infof("inactivity threshold configured: %v", inactivityThreshold)
	return &Manager{
		inactivePeersChan:   make(chan map[string]struct{}, 1),
		iface:               iface,
		isConnected:         isConnected,
		interestedPeers:     make(map[string]interestedPeer),
		inactivityThreshold: inactivityThreshold,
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
	m.interestedPeers[peerCfg.PublicKey] = interestedPeer{cfg: peerCfg, addedAt: monotime.Now()}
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

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C():
			idlePeers, err := m.checkStats()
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

func (m *Manager) checkStats() (map[string]struct{}, error) {
	lastActivities := m.iface.LastActivities()

	m.interestedPeersMu.Lock()
	peers := maps.Clone(m.interestedPeers)
	m.interestedPeersMu.Unlock()

	idlePeers := make(map[string]struct{})

	checkTime := time.Now()
	for peerID, peer := range peers {
		lastActive, ok := lastActivities[peerID]
		if (!ok || lastActive < peer.addedAt) && m.connectTimedOut(peerID, peer) {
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

		since := monotime.Since(lastActive)
		if since > m.inactivityThreshold {
			peer.cfg.Log.Infof("peer is inactive since time: %s", checkTime.Add(-since).String())
			idlePeers[peerID] = struct{}{}
		}
	}

	return idlePeers, nil
}

// connectTimedOut reports whether a peer that has received no data since it started being
// watched has also gone without a connection for longer than connectTimeout.
func (m *Manager) connectTimedOut(peerID string, peer interestedPeer) bool {
	waited := monotime.Since(peer.addedAt)
	if waited <= connectTimeout || m.isConnected(peerID) {
		return false
	}

	peer.cfg.Log.Infof("peer not connected and no traffic received %s after watch start, marking inactive", waited.Round(time.Second))
	return true
}

func validateInactivityThreshold(configuredThreshold *time.Duration) (time.Duration, error) {
	if configuredThreshold == nil {
		return DefaultInactivityThreshold, nil
	}
	if *configuredThreshold < MinimumInactivityThreshold {
		return 0, fmt.Errorf("configured inactivity threshold %v is too low, using %v", *configuredThreshold, MinimumInactivityThreshold)
	}
	return *configuredThreshold, nil
}
