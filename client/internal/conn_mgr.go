package internal

import (
	"context"
	"maps"
	"os"
	"strconv"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/hbwatch"
	"github.com/netbirdio/netbird/client/internal/lazyconn"
	"github.com/netbirdio/netbird/client/internal/lazyconn/inactivity"
	"github.com/netbirdio/netbird/client/internal/lazyconn/manager"
	"github.com/netbirdio/netbird/client/internal/peer"
	"github.com/netbirdio/netbird/client/internal/peerstore"
	"github.com/netbirdio/netbird/route"
	"github.com/netbirdio/netbird/shared/alignedhb"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

// lazyForce is the resolved local decision for lazy connections, layered above the
// management feature flag. lazyForceNone defers to management.
type lazyForce int

const (
	lazyForceNone lazyForce = iota
	lazyForceOn
	lazyForceOff
)

// ConnMgr coordinates both lazy connections (established on-demand) and permanent peer connections.
//
// The connection manager is responsible for:
// - Managing lazy connections via the lazyConnManager
// - Maintaining a list of excluded peers that should always have permanent connections
// - Handling connection establishment based on peer signaling
//
// The implementation is not thread-safe; it is protected by engine.syncMsgMux.
// The only exception is ActivatePeer, which is safe for concurrent use so the
// DNS warm-up path can call it without contending on the engine mutex.
type ConnMgr struct {
	peerStore      *peerstore.Store
	statusRecorder *peer.Status
	iface          lazyconn.WGIface
	force          lazyForce
	// remoteLazyEnabled caches the account-wide lazy feature flag from management.
	// It is the default for peers that do not carry a per-peer lazy hint.
	remoteLazyEnabled bool

	lazyConnMgr *manager.Manager
	// lazyConnMgrMu guards the lazyConnMgr pointer for readers outside the
	// engine loop (ActivatePeer). Writers hold it in addition to
	// engine.syncMsgMux; all other reads stay under engine.syncMsgMux only.
	lazyConnMgrMu sync.RWMutex

	// reconcileRoutedIPs re-applies a peer's routed allowed IPs after its lazy wake endpoint is
	// (re)armed (Mode A at arm time). Injected by the engine; nil disables the reconcile.
	reconcileRoutedIPs func(peerKey string) error

	// appliedExcludeList is the exclude set last handed to the lazy manager, kept so an
	// unchanged set on the next sync skips the O(n) reconciliation.
	appliedExcludeList map[string]bool

	wg            sync.WaitGroup
	lazyCtx       context.Context
	lazyCtxCancel context.CancelFunc
}

// SetRoutedIPsReconciler injects the callback used to re-apply a peer's routed allowed IPs when
// its lazy wake endpoint is (re)armed. Must be called before the lazy manager starts.
func (e *ConnMgr) SetRoutedIPsReconciler(fn func(peerKey string) error) {
	e.reconcileRoutedIPs = fn
}

func NewConnMgr(engineConfig *EngineConfig, statusRecorder *peer.Status, peerStore *peerstore.Store, iface lazyconn.WGIface) *ConnMgr {
	e := &ConnMgr{
		peerStore:      peerStore,
		statusRecorder: statusRecorder,
		iface:          iface,
		force:          resolveLazyForce(engineConfig.LazyConnection),
	}
	return e
}

// Start initializes the connection manager. The lazy connection manager always runs so that
// per-peer lazy defaults (e.g. proxy peers) work even when the account flag is off; the
// account flag and the local override decide the default lazy state per peer (see
// PeerLazyDefault). Rosenpass peers stay lazy-capable too: their connections just never idle
// on their own, since rosenpass rekey traffic keeps them active.
func (e *ConnMgr) Start(ctx context.Context) {
	if e.lazyConnMgr != nil {
		log.Errorf("lazy connection manager is already started")
		return
	}

	e.initLazyManager(ctx)
	e.statusRecorder.UpdateLazyConnection(e.PeerLazyDefault(mgmProto.LazyState_LazyStateDefault))
}

// UpdatedRemoteFeatureFlag caches the account-wide lazy feature flag. The manager itself is
// not started or stopped here; the per-sync exclude-list reconciliation moves normal peers
// between the lazy and always-active sets when the flag flips.
func (e *ConnMgr) UpdatedRemoteFeatureFlag(_ context.Context, enabled bool) error {
	e.remoteLazyEnabled = enabled
	if e.isStartedWithLazyMgr() {
		e.statusRecorder.UpdateLazyConnection(e.PeerLazyDefault(mgmProto.LazyState_LazyStateDefault))
	}
	return nil
}

// PeerLazyDefault reports whether a peer should be lazy. The local override
// (NB_LAZY_CONN/MDM) wins over everything; without a local override the
// management per-peer state applies (LazyStateLazy/Eager force the decision),
// and LazyStateDefault follows the account-wide flag.
func (e *ConnMgr) PeerLazyDefault(state mgmProto.LazyState) bool {
	switch e.force {
	case lazyForceOn:
		return true
	case lazyForceOff:
		return false
	}

	switch state {
	case mgmProto.LazyState_LazyStateLazy:
		return true
	case mgmProto.LazyState_LazyStateEager:
		return false
	default:
		return e.remoteLazyEnabled
	}
}

// UpdateRouteHAMap updates the route HA mappings in the lazy connection manager
func (e *ConnMgr) UpdateRouteHAMap(haMap route.HAMap) {
	if !e.isStartedWithLazyMgr() {
		log.Debugf("lazy connection manager is not started, skipping UpdateRouteHAMap")
		return
	}

	e.lazyConnMgr.UpdateRouteHAMap(haMap)
}

// SetExcludeList sets the list of peer IDs that should always have permanent connections.
func (e *ConnMgr) SetExcludeList(ctx context.Context, peerIDs map[string]bool) {
	if e.lazyConnMgr == nil {
		return
	}

	// The exclude set is recomputed every sync but rarely changes; skip the O(n)
	// store lookups and reconciliation when it matches what was already applied.
	if maps.Equal(peerIDs, e.appliedExcludeList) {
		return
	}
	e.appliedExcludeList = maps.Clone(peerIDs)

	excludedPeers := make([]lazyconn.PeerConfig, 0, len(peerIDs))

	for peerID := range peerIDs {
		var peerConn *peer.Conn
		var exists bool
		if peerConn, exists = e.peerStore.PeerConn(peerID); !exists {
			log.Warnf("failed to find peer conn for peerID: %s", peerID)
			continue
		}

		excludedPeers = append(excludedPeers, newLazyPeerConfig(peerID, peerConn))
	}

	added := e.lazyConnMgr.ExcludePeer(excludedPeers)
	for _, peerID := range added {
		var peerConn *peer.Conn
		var exists bool
		if peerConn, exists = e.peerStore.PeerConn(peerID); !exists {
			// if the peer not exist in the store, it means that the engine will call the AddPeerConn in next step
			continue
		}

		peerConn.Log.Infof("peer has been added to lazy connection exclude list, opening permanent connection")
		if err := peerConn.Open(ctx); err != nil {
			peerConn.Log.Errorf("failed to open connection: %v", err)
		}
	}
}

// newLazyPeerConfig describes a peer connection to the lazy connection manager.
func newLazyPeerConfig(peerKey string, conn *peer.Conn) lazyconn.PeerConfig {
	return lazyconn.PeerConfig{
		PublicKey:    peerKey,
		AllowedIPs:   conn.WgConfig().AllowedIps,
		PeerConnID:   conn.ConnID(),
		Log:          conn.Log,
		PresharedKey: conn.IdlePresharedKey,
	}
}

// AddPeerConn registers a peer connection. permanent requests an always-active connection
// (the peer belongs to the exclude set: a forwarder, or a peer that is not lazy by policy).
// Non-permanent peers are handed to the lazy manager. The subsequent SetExcludeList call
// reconciles membership for existing peers across flag flips.
// active marks a peer whose connection was already established, e.g. one re-added after a
// network map modification: it is registered as active and its connection stays open, so the
// remote side does not have to signal a wake for a connection it still considers established.
func (e *ConnMgr) AddPeerConn(ctx context.Context, peerKey string, conn *peer.Conn, permanent, active bool) (exists bool) {
	if success := e.peerStore.AddPeerConn(peerKey, conn); !success {
		return true
	}

	if !e.isStartedWithLazyMgr() || permanent {
		e.openConn(ctx, conn)
		return
	}

	if !lazyconn.IsSupported(conn.AgentVersionString()) {
		conn.Log.Warnf("peer does not support lazy connection (%s), open permanent connection", conn.AgentVersionString())
		e.openConn(ctx, conn)
		return
	}

	excluded, err := e.addToLazyManager(newLazyPeerConfig(peerKey, conn), active)
	if err != nil {
		conn.Log.Errorf("failed to add peer to lazyconn manager: %v", err)
		e.openConn(ctx, conn)
		return
	}

	if excluded {
		conn.Log.Infof("peer is on lazy conn manager exclude list, opening connection")
		e.openConn(ctx, conn)
		return
	}

	if active {
		conn.Log.Infof("peer added to lazy conn manager as active")
		if err := conn.Open(ctx); err != nil {
			conn.Log.Errorf("failed to open connection, falling back to activity monitoring: %v", err)
			e.lazyConnMgr.DeactivatePeer(conn.ConnID())
		}
		return
	}

	conn.Log.Infof("peer added to lazy conn manager")
	return
}

func (e *ConnMgr) addToLazyManager(cfg lazyconn.PeerConfig, active bool) (excluded bool, err error) {
	if active {
		return e.lazyConnMgr.AddActivePeer(cfg)
	}
	return e.lazyConnMgr.AddPeer(cfg)
}

func (e *ConnMgr) openConn(ctx context.Context, conn *peer.Conn) {
	if err := conn.Open(ctx); err != nil {
		conn.Log.Errorf("failed to open connection: %v", err)
	}
}

func (e *ConnMgr) RemovePeerConn(peerKey string) {
	conn, ok := e.peerStore.Remove(peerKey)
	if !ok {
		return
	}
	// Conn.Close only removes the interface peer of a connection that is open, and
	// an idle lazy peer is on the interface through its activity listener without
	// ever having been opened. Removing it here covers every state, and is a no-op
	// when Close already did it.
	defer e.removeWgPeer(conn)
	defer conn.Close(false)

	if !e.isStartedWithLazyMgr() {
		return
	}

	e.lazyConnMgr.RemovePeer(peerKey)
	conn.Log.Infof("removed peer from lazy conn manager")
}

func (e *ConnMgr) removeWgPeer(conn *peer.Conn) {
	if err := e.iface.RemovePeer(conn.GetKey()); err != nil {
		conn.Log.Errorf("failed to remove peer from the interface: %v", err)
		return
	}
	conn.Log.Debugf("removed peer from the interface")
}

// ActivatePeer wakes an idle lazy connection. Unlike the rest of ConnMgr it is
// safe for concurrent use: the lazy manager pointer is read under lazyConnMgrMu
// and the manager itself is internally synchronized, so callers outside the
// engine loop (DNS warm-up) do not need engine.syncMsgMux.
func (e *ConnMgr) ActivatePeer(ctx context.Context, conn *peer.Conn) {
	e.lazyConnMgrMu.RLock()
	lazyConnMgr := e.lazyConnMgr
	started := lazyConnMgr != nil && e.lazyCtxCancel != nil
	e.lazyConnMgrMu.RUnlock()
	if !started {
		return
	}

	if found := lazyConnMgr.ActivatePeer(conn.GetKey()); found {
		if err := conn.Open(ctx); err != nil {
			conn.Log.Errorf("failed to open connection: %v", err)
		}
	}
}

// DeactivatePeer deactivates a peer connection in the lazy connection manager.
// If locally the lazy connection is disabled, we force the peer connection open.
func (e *ConnMgr) DeactivatePeer(conn *peer.Conn) {
	if !e.isStartedWithLazyMgr() {
		return
	}

	conn.Log.Infof("closing peer connection: remote peer initiated inactive, idle lazy state and sent GOAWAY")
	e.lazyConnMgr.DeactivatePeer(conn.ConnID())
}

func (e *ConnMgr) Close() {
	if !e.isStartedWithLazyMgr() {
		return
	}

	e.lazyCtxCancel()
	e.wg.Wait()

	e.lazyConnMgrMu.Lock()
	e.lazyConnMgr = nil
	e.lazyConnMgrMu.Unlock()

	e.appliedExcludeList = nil
}

func (e *ConnMgr) initLazyManager(engineCtx context.Context) {
	cfg := manager.Config{
		InactivityThreshold: inactivityThresholdEnv(),
		InactivityTick:      alignedTick(),
		ReconcileAllowedIPs: e.reconcileRoutedIPs,
	}

	e.lazyConnMgrMu.Lock()
	e.lazyConnMgr = manager.NewManager(cfg, engineCtx, e.peerStore, e.iface)
	e.lazyCtx, e.lazyCtxCancel = context.WithCancel(engineCtx)
	e.lazyConnMgrMu.Unlock()

	e.appliedExcludeList = nil

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.lazyConnMgr.Start(e.lazyCtx)
	}()
}

func (e *ConnMgr) isStartedWithLazyMgr() bool {
	return e.lazyConnMgr != nil && e.lazyCtxCancel != nil
}

// resolveLazyForce determines the local override. NB_LAZY_CONN takes precedence; when it
// is unset the MDM policy override (mdmState) applies. Either wins in both directions over
// the management feature flag; StateUnset for both defers to management.
func resolveLazyForce(mdmState lazyconn.State) lazyForce {
	state := lazyconn.EnvState()
	if state == lazyconn.StateUnset {
		state = mdmState
	}

	switch state {
	case lazyconn.StateOn:
		return lazyForceOn
	case lazyconn.StateOff:
		return lazyForceOff
	default:
		return lazyForceNone
	}
}

// alignedTick returns the aligned heartbeat tick for the inactivity check,
// or nil on builds that do not ask for the aligned heartbeat: the check
// then runs on the timer only, as stock.
func alignedTick() inactivity.TickSubscriber {
	if !alignedhb.Supported() {
		return nil
	}
	return func(f func(period time.Duration)) func() {
		unsubscribe, _ := hbwatch.OnTick(f)
		return unsubscribe
	}
}

func inactivityThresholdEnv() *time.Duration {
	envValue := os.Getenv(lazyconn.EnvInactivityThreshold)
	if envValue == "" {
		return nil
	}

	// Documented format: a Go duration such as "30m" or "1h".
	if d, err := time.ParseDuration(envValue); err == nil {
		if d <= 0 {
			return nil
		}
		return &d
	}

	// Backwards compatibility: a bare integer used to be interpreted as minutes.
	if parsedMinutes, err := strconv.Atoi(envValue); err == nil && parsedMinutes > 0 {
		d := time.Duration(parsedMinutes) * time.Minute
		return &d
	}

	log.Warnf("invalid %s value %q: expected a Go duration such as 30m or 1h", lazyconn.EnvInactivityThreshold, envValue)
	return nil
}
