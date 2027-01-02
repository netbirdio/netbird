package manager

import (
	"context"
	"errors"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/peers"
	"github.com/netbirdio/netbird/management/internals/modules/peers/ephemeral"
	"github.com/netbirdio/netbird/management/server/activity"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/shared/management/status"

	"github.com/netbirdio/netbird/management/server/store"
)

const (
	// cleanupWindow is the time window to wait after nearest peer deadline to start the cleanup procedure.
	cleanupWindow = 1 * time.Minute
)

var (
	timeNow = time.Now
)

type ephemeralPeer struct {
	id        string
	accountID string
	deadline  time.Time
	next      *ephemeralPeer
}

// todo: consider to remove peer from ephemeral list when the peer has been deleted via API. If we do not do it
// in worst case we will get invalid error message in this manager.

// EphemeralManager keep a list of ephemeral peers. After EphemeralLifeTime inactivity the peer will be deleted
// automatically. Inactivity means the peer disconnected from the Management server.
type EphemeralManager struct {
	store        store.Store
	peersManager peers.Manager

	headPeer  *ephemeralPeer
	tailPeer  *ephemeralPeer
	peersLock sync.Mutex
	timer     *time.Timer
	stopped   bool

	lifeTime      time.Duration
	cleanupWindow time.Duration

	// metrics is nil-safe; methods on telemetry.EphemeralPeersMetrics
	// no-op when the receiver is nil so deployments without an app
	// metrics provider work unchanged.
	metrics *telemetry.EphemeralPeersMetrics
}

// NewEphemeralManager instantiate new EphemeralManager
func NewEphemeralManager(store store.Store, peersManager peers.Manager) *EphemeralManager {
	return &EphemeralManager{
		store:        store,
		peersManager: peersManager,

		lifeTime:      ephemeral.EphemeralLifeTime,
		cleanupWindow: cleanupWindow,
	}
}

// SetMetrics attaches a metrics collector. Safe to call once before
// LoadInitialPeers; later attachment is fine but earlier loads won't be
// reflected in the gauge. Pass nil to detach.
func (e *EphemeralManager) SetMetrics(m *telemetry.EphemeralPeersMetrics) {
	e.peersLock.Lock()
	e.metrics = m
	e.peersLock.Unlock()
}

// LoadInitialPeers load from the database the ephemeral type of peers and schedule a cleanup procedure to the head
// of the linked list (to the most deprecated peer). At the end of cleanup it schedules the next cleanup to the new
// head.
func (e *EphemeralManager) LoadInitialPeers(ctx context.Context) {
	e.peersLock.Lock()
	defer e.peersLock.Unlock()

	e.loadEphemeralPeers(ctx)
	e.startTimer(ctx)
}

// Stop stops the timer, drops the tracked peers and keeps a running cleanup from
// scheduling another one or putting peers back on the list.
func (e *EphemeralManager) Stop() {
	e.peersLock.Lock()
	defer e.peersLock.Unlock()

	e.stopped = true
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}

	var pending int64
	for p := e.headPeer; p != nil; p = p.next {
		pending++
	}
	e.headPeer = nil
	e.tailPeer = nil
	e.metrics.DecPending(pending)
}

// OnPeerConnected remove the peer from the linked list of ephemeral peers. Because it has been called when the peer
// is active the manager will not delete it while it is active.
func (e *EphemeralManager) OnPeerConnected(ctx context.Context, peer *nbpeer.Peer) {
	if !peer.Ephemeral {
		return
	}

	log.WithContext(ctx).Tracef("remove peer from ephemeral list: %s", peer.ID)

	e.peersLock.Lock()
	defer e.peersLock.Unlock()

	if e.removePeer(peer.ID) {
		e.metrics.DecPending(1)
	}

	// stop the unnecessary timer
	if e.headPeer == nil && e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
}

// OnPeerDisconnected add the peer to the linked list of ephemeral peers. Because of the peer
// is inactive it will be deleted after the EphemeralLifeTime period.
func (e *EphemeralManager) OnPeerDisconnected(ctx context.Context, peer *nbpeer.Peer) {
	if !peer.Ephemeral {
		return
	}

	log.WithContext(ctx).Tracef("add peer to ephemeral list: %s", peer.ID)

	e.peersLock.Lock()
	defer e.peersLock.Unlock()

	if e.stopped {
		return
	}

	// a retried peer may have reconnected while on the list, so its deadline restarts
	if !e.removePeer(peer.ID) {
		e.metrics.IncPending()
	}
	e.addPeer(peer.AccountID, peer.ID, e.newDeadLine())
	e.startTimer(ctx)
}

// startTimer schedules a cleanup for the head of the list, if none is pending,
// on a detached copy of ctx. Use it for contexts from outside the cleanup.
func (e *EphemeralManager) startTimer(ctx context.Context) {
	if delay, ok := e.nextCleanupDelay(); ok {
		e.scheduleCleanup(ctx, delay)
	}
}

// startNextTimer is startTimer for the cleanup's own context, which is
// already detached and is used as it is.
func (e *EphemeralManager) startNextTimer(ctx context.Context) {
	if delay, ok := e.nextCleanupDelay(); ok {
		e.scheduleNextCleanup(ctx, delay)
	}
}

func (e *EphemeralManager) nextCleanupDelay() (time.Duration, bool) {
	if e.stopped || e.timer != nil || e.headPeer == nil {
		return 0, false
	}

	delay := e.headPeer.deadline.Sub(timeNow()) + e.cleanupWindow
	if delay < 0 {
		delay = 0
	}
	return delay, true
}

// scheduleCleanup runs the cleanup after delay. The cleanup must not run on
// the caller's context: that is often a request's, such as the login of the
// peer that started tracking, and it is cancelled long before the delay is
// over, which would make every deletion of the cleanup fail. Its values are
// kept, for the logs.
func (e *EphemeralManager) scheduleCleanup(ctx context.Context, delay time.Duration) {
	e.scheduleNextCleanup(context.WithoutCancel(ctx), delay)
}

// scheduleNextCleanup runs the cleanup after delay on ctx as it is. A cleanup
// reschedules itself on its own context, which is already detached: wrapping
// it again would nest one more layer for every run.
func (e *EphemeralManager) scheduleNextCleanup(ctx context.Context, delay time.Duration) {
	e.timer = time.AfterFunc(delay, func() {
		e.cleanup(ctx)
	})
}

func (e *EphemeralManager) loadEphemeralPeers(ctx context.Context) {
	if e.stopped {
		return
	}

	peers, err := e.store.GetAllEphemeralPeers(ctx, store.LockingStrengthNone)
	if err != nil {
		log.WithContext(ctx).Debugf("failed to load ephemeral peers: %s", err)
		return
	}

	t := e.newDeadLine()
	for _, p := range peers {
		e.addPeer(p.AccountID, p.ID, t)
	}
	e.metrics.AddPending(int64(len(peers)))

	log.WithContext(ctx).Debugf("loaded ephemeral peer(s): %d", len(peers))
}

func (e *EphemeralManager) cleanup(ctx context.Context) {
	log.Tracef("on ephemeral cleanup")
	deletePeers := make(map[string]*ephemeralPeer)

	e.peersLock.Lock()
	now := timeNow()
	for p := e.headPeer; p != nil; p = p.next {
		if now.Before(p.deadline) {
			break
		}

		deletePeers[p.id] = p
		e.headPeer = p.next
		if p.next == nil {
			e.tailPeer = nil
		}
	}

	e.timer = nil
	e.startNextTimer(ctx)

	e.peersLock.Unlock()

	// Drop the gauge by the number of entries we just took off the list,
	// regardless of whether the subsequent DeletePeers call succeeds. The
	// list invariant is what the gauge tracks; failed deletes are added back
	// by requeuePeers and counted separately via CountCleanupError.
	if len(deletePeers) > 0 {
		e.metrics.CountCleanupRun()
		e.metrics.DecPending(int64(len(deletePeers)))
	}

	peerIDsPerAccount := make(map[string][]string)
	for id, p := range deletePeers {
		peerIDsPerAccount[p.accountID] = append(peerIDsPerAccount[p.accountID], id)
	}

	for accountID, peerIDs := range peerIDsPerAccount {
		log.WithContext(ctx).Debugf("cleanup: deleting %d ephemeral peers for account %s: %s", len(peerIDs), accountID, peerIDs)
		err := e.peersManager.DeletePeers(ctx, accountID, peerIDs, activity.SystemInitiator, true)
		if err != nil {
			log.WithContext(ctx).Errorf("failed to delete ephemeral peers: %s", err)
			e.metrics.CountCleanupError()
			// the account is gone, there is nothing left to retry
			if s, ok := status.FromError(err); ok && s.Type() == status.NotFound {
				continue
			}
			failedIDs := peerIDs
			var deleteErr *peers.DeletePeersError
			if errors.As(err, &deleteErr) {
				failedIDs = deleteErr.PeerIDs
			}
			e.requeuePeers(ctx, accountID, failedIDs)
			e.metrics.CountPeersCleaned(int64(len(peerIDs) - len(failedIDs)))
			continue
		}
		e.metrics.CountPeersCleaned(int64(len(peerIDs)))
	}
}

// requeuePeers puts peers that could not be deleted back on the list to be retried later.
func (e *EphemeralManager) requeuePeers(ctx context.Context, accountID string, peerIDs []string) {
	e.peersLock.Lock()
	defer e.peersLock.Unlock()

	if e.stopped {
		return
	}

	listed := make(map[string]struct{})
	for p := e.headPeer; p != nil; p = p.next {
		listed[p.id] = struct{}{}
	}

	for _, id := range peerIDs {
		if _, ok := listed[id]; ok {
			continue
		}
		e.addPeer(accountID, id, e.newDeadLine())
		e.metrics.IncPending()
	}
	e.startNextTimer(ctx)
}

func (e *EphemeralManager) addPeer(accountID string, peerID string, deadline time.Time) {
	ep := &ephemeralPeer{
		id:        peerID,
		accountID: accountID,
		deadline:  deadline,
	}

	if e.headPeer == nil {
		e.headPeer = ep
	}
	if e.tailPeer != nil {
		e.tailPeer.next = ep
	}
	e.tailPeer = ep
}

// removePeer drops the entry from the linked list. Returns true if a
// matching entry was found and removed so callers can keep the pending
// metric gauge in sync.
func (e *EphemeralManager) removePeer(id string) bool {
	if e.headPeer == nil {
		return false
	}

	if e.headPeer.id == id {
		e.headPeer = e.headPeer.next
		if e.tailPeer.id == id {
			e.tailPeer = nil
		}
		return true
	}

	for p := e.headPeer; p.next != nil; p = p.next {
		if p.next.id == id {
			// if we remove the last element from the chain then set the last-1 as tail
			if e.tailPeer.id == id {
				e.tailPeer = p
			}
			p.next = p.next.next
			return true
		}
	}
	return false
}

func (e *EphemeralManager) newDeadLine() time.Time {
	return timeNow().Add(e.lifeTime)
}
