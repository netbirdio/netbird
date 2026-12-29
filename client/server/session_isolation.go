package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/iface/netstack"
	"github.com/netbirdio/netbird/client/internal/ipcauth"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/internal/userfilter"
	"github.com/netbirdio/netbird/client/mdm"
	"github.com/netbirdio/netbird/client/proto"
	"github.com/netbirdio/netbird/util"
)

// EnvDisableSessionIsolation turns off disconnecting a user's profile when
// that user leaves the console or another user takes it over.
const EnvDisableSessionIsolation = "NB_DISABLE_SESSION_ISOLATION"

const (
	// sessionIsolationInterval is the backstop poll. Session-change
	// notifications trigger an evaluation immediately; the poll catches
	// anything they miss and runs the departure grace.
	sessionIsolationInterval = time.Second

	// departureGrace is how long the owner may be without an active session
	// while nobody else is at the console before the profile is disconnected.
	// It absorbs a session moving from the console to a remote connection;
	// another user at the console still disconnects at once.
	departureGrace = 2 * time.Second

	// restoreRetryDelay spaces out reconnect attempts that failed.
	restoreRetryDelay = 30 * time.Second

	// signInSettleDelay is how long after a sign-in the machine tunnel stays up
	// before the user's profile replaces it. The switch takes seconds, during
	// which Windows would apply the user's group policy and map their drives
	// without a domain controller.
	signInSettleDelay = 20 * time.Second

	// filterRetryInterval is how often the account filter is retried while
	// strict mode wants it and the interface is still being created, so it is
	// in place before peers are configured on the new interface.
	filterRetryInterval = 100 * time.Millisecond

	// reasonNetstack is why strict mode cannot hold a connection there.
	reasonNetstack = "strict session isolation cannot restrict access in netstack mode"

	sessionIsolationStateFile = "session_isolation.json"

	// observeAttempts and observeRetryDelay ride out a session that ends
	// while the sessions are being read.
	observeAttempts   = 3
	observeRetryDelay = 100 * time.Millisecond
)

// consoleState is one observation of the machine's interactive sessions.
type consoleState struct {
	// Console is the user signed in to the active console session. The zero
	// Principal means nobody: the logon screen, or no console at all.
	Console ipcauth.Principal
	// Active holds users with a session in use: at the console, locked at the
	// console, or connected remotely.
	Active []ipcauth.Principal
	// SignedIn holds every user with a session, active or disconnected.
	SignedIn []ipcauth.Principal
}

// consoleObserver reports who is signed in to the machine.
type consoleObserver interface {
	observe() (consoleState, error)
}

// retryingObserver reads the sessions again when a read fails, so a session
// that ends during a read does not count as sessions being unreadable. A
// failure that persists is returned.
type retryingObserver struct {
	inner consoleObserver
	delay time.Duration
}

func (o retryingObserver) observe() (consoleState, error) {
	st, err := o.inner.observe()
	for attempt := 1; err != nil && attempt < observeAttempts; attempt++ {
		log.Debugf("session isolation: observe sessions, reading again: %v", err)
		time.Sleep(o.delay)
		st, err = o.inner.observe()
	}
	return st, err
}

// runningProfile is what a connection was started with.
type runningProfile struct {
	id profilemanager.ID
	// path is the config file, empty when it could not be resolved.
	path   string
	config *profilemanager.Config
	// ifaceName is the interface the connection was started on. A later reload
	// of config may carry a saved name the connection does not use.
	ifaceName string
}

// enrollment is a registration learned outside s.mutex, for the peer with key.
type enrollment struct {
	key  string
	kind profilemanager.RegistrationKind
}

// isolationOwner is the owner recorded on a profile. Owned with a zero
// Principal is an owner that cannot be parsed, which isolation treats as
// nobody's: the profile stays down.
type isolationOwner struct {
	principal ipcauth.Principal
	owned     bool
	// profile is the connected profile the owner was read from, so an action
	// taken on the decision can tell the connection changed in between.
	profile profilemanager.ID
}

type isolationAction int

const (
	isolationNone isolationAction = iota
	isolationPark
	// isolationDeparting is an owner without an active session while nobody
	// else is at the console; it becomes a park once departureGrace passes.
	isolationDeparting
	isolationRestore
)

// isolationDecision is what the isolation loop does after one observation,
// and why.
type isolationDecision struct {
	action isolationAction
	reason string
}

// decideRunning picks the action for an observation while a profile is
// connected. prev is the previous observation: the owner leaving is a change
// from an active session to none, so a profile that connected at boot before
// anyone signed in stays up. observeErr is the failure of this observation.
// strict also takes the connection down when the owner leaves the console or
// signs out with nobody else there; by default only another user at the
// console does.
func decideRunning(owner isolationOwner, prev, st consoleState, observeErr error, strict bool) isolationDecision {
	if !owner.owned {
		return isolationDecision{}
	}
	if observeErr != nil {
		return isolationDecision{isolationPark, "the signed-in users cannot be determined"}
	}
	if isZeroPrincipal(owner.principal) {
		return isolationDecision{isolationPark, "the profile owner cannot be read"}
	}
	if !isZeroPrincipal(st.Console) && !samePrincipal(st.Console, owner.principal) {
		return isolationDecision{isolationPark, "another user is at the console"}
	}
	if !strict {
		return isolationDecision{}
	}
	if !containsPrincipal(prev.Active, owner.principal) || containsPrincipal(st.Active, owner.principal) {
		return isolationDecision{}
	}
	if !containsPrincipal(st.SignedIn, owner.principal) {
		return isolationDecision{isolationPark, "the owner signed out"}
	}
	return isolationDecision{isolationDeparting, "the owner left the console"}
}

// restoreCandidate returns the user whose parked profile may come back: the
// console user, or with nobody at the console, the single parked user with an
// active session (an owner who moved their session to a remote connection).
func restoreCandidate(st consoleState, isParked func(ipcauth.Principal) bool) (ipcauth.Principal, bool) {
	if !isZeroPrincipal(st.Console) {
		return st.Console, isParked(st.Console)
	}
	var found ipcauth.Principal
	n := 0
	for _, p := range st.Active {
		if !isParked(p) || (n > 0 && samePrincipal(found, p)) {
			continue
		}
		found = p
		n++
	}
	return found, n == 1
}

// mayHoldConnection reports whether owner may have their profile connected
// in this observation, and why not. An unowned profile always may.
func mayHoldConnection(owner isolationOwner, st consoleState, observeErr error) (bool, string) {
	if !owner.owned {
		return true, ""
	}
	if observeErr != nil {
		return false, "the signed-in users cannot be determined"
	}
	if isZeroPrincipal(owner.principal) {
		return false, "the profile owner cannot be read"
	}
	if !isZeroPrincipal(st.Console) && !samePrincipal(st.Console, owner.principal) {
		return false, "another user is at the console"
	}
	return true, ""
}

// isolationMode is what the MDM policy asks of session isolation.
type isolationMode struct {
	// strict restricts the interface to the owner on a shared device.
	strict bool
	// machineTunnel is set when the device has a connection of its own, which
	// takes over whenever the owner is not signed in.
	machineTunnel bool
}

// followsOwner reports whether the connection goes down when its owner leaves,
// even with nobody else at the console, and whether a profile with no recorded
// registration is taken for a user's.
func (m isolationMode) followsOwner() bool {
	return m.strict || m.machineTunnel
}

// mayHold is mayHoldConnection plus what the mode adds: with a machine tunnel,
// a user's connection never serves the logon screen. A user who switched away
// is still signed in and can still run programs, so only an active session
// counts.
func (m isolationMode) mayHold(owner isolationOwner, st consoleState, observeErr error) (bool, string) {
	allowed, reason := mayHoldConnection(owner, st, observeErr)
	if !allowed || !owner.owned || !m.machineTunnel {
		return allowed, reason
	}
	if !containsPrincipal(st.Active, owner.principal) {
		return false, "the owner has no active session"
	}
	return true, ""
}

func isZeroPrincipal(p ipcauth.Principal) bool {
	return p.Kind == "" && p.Value == ""
}

func samePrincipal(a, b ipcauth.Principal) bool {
	return a.Kind == b.Kind && strings.EqualFold(a.Value, b.Value)
}

func containsPrincipal(list []ipcauth.Principal, p ipcauth.Principal) bool {
	for _, x := range list {
		if samePrincipal(x, p) {
			return true
		}
	}
	return false
}

func envBool(name string) bool {
	val := os.Getenv(name)
	if val == "" {
		return false
	}
	v, err := strconv.ParseBool(val)
	if err != nil {
		log.Warnf("failed to parse %s: %v", name, err)
		return false
	}
	return v
}

// sessionIsolation disconnects a user's profile when that user leaves the
// console and reconnects it when they come back.
type sessionIsolation struct {
	server   *Server
	observer consoleObserver
	notify   <-chan struct{}
	// wake runs an evaluation at once, so a connect gets its account filter
	// without waiting for the next poll.
	wake chan struct{}
	// filter restricts the NetBird interface to the owner in strict mode.
	filter userfilter.Manager
	// filterPending is set while the filter is wanted but the interface does
	// not exist yet.
	filterPending atomic.Bool
	// policyUnreadable is set while the MDM policy source cannot be read, so
	// the failure is logged once per outage.
	policyUnreadable atomic.Bool
	// machineTunnel is whether the policy asked for the machine tunnel when it
	// was last read.
	machineTunnel atomic.Bool

	mu sync.Mutex
	// parked maps an owner principal to the profile the isolation took down.
	// It survives daemon restarts through the state file.
	parked map[string]profilemanager.ID
	// retryAt holds, per owner, when a failed reconnect may be tried again.
	retryAt map[string]time.Time
	// prev is the last observation, to tell a departure from never signed in.
	prev consoleState
	// departedAt is when the owner was first seen without an active session
	// while nobody else was at the console; zero when not departing.
	departedAt time.Time
	// signIns tells how long ago each user signed in.
	signIns signInTracker
}

// signInTracker remembers when users signed in. Users already signed in at the
// first observation count as signed in long ago.
type signInTracker struct {
	observed bool
	since    map[string]time.Time
}

func (t *signInTracker) update(signedIn []ipcauth.Principal, now time.Time) {
	since := make(map[string]time.Time, len(signedIn))
	for _, p := range signedIn {
		at, known := t.since[p.String()]
		if !known && t.observed {
			at = now
		}
		since[p.String()] = at
	}
	t.since, t.observed = since, true
}

// settled reports whether p has been signed in for at least signInSettleDelay.
func (t *signInTracker) settled(p ipcauth.Principal, now time.Time) bool {
	return now.Sub(t.since[p.String()]) >= signInSettleDelay
}

// newSessionIsolation returns nil when isolation is off or not supported here.
func newSessionIsolation(s *Server) *sessionIsolation {
	if envBool(EnvDisableSessionIsolation) {
		log.Infof("session isolation disabled by %s", EnvDisableSessionIsolation)
		return nil
	}
	// Without profile ownership every profile is shared, so there is no
	// owner to keep the connection away from other users.
	if ipcauth.ProfileOwnershipDisabled() {
		log.Infof("session isolation off: profile ownership is disabled")
		return nil
	}
	observer := newConsoleObserver()
	if observer == nil {
		return nil
	}
	iso := &sessionIsolation{
		server:   s,
		observer: retryingObserver{inner: observer, delay: observeRetryDelay},
		filter:   userfilter.New(),
		wake:     make(chan struct{}, 1),
		parked:   map[string]profilemanager.ID{},
		retryAt:  map[string]time.Time{},
	}
	iso.loadParked()
	return iso
}

// blockAutoconnect decides, before the daemon autoconnects at start, whether
// the active profile must stay down, and parks it when so.
func (i *sessionIsolation) blockAutoconnect(config *profilemanager.Config, id profilemanager.ID) bool {
	mode := i.modeNow()
	owner := isolationSubject(config, mode)
	st, err := i.observer.observe()

	i.mu.Lock()
	defer i.mu.Unlock()
	i.prev = st

	allowed, reason := mode.mayHold(owner, st, err)
	if netstackBlocks(owner, mode.strict) {
		allowed, reason = false, reasonNetstack
	}
	if allowed {
		return false
	}
	log.Infof("session isolation: not connecting profile %s of %s: %s", id, owner.principal, reason)
	if !isZeroPrincipal(owner.principal) {
		i.parked[owner.principal.String()] = id
		i.saveParked()
	}
	return true
}

// netstackBlocks reports whether strict mode cannot hold owner's connection:
// netstack mode creates no interface the account filter could restrict.
func netstackBlocks(owner isolationOwner, strict bool) bool {
	return strict && owner.owned && netstack.IsEnabled()
}

// checkConnect refuses connecting a profile whose owner may not hold the
// connection now. Every path that brings up a profile goes through it.
func (i *sessionIsolation) checkConnect(config *profilemanager.Config, id profilemanager.ID) error {
	mode := i.modeNow()
	owner := isolationSubject(config, mode)
	if !owner.owned {
		return nil
	}
	if netstackBlocks(owner, mode.strict) {
		log.Infof("session isolation: refusing to connect profile %s of %s: %s", id, owner.principal, reasonNetstack)
		return fmt.Errorf("profile %s cannot connect: %s", id, reasonNetstack)
	}
	st, err := i.observer.observe()
	if allowed, reason := mode.mayHold(owner, st, err); !allowed {
		log.Infof("session isolation: refusing to connect profile %s of %s: %s", id, owner.principal, reason)
		return fmt.Errorf("profile %s cannot connect now: %s", id, reason)
	}
	return nil
}

// kick asks the loop for an evaluation now. It never blocks.
func (i *sessionIsolation) kick() {
	select {
	case i.wake <- struct{}{}:
	default:
	}
}

func (i *sessionIsolation) start(ctx context.Context) {
	i.notify = newSessionNotifier(ctx)
	go i.run(ctx)
}

func (i *sessionIsolation) run(ctx context.Context) {
	mode := i.modeNow()
	log.Infof("session isolation started (strict: %t, machine tunnel: %t)", mode.strict, mode.machineTunnel)
	ticker := time.NewTicker(sessionIsolationInterval)
	defer ticker.Stop()

	for {
		var retry <-chan time.Time
		if i.filterPending.Load() {
			retry = time.After(filterRetryInterval)
		}
		select {
		case <-ctx.Done():
			i.removeFilter()
			return
		case <-ticker.C:
		case <-i.notify:
		case <-i.wake:
		case <-retry:
		}
		i.tick(ctx)
		// After the profile decision, so a returning owner's profile connects
		// before the machine tunnel would.
		i.server.machine.reconcile()
	}
}

// modeNow reads the isolation policy, so a change through MDM applies on the
// next evaluation. A policy source that cannot be read turns strict mode on: an
// administrator may have set it, and dropping it would open what it was there
// to close. The machine tunnel keeps its last known setting, as assuming it
// would disconnect profiles on devices that never had one.
func (i *sessionIsolation) modeNow() isolationMode {
	if i.server.mdmLoader == nil {
		return isolationMode{}
	}
	policy, err := i.server.mdmLoader.LoadWithError()
	if err != nil {
		if !i.policyUnreadable.Swap(true) {
			log.Warnf("session isolation: MDM policy unreadable, keeping strict mode on: %v", err)
		}
		return isolationMode{strict: true, machineTunnel: i.machineTunnel.Load()}
	}
	if i.policyUnreadable.Swap(false) {
		log.Infof("session isolation: MDM policy readable again")
	}
	strict, ok := policy.GetBool(mdm.KeyStrictSessionIsolation)
	_, machineTunnel := machineSetupKey(policy)
	i.machineTunnel.Store(machineTunnel)
	return isolationMode{strict: ok && strict, machineTunnel: machineTunnel}
}

func (i *sessionIsolation) tick(ctx context.Context) {
	st, err := i.observer.observe()
	if err != nil {
		log.Debugf("session isolation: observe sessions: %v", err)
	} else {
		i.mu.Lock()
		i.signIns.update(st.SignedIn, time.Now())
		i.mu.Unlock()
	}

	mode := i.modeNow()
	i.server.learnRegistration()
	owner, ifaceName, running := i.server.sessionOwner(mode)
	if running {
		i.tickRunning(ctx, owner, ifaceName, st, err, mode)
		return
	}
	i.filterPending.Store(false)
	i.removeFilter()
	i.tickIdle(ctx, st, err)
}

func (i *sessionIsolation) tickRunning(ctx context.Context, owner isolationOwner, ifaceName string, st consoleState, err error, mode isolationMode) {
	i.mu.Lock()
	prev := i.prev
	if err == nil {
		i.prev = st
	}
	if owner.owned {
		i.forgetLocked(owner.principal)
	}
	d := decideRunning(owner, prev, st, err, mode.followsOwner())
	if allowed, reason := mode.mayHold(owner, st, err); d.action == isolationNone && !allowed {
		d = isolationDecision{isolationPark, reason}
	}
	if d.action == isolationDeparting {
		// Keep comparing against the last observation that saw the owner
		// active, so the departure is not forgotten after one poll.
		i.prev = prev
		if i.departedAt.IsZero() {
			i.departedAt = time.Now()
		}
		if time.Since(i.departedAt) >= departureGrace {
			d.action = isolationPark
		}
	} else {
		i.departedAt = time.Time{}
	}
	i.mu.Unlock()

	if d.action == isolationPark {
		i.park(ctx, owner, d.reason)
		return
	}
	// A profile that waits for a login still counts as running, while the
	// machine tunnel holds the interface. That one serves whoever signs in.
	strict := mode.strict && !i.server.machine.holdsInterface()
	if reason := i.enforceFilter(owner, ifaceName, strict); reason != "" {
		i.park(ctx, owner, reason)
		// The filter would fail again right after a reconnect.
		i.deferRestore(owner.principal)
	}
}

// deferRestore holds off reconnecting owner for restoreRetryDelay.
func (i *sessionIsolation) deferRestore(owner ipcauth.Principal) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.retryAt[owner.String()] = time.Now().Add(restoreRetryDelay)
}

// restorable reports whether owner has a parked profile that may be
// reconnected now. The caller holds i.mu.
func (i *sessionIsolation) restorable(owner ipcauth.Principal) bool {
	_, parked := i.parked[owner.String()]
	return parked && time.Now().After(i.retryAt[owner.String()])
}

// enforceFilter keeps the NetBird interface restricted to the owner while
// strict mode holds the owner's connection, and lifts the restriction
// otherwise. It returns why the connection must go down when the filter
// cannot be installed, and an empty string otherwise.
func (i *sessionIsolation) enforceFilter(owner isolationOwner, ifaceName string, strict bool) string {
	i.filterPending.Store(false)
	if !strict || !owner.owned {
		i.removeFilter()
		return ""
	}
	if netstackBlocks(owner, strict) {
		return reasonNetstack
	}
	err := i.filter.Apply(ifaceName, owner.principal.Value)
	switch {
	case err == nil:
		return ""
	case errors.Is(err, userfilter.ErrInterfaceNotFound):
		i.filterPending.Store(true)
		// No interface yet, so nothing can use it; retried on the next tick.
		log.Debugf("session isolation: account filter not applied yet: %v", err)
		return ""
	default:
		return fmt.Sprintf("restrict the interface to the owner: %v", err)
	}
}

func (i *sessionIsolation) removeFilter() {
	if err := i.filter.Remove(); err != nil {
		log.Warnf("session isolation: remove account filter: %v", err)
	}
}

func (i *sessionIsolation) tickIdle(ctx context.Context, st consoleState, err error) {
	if err != nil {
		return
	}
	i.mu.Lock()
	i.prev = st
	i.departedAt = time.Time{}
	candidate, ok := restoreCandidate(st, i.restorable)
	settled := i.signIns.settled(candidate, time.Now())
	i.mu.Unlock()

	if ok && (settled || !i.server.machine.connected()) {
		i.restore(ctx, candidate)
	}
}

func (i *sessionIsolation) park(ctx context.Context, subject isolationOwner, reason string) {
	owner := subject.principal
	id, running := i.server.runningProfileID()
	if !running || (subject.profile != "" && id != subject.profile) {
		// The decision was about another connection; the next tick decides
		// about this one.
		log.Debugf("session isolation: not disconnecting: the connection of profile %s is gone", subject.profile)
		return
	}

	log.Infof("session isolation: disconnecting profile %s of %s: %s", id, owner, reason)
	start := time.Now()
	if _, err := i.server.Down(ctx, &proto.DownRequest{}); err != nil && !errors.Is(err, ErrServiceNotUp) {
		log.Errorf("session isolation: disconnect profile %s: %v", id, err)
		return
	}
	// The cached SSH JWT belongs to the owner; nobody else may be served it
	// while the owner is away.
	i.server.jwtCache.clear()
	log.Infof("session isolation: profile %s disconnected in %s", id, time.Since(start).Round(time.Millisecond))

	i.mu.Lock()
	defer i.mu.Unlock()
	i.departedAt = time.Time{}
	// An owner that cannot be read has no key to come back under.
	if isZeroPrincipal(owner) {
		return
	}
	i.parked[owner.String()] = id
	i.saveParked()
}

func (i *sessionIsolation) restore(ctx context.Context, owner ipcauth.Principal) {
	i.mu.Lock()
	id := i.parked[owner.String()]
	i.mu.Unlock()

	profile, err := i.server.profileManager.ProfileByID(id)
	if err != nil {
		log.Errorf("session isolation: find profile %s: %v", id, err)
		i.forget(owner)
		return
	}
	// The state file lives in a directory other users may be able to write
	// to, so an entry is only trusted for a profile the returning user owns:
	// at worst a tampered entry brings up the user's own profile.
	if !ownedBy(profile, owner) {
		log.Warnf("session isolation: not reconnecting profile %s for %s: the profile is not theirs", id, owner)
		i.forget(owner)
		return
	}

	log.Infof("session isolation: reconnecting profile %s of %s: the owner is back", id, owner)
	name := id.String()
	upCtx := ipcauth.ContextWithTarget(ctx, profile.Path)
	// Up runs the same connect check as an RPC caller, so a user who left
	// again since the decision is refused there.
	if _, err := i.server.Up(upCtx, &proto.UpRequest{ProfileName: &name, Async: true}); err != nil {
		log.Warnf("session isolation: reconnect profile %s, retrying in %s: %v", id, restoreRetryDelay, err)
		i.deferRestore(owner)
		return
	}
	i.forget(owner)
}

func (i *sessionIsolation) forget(owner ipcauth.Principal) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.forgetLocked(owner)
}

// forgetLocked drops a parked entry. The caller holds i.mu.
func (i *sessionIsolation) forgetLocked(owner ipcauth.Principal) {
	delete(i.retryAt, owner.String())
	if _, ok := i.parked[owner.String()]; !ok {
		return
	}
	delete(i.parked, owner.String())
	i.saveParked()
}

func (i *sessionIsolation) statePath() string {
	return filepath.Join(profilemanager.DefaultConfigPathDir, sessionIsolationStateFile)
}

// loadParked reads the parked profiles a previous daemon run left behind.
func (i *sessionIsolation) loadParked() {
	parked := map[string]profilemanager.ID{}
	if _, err := util.ReadJson(i.statePath(), &parked); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Warnf("session isolation: read %s: %v", i.statePath(), err)
		}
		return
	}
	i.parked = parked
}

// saveParked writes the parked profiles. The caller holds i.mu.
func (i *sessionIsolation) saveParked() {
	if err := util.WriteJsonWithRestrictedPermission(context.Background(), i.statePath(), i.parked); err != nil {
		log.Warnf("session isolation: write %s: %v", i.statePath(), err)
	}
}

func ownedBy(profile *profilemanager.Profile, owner ipcauth.Principal) bool {
	return len(profile.Owners) > 0 && samePrincipal(profile.Owners[0], owner)
}

// isolationSubject returns the owner session isolation keeps the profile for.
// A profile without owners, or registered with a setup key, is the machine's
// connection and not subject to isolation. A profile registered before the
// registration kind was recorded is subject only in strict mode, which an
// administrator turns on for shared devices. Any other recorded value is
// treated as a user's registration.
//
// With a machine tunnel the device has a connection of its own, so a profile
// someone registered with a setup key is that user's like any other.
func isolationSubject(config *profilemanager.Config, mode isolationMode) isolationOwner {
	if config == nil || len(config.Owners) == 0 {
		return isolationOwner{}
	}
	switch config.Registration {
	case profilemanager.RegistrationSetupKey:
		if !mode.machineTunnel {
			return isolationOwner{}
		}
	case profilemanager.RegistrationUnknown:
		if !mode.followsOwner() {
			return isolationOwner{}
		}
	}
	p, ok := ipcauth.ParsePrincipal(config.Owners[0])
	if !ok {
		return isolationOwner{owned: true}
	}
	return isolationOwner{principal: p, owned: true}
}

// newRunningProfile describes a connection about to start for activeProf.
func (s *Server) newRunningProfile(config *profilemanager.Config, activeProf *profilemanager.ActiveProfileState) runningProfile {
	path, err := s.profileManager.ActiveProfilePath(activeProf)
	if err != nil {
		log.Warnf("failed to resolve the config file of profile %s: %v", activeProf.ID, err)
	}
	running := runningProfile{id: activeProf.ID, path: path, config: config}
	if config != nil {
		running.ifaceName = config.WgIface
	}
	return running
}

// runningProfileID returns the profile of the current connection, and whether
// there is one.
func (s *Server) runningProfileID() (profilemanager.ID, bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.running.id, s.clientRunning
}

// noteEnrollment keeps a registration made with cfg for the isolation loop to
// record. It takes no lock, so the connect goroutine may call it.
func (s *Server) noteEnrollment(cfg *profilemanager.Config, kind profilemanager.RegistrationKind) {
	if kind == profilemanager.RegistrationUnknown || kind == cfg.Registration {
		return
	}
	s.enrolled.Store(&enrollment{key: cfg.PrivateKey, kind: kind})
}

// learnRegistration records a registration on the connected profile that the
// daemon's login handlers did not see: one the connect goroutine made with the
// MDM setup key, or an SSO registration told by the session deadline
// Management sends only for such a peer. The latter covers a profile that
// connects on its own and never logs in through the daemon.
func (s *Server) learnRegistration() {
	s.mutex.Lock()
	running := s.running
	if !s.clientRunning || running.config == nil || running.path == "" {
		s.mutex.Unlock()
		return
	}
	var kind profilemanager.RegistrationKind
	// Another peer's result stays until its profile is connected again.
	if e := s.enrolled.Load(); e != nil && e.key == running.config.PrivateKey && s.enrolled.CompareAndSwap(e, nil) {
		kind = e.kind
	} else if running.config.Registration == profilemanager.RegistrationUnknown &&
		!s.statusRecorder.GetSessionExpiresAt().IsZero() {
		kind = profilemanager.RegistrationSSO
	}
	if kind == profilemanager.RegistrationUnknown {
		s.mutex.Unlock()
		return
	}
	s.mutex.Unlock()

	// Stored first: a reload from here on reads the new kind, so it cannot put
	// the old one back over the running config.
	s.recordRegistration(registrationTarget{id: running.id, configPath: running.path}, kind)
	s.setRunningRegistration(running.id, running.config.PrivateKey, kind)
}

// setRunningRegistration marks the running config of profile id and peer key
// as registered with kind. It does nothing once another connection runs.
func (s *Server) setRunningRegistration(id profilemanager.ID, key string, kind profilemanager.RegistrationKind) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.running.id != id || s.running.config == nil || s.running.config.PrivateKey != key {
		return
	}
	// A copy, as the engine reads the original without the lock.
	config := *s.running.config
	config.Registration = kind
	s.running.config = &config
}

// sessionOwner returns the owner session isolation keeps the connected
// profile for, the name of its NetBird interface, and whether a profile is
// connected. It reads what the connection was started with, not the profile
// selected since.
func (s *Server) sessionOwner(mode isolationMode) (isolationOwner, string, bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if !s.clientRunning {
		return isolationOwner{}, "", false
	}
	owner := isolationSubject(s.running.config, mode)
	owner.profile = s.running.id
	return owner, s.running.ifaceName, true
}
