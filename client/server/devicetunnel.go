package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal/logonwatch"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/mdm"
	"github.com/netbirdio/netbird/client/proto"
)

// envDisableDeviceTunnelWatcher skips registration of the console logoff
// watcher entirely, even when a device tunnel profile is configured.
const envDisableDeviceTunnelWatcher = "NB_DISABLE_DEVICE_TUNNEL_WATCHER"

// startDeviceTunnelWatcher watches for console logon and logoff and reverts
// the daemon to the device tunnel profile on logoff when one is configured,
// so the next logon screen has baseline connectivity again. Switching to a
// signed-in user's own profile is deliberately left to that user (tray or
// CLI) in DeviceTunnelModeAlways and DeviceTunnelModeSticky; only
// DeviceTunnelModeFallback ever acts on a logon, to restore whatever it
// displaced — see restorePreviousProfileOnLogon.
//
// The watcher registers unconditionally (configured or not) and rereads
// DeviceTunnelProfileStatePath on every event rather than once here, so
// provisioning can write, change, or remove that file at any time and have
// it take effect on the next event without a service restart.
func (s *Server) startDeviceTunnelWatcher() {
	if deviceTunnelWatcherDisabled() {
		log.Info("device tunnel watcher disabled via " + envDisableDeviceTunnelWatcher)
		return
	}

	svc, err := logonwatch.New()
	if err != nil {
		log.Warnf("failed to initialize logon detection, device tunnel will not revert on logoff: %v", err)
		return
	}

	err = svc.Register(func(event logonwatch.EventType) {
		switch event {
		case logonwatch.EventTypeLogon:
			s.restorePreviousProfileOnLogon()
		case logonwatch.EventTypeLogoff:
			state, ok, err := s.profileManager.GetDeviceTunnelProfile()
			if err != nil {
				log.Warnf("failed to read device tunnel profile on logoff: %v", err)
				return
			}
			if !ok {
				log.Debug("console logoff detected, no device tunnel profile configured")
				return
			}

			log.Info("console logoff detected, checking whether to revert to the device tunnel profile")
			if err := s.revertToDeviceTunnel(s.rootCtx, state); err != nil {
				log.Errorf("failed to revert to device tunnel profile: %v", err)
			}
		}
	})
	if err != nil {
		log.Errorf("failed to register logon detector: %v", err)
		return
	}

	log.Info("device tunnel watcher initialized")

	go func() {
		<-s.rootCtx.Done()
		log.Info("stopping logon event listener")
		if err := svc.Deregister(); err != nil {
			log.Errorf("failed to deregister logon detector: %v", err)
		}
	}()
}

// revertToDeviceTunnel switches the active profile to state's device tunnel
// profile and reconnects, gated by state.Mode as DeviceTunnelMode documents.
// A no-op switch (already the active profile, or DeviceTunnelModeFallback or
// DeviceTunnelModeSticky declining because something is connected) leaves
// the connection untouched.
func (s *Server) revertToDeviceTunnel(ctx context.Context, state profilemanager.DeviceTunnelState) error {
	switched, err := s.switchToDeviceTunnelOnLogoff(state)
	if err != nil {
		return fmt.Errorf("switch to device tunnel profile: %w", err)
	}
	if !switched {
		log.Debug("not reverting to the device tunnel profile")
		return nil
	}

	if _, err := s.Down(ctx, &proto.DownRequest{}); err != nil && !errors.Is(err, ErrServiceNotUp) {
		log.Warnf("failed to tear down previous connection before reverting to device tunnel: %v", err)
	}

	// Async: this call runs on the logon detector's only polling goroutine
	// (see logonwatch.Detector.poll), so a synchronous Up here would block
	// every later console event behind the connection attempt — up to the
	// 50-second wait Up falls back to without it — instead of just this one.
	if _, err := s.Up(ctx, &proto.UpRequest{Async: true}); err != nil {
		return fmt.Errorf("reconnect on device tunnel profile: %w", err)
	}
	return nil
}

// switchToDeviceTunnelOnLogoff applies state.Mode's logoff gate and, if it
// passes, switches to state's device tunnel profile. DeviceTunnelModeAlways
// has no gate of its own here beyond switchActiveProfileToLocked's existing
// already-active no-op — a manual switch away is simply reasserted at the
// next logoff. DeviceTunnelModeFallback and DeviceTunnelModeSticky share the
// one real gate, checked and acted on under the same lock so nothing can
// connect in between.
//
// The gate checks s.connectionGoroutineRunning() alongside s.clientRunning,
// the same pair Up itself checks: clientRunning alone is the daemon's
// intent, which a terminal connect failure (expired login, no MDM setup key)
// can leave true long after the retry goroutine already gave up — exactly
// the state a logoff takeover exists to fill in for.
func (s *Server) switchToDeviceTunnelOnLogoff(state profilemanager.DeviceTunnelState) (bool, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if deviceTunnelModeRespectsConnection(state.Mode) && s.clientRunning && s.connectionGoroutineRunning() {
		return false, nil
	}
	return s.switchToDeviceTunnelLocked(state)
}

// deviceTunnelModeRespectsConnection reports whether mode's gate at boot and
// logoff is "only step in when nothing is connected" — true for
// DeviceTunnelModeFallback and DeviceTunnelModeSticky, which share that gate
// and differ only in what happens after a takeover (see
// restorePreviousProfileOnLogon); false for DeviceTunnelModeAlways, which
// has no such gate.
func deviceTunnelModeRespectsConnection(mode profilemanager.DeviceTunnelMode) bool {
	return mode == profilemanager.DeviceTunnelModeFallback || mode == profilemanager.DeviceTunnelModeSticky
}

// switchToDeviceTunnelLocked switches to state's device tunnel profile and,
// in DeviceTunnelModeFallback, records whatever was active beforehand as the
// profile to restore on the next logon — see restorePreviousProfileOnLogon.
// Only DeviceTunnelModeFallback ever takes over a profile it means to give
// back; DeviceTunnelModeAlways and DeviceTunnelModeSticky are meant to make
// the device tunnel the steady state, not a temporary stand-in, so logon
// never acts on anything they did. The caller holds s.mutex and has already
// applied mode's own gate.
//
// The restore record is written before the switch, and the switch is what
// can still fail or no-op afterward: a takeover this cannot be undone for
// must not happen, so there is nothing to roll back if recording succeeds
// but switching does not — only the reverse needs a rollback, clearing the
// record a failed or no-op switch made moot.
func (s *Server) switchToDeviceTunnelLocked(state profilemanager.DeviceTunnelState) (bool, error) {
	activeProf, err := s.profileManager.GetActiveProfileState()
	if err != nil {
		return false, fmt.Errorf("active profile state: %w", err)
	}
	if activeProf.ID == state.ID {
		return false, nil
	}

	if state.Mode == profilemanager.DeviceTunnelModeFallback {
		if err := s.profileManager.SetDeviceTunnelPendingRestore(activeProf); err != nil {
			return false, fmt.Errorf("record profile to restore on next logon: %w", err)
		}
	}

	switched, err := s.switchActiveProfileToLocked(state.ID)
	if err != nil || !switched {
		if state.Mode == profilemanager.DeviceTunnelModeFallback {
			if clearErr := s.profileManager.ClearDeviceTunnelPendingRestore(); clearErr != nil {
				log.Warnf("failed to clear device tunnel pending restore after aborted switch: %v", clearErr)
			}
		}
		return switched, err
	}

	return true, nil
}

// restorePreviousProfileOnLogon undoes a DeviceTunnelModeFallback takeover:
// if fallback displaced a profile and nothing else has changed the active
// profile since, this switches back to it. It only ever acts while the
// device tunnel's configured mode is still DeviceTunnelModeFallback — if the
// mode was switched to DeviceTunnelModeAlways or DeviceTunnelModeSticky
// before the next logon, any leftover pending restore is stale and is
// discarded instead, since those modes want the device tunnel to stay put
// through logon. If fallback's takeover had also connected the device
// tunnel, that connection is torn down too — restoring the profile only
// swaps the config, not a live session's keys and peers, so leaving it
// running would mean "connected" under the wrong identity. Unlike
// revertToDeviceTunnel, this never reconnects: logon leaves the daemon idle
// with the right profile selected, ready for a manual Up.
func (s *Server) restorePreviousProfileOnLogon() {
	previous, ok, err := s.profileManager.GetDeviceTunnelPendingRestore()
	if err != nil {
		log.Warnf("failed to read device tunnel pending restore: %v", err)
		return
	}
	if !ok {
		return
	}

	state, ok, err := s.profileManager.GetDeviceTunnelProfile()
	if err != nil {
		log.Warnf("failed to read device tunnel profile on logon: %v", err)
		return
	}
	if !ok {
		return
	}

	if state.Mode != profilemanager.DeviceTunnelModeFallback {
		// A pending restore only ever gets written under
		// DeviceTunnelModeFallback. If the mode was switched away from
		// fallback before the next logon consumed it, DeviceTunnelModeAlways
		// and DeviceTunnelModeSticky both want the device tunnel to stay
		// put — discard the stale record rather than act on it.
		if err := s.profileManager.ClearDeviceTunnelPendingRestore(); err != nil {
			log.Warnf("failed to clear device tunnel pending restore: %v", err)
		}
		return
	}

	switched, wasRunning, giveUpChan := s.restoreProfileOnLogonLocked(previous, state.ID)
	if !switched || !wasRunning {
		return
	}
	s.finishDown(giveUpChan)
}

// restoreProfileOnLogonLocked does the locked identity swap for
// restorePreviousProfileOnLogon, and — when a connection was running under
// the displaced identity — tears it down in the same critical section as
// the switch, rather than leaving that to the caller afterward: releasing
// the lock in between would let a concurrent Up start a connection on the
// now-restored profile, only for this call to then cancel it. It reports
// whether it switched, whether a connection was running, and, when one was,
// the retry goroutine's giveUpChan for the caller to wait on with
// Server.finishDown outside the lock — mirroring the split Down itself uses
// around the same wait.
func (s *Server) restoreProfileOnLogonLocked(previous *profilemanager.ActiveProfileState, deviceTunnelID profilemanager.ID) (switched, wasRunning bool, giveUpChan chan struct{}) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	activeProf, err := s.profileManager.GetActiveProfileState()
	if err != nil {
		log.Warnf("failed to read active profile state on logon: %v", err)
		return false, false, nil
	}
	if activeProf.ID != deviceTunnelID {
		// Something else already changed the active profile since the
		// takeover; the recorded restore no longer applies to it.
		if err := s.profileManager.ClearDeviceTunnelPendingRestore(); err != nil {
			log.Warnf("failed to clear device tunnel pending restore: %v", err)
		}
		return false, false, nil
	}

	wasRunning = s.clientRunning
	giveUpChan = s.clientGiveUpChan

	log.Infof("console logon detected, restoring profile %s", previous.ID)
	if _, err := s.restoreActiveProfileToLocked(previous); err != nil {
		log.Warnf("failed to restore profile on logon: %v", err)
		return false, false, nil
	}
	if err := s.profileManager.ClearDeviceTunnelPendingRestore(); err != nil {
		log.Warnf("failed to clear device tunnel pending restore: %v", err)
	}

	if wasRunning {
		if err := s.cleanupConnection(); err != nil && !errors.Is(err, ErrServiceNotUp) {
			log.Warnf("failed to tear down device tunnel connection while restoring profile on logon: %v", err)
		}
	}

	return true, wasRunning, giveUpChan
}

// switchActiveProfileTo installs id as the active profile and reports
// whether it changed. Unlike SwitchProfile, this never checks the caller's
// identity: there is no external caller here, the daemon is switching on its
// own behalf in reaction to an OS event, exactly as the sleep handler's Up
// and Down calls already do.
func (s *Server) switchActiveProfileTo(id profilemanager.ID) (bool, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.switchActiveProfileToLocked(id)
}

// switchActiveProfileToLocked is switchActiveProfileTo's body, for a caller
// that already holds s.mutex — namely Start(), which needs the device
// tunnel profile selected before it reads the active profile for its own
// boot-time connect.
func (s *Server) switchActiveProfileToLocked(id profilemanager.ID) (bool, error) {
	activeProf, err := s.profileManager.GetActiveProfileState()
	if err != nil {
		return false, fmt.Errorf("active profile state: %w", err)
	}
	if activeProf.ID == id {
		return false, nil
	}

	resolved, err := s.profileManager.ProfileByID(id)
	if err != nil {
		return false, fmt.Errorf("resolve profile %s: %w", id, err)
	}

	next := &profilemanager.ActiveProfileState{
		ID:       resolved.ID,
		Username: legacyDirHint(resolved),
	}
	config, _, err := s.getConfig(next)
	if err != nil {
		return false, fmt.Errorf("load config of profile %s: %w", resolved.ID, err)
	}

	log.Infof("switching to profile %s (%s)", resolved.Name, resolved.ID)
	if err := s.profileManager.SetActiveProfileState(next); err != nil {
		return false, fmt.Errorf("set active profile state: %w", err)
	}
	s.config = config
	s.dropPendingAuthFlows()

	return true, nil
}

// restoreActiveProfileToLocked installs state as the active profile exactly
// as it was recorded at the moment DeviceTunnelModeFallback displaced it.
// Unlike switchActiveProfileToLocked, this never resolves the target through
// ProfileByID: the displaced profile can be a legacy, pre-migration one
// whose ID another user's own legacy profile shares, and ProfileByID's own
// doc comment warns it returns an arbitrary match in exactly that case.
// state.Username — captured by switchToDeviceTunnelLocked at the moment of
// displacement — is ActiveProfileState's own tiebreaker for this, and
// getConfig resolves through it via ActiveProfilePath, the same path
// GetActiveProfileState's caller already trusts. The caller holds s.mutex.
func (s *Server) restoreActiveProfileToLocked(state *profilemanager.ActiveProfileState) (bool, error) {
	activeProf, err := s.profileManager.GetActiveProfileState()
	if err != nil {
		return false, fmt.Errorf("active profile state: %w", err)
	}
	if activeProf.ID == state.ID && activeProf.Username == state.Username {
		return false, nil
	}

	config, _, err := s.getConfig(state)
	if err != nil {
		return false, fmt.Errorf("load config of profile %s: %w", state.ID, err)
	}

	log.Infof("restoring profile %s", state.ID)
	if err := s.profileManager.SetActiveProfileState(state); err != nil {
		return false, fmt.Errorf("set active profile state: %w", err)
	}
	s.config = config
	s.dropPendingAuthFlows()

	return true, nil
}

// preselectDeviceTunnelOnBoot switches the active profile to the configured
// device tunnel profile before Start loads it, gated by state.Mode as
// DeviceTunnelMode documents. Start's own auto-connect-at-boot logic always
// connects using whatever the active profile already is; without this, a
// machine rebooted while a user's profile was active would boot the lock
// screen straight onto that user's identity instead of the device tunnel's,
// because a plain reboot does not go through the logoff watcher — the
// watcher only reacts to a transition it observes while running, and it is
// not running yet this early in Start. The caller must hold s.mutex.
func (s *Server) preselectDeviceTunnelOnBoot() {
	if deviceTunnelWatcherDisabled() {
		return
	}

	state, ok, err := s.profileManager.GetDeviceTunnelProfile()
	if err != nil {
		log.Warnf("failed to read device tunnel profile: %v", err)
		return
	}
	if !ok {
		return
	}

	if !s.shouldPreselectDeviceTunnelOnBoot(state.Mode) {
		return
	}

	if _, err := s.switchToDeviceTunnelLocked(state); err != nil {
		log.Warnf("failed to preselect device tunnel profile at startup: %v", err)
	}
}

// shouldPreselectDeviceTunnelOnBoot applies mode's boot gate, as
// DeviceTunnelMode documents. DeviceTunnelModeFallback and
// DeviceTunnelModeSticky share the one real gate at boot;
// DeviceTunnelModeAlways switches unconditionally. The caller holds
// s.mutex.
func (s *Server) shouldPreselectDeviceTunnelOnBoot(mode profilemanager.DeviceTunnelMode) bool {
	if deviceTunnelModeRespectsConnection(mode) {
		return !s.activeProfileWouldAutoConnectLocked()
	}
	return true
}

// activeProfileWouldAutoConnectLocked reports whether the currently active
// profile would auto-connect on its own once Start resumes after the boot
// preselect — the same conditions Start itself checks right afterward:
// DisableAutoConnect, and, for a profile with no config on disk yet, an MDM
// setup key. Nothing has connected yet this early in startup, so this is
// how DeviceTunnelModeFallback and DeviceTunnelModeSticky tell "the user's
// own profile is about to come back up" from "this boot would otherwise
// leave the machine with no connection." The caller holds s.mutex.
func (s *Server) activeProfileWouldAutoConnectLocked() bool {
	activeProf, err := s.profileManager.GetActiveProfileState()
	if err != nil {
		log.Warnf("failed to read active profile state: %v", err)
		return false
	}

	if s.mdmLoader == nil {
		s.mdmLoader = mdm.NewLoader(nil)
	}
	config, existingConfig, err := s.getConfig(activeProf)
	if err != nil {
		log.Warnf("failed to load active profile config: %v", err)
		return false
	}

	if config.DisableAutoConnect {
		return false
	}
	if existingConfig {
		return true
	}
	_, ok := mdmSetupKey(config)
	return ok
}

func deviceTunnelWatcherDisabled() bool {
	val := os.Getenv(envDisableDeviceTunnelWatcher)
	if val == "" {
		return false
	}
	disabled, err := strconv.ParseBool(val)
	if err != nil {
		log.Warnf("failed to parse %s=%q: %v", envDisableDeviceTunnelWatcher, val, err)
		return false
	}
	return disabled
}
