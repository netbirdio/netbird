//go:build !android && !ios && !freebsd && !js

package main

import (
	"context"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/netbirdio/netbird/client/mdm"
	"github.com/netbirdio/netbird/client/ui/services"
)

func (t *Tray) onStatusEvent(ev *application.CustomEvent) {
	st, ok := ev.Data.(services.Status)
	if !ok {
		return
	}
	t.applyStatus(st)
}

// applyStatus repaints the tray from a daemon snapshot. Icon refresh is skipped
// when no icon-relevant input changed: the daemon emits rapid SubscribeStatus
// bursts during health probes that would otherwise spam Shell_NotifyIcon.
func (t *Tray) applyStatus(st services.Status) {
	t.statusMu.Lock()
	connected := strings.EqualFold(st.Status, services.StatusConnected)
	iconChanged := connected != t.connected || st.Status != t.lastStatus
	// The daemon re-emits SessionExpired on every snapshot while expired; act
	// only on the transition into it so the notification fires once.
	sessionExpiredEnter := strings.EqualFold(st.Status, services.StatusSessionExpired) &&
		!strings.EqualFold(t.lastStatus, services.StatusSessionExpired)

	triggerLogin := t.consumePendingConnectLogin(st.Status)
	checkSignIn := !t.signInChecked && t.signInDecided(st.Status, time.Now())
	if checkSignIn {
		t.signInChecked = true
	}

	daemonVersionChanged := st.DaemonVersion != "" && st.DaemonVersion != t.lastDaemonVersion
	t.connected = connected
	t.lastStatus = st.Status
	if daemonVersionChanged {
		t.lastDaemonVersion = st.DaemonVersion
	}

	revisionChanged := st.NetworksRevision != t.lastNetworksRevision
	t.lastNetworksRevision = st.NetworksRevision
	t.statusMu.Unlock()

	if triggerLogin {
		t.app.Event.Emit(services.EventTriggerLogin)
	} else if checkSignIn {
		go t.loginAtSignIn(st.Status)
	}

	// Cache-only; the row is painted by the relayout below.
	sessionChanged := t.applySessionExpiry(st.SessionExpiresAt, connected)
	clientRoutesChanged := t.applyRunningClientRoutes(st.ClientRoutesDisabled)

	if iconChanged {
		t.applyIcon()
	}
	// All repainting goes through relayoutMenu (menuMu-serialised): applyStatus
	// runs concurrently with itself and with relayouts, so in-place item
	// mutation would race the buildMenu pointer swap.
	if iconChanged || daemonVersionChanged || sessionChanged || clientRoutesChanged {
		t.relayoutMenu()
	}
	// The revision is the only reliable signal: candidate routes never appear
	// in the peer-status snapshot, so a removed exit node would go unnoticed.
	if iconChanged || revisionChanged {
		go t.refreshExitNodes()
	}
	// The daemon emits no active-profile event, so profile flips driven
	// elsewhere (CLI, autoconnect) surface via status transitions.
	if iconChanged {
		go t.loadProfiles()
	}
	if sessionExpiredEnter {
		t.handleSessionExpired()
	}
}

// consumePendingConnectLogin acts on the SSO auto-handoff flag armed by
// handleConnect. Returns true on NeedsLogin so the browser-login flow starts
// without a second Connect click; clears the flag on any terminal state so a
// stale flag can't fire on a later daemon flip. Must hold statusMu.
func (t *Tray) consumePendingConnectLogin(status string) bool {
	if !t.pendingConnectLogin {
		return false
	}
	switch {
	case strings.EqualFold(status, services.StatusNeedsLogin):
		t.pendingConnectLogin = false
		return true
	case strings.EqualFold(status, services.StatusConnected),
		strings.EqualFold(status, services.StatusIdle),
		strings.EqualFold(status, services.StatusLoginFailed),
		strings.EqualFold(status, services.StatusSessionExpired),
		services.IsDaemonOutage(status):
		t.pendingConnectLogin = false
	}
	return false
}

// signInDecided reports whether the status tells if the user who signed in needs
// a login. Connecting does not, and neither does idle at first: with session
// isolation the daemon reconnects the profile of a returning user a while after
// the app started, and only then finds out. Must hold statusMu.
func (t *Tray) signInDecided(status string, now time.Time) bool {
	if services.IsDaemonOutage(status) || strings.EqualFold(status, services.StatusConnecting) {
		return false
	}
	if !strings.EqualFold(status, services.StatusIdle) {
		return true
	}
	if t.signInIdleSince.IsZero() {
		t.signInIdleSince = now
	}
	return now.Sub(t.signInIdleSince) >= signInIdleWindow
}

// loginAtSignIn starts the SSO login once after the app starts, which is at
// Windows sign-in, when the administrator set the open-login-at-sign-in policy
// and the user's own active profile needs a login. A profile that belongs to
// another user is left alone: the daemon would refuse the login anyway.
func (t *Tray) loginAtSignIn(status string) {
	if !needsLoginStatus(status) {
		return
	}
	if v, ok := t.svc.MDMLoader.Load().GetBool(mdm.KeyOpenLoginAtSignIn); !ok || !v {
		return
	}
	ctx := context.Background()
	username, err := t.svc.Profiles.Username()
	if err != nil {
		log.Debugf("login at sign-in: current user: %v", err)
		return
	}
	profiles, err := t.svc.Profiles.List(ctx, username)
	if err != nil {
		log.Debugf("login at sign-in: list profiles: %v", err)
		return
	}
	if !activeIsOwn(ctx, t.svc.Profiles, profiles) {
		log.Debugf("login at sign-in: active profile is not known to be this user's, not starting a login")
		return
	}
	// The calls above take time; the daemon may have connected meanwhile.
	t.statusMu.Lock()
	stillNeeded := needsLoginStatus(t.lastStatus)
	t.statusMu.Unlock()
	if !stillNeeded {
		log.Debugf("login at sign-in: the daemon no longer needs a login")
		return
	}
	t.startLoginAtSignIn()
}

// activeIsOwn reports whether the active profile is one of the user's own. An
// active profile that cannot be determined is not taken to be theirs.
func activeIsOwn(ctx context.Context, svc *services.Profiles, profiles []services.Profile) bool {
	active, err := svc.GetActive(ctx)
	if err != nil {
		log.Debugf("login at sign-in: get active profile: %v", err)
		return false
	}
	if active.ID == "" {
		return false
	}
	for _, p := range profiles {
		if p.ID == active.ID {
			return true
		}
	}
	return false
}

func needsLoginStatus(status string) bool {
	return strings.EqualFold(status, services.StatusNeedsLogin) ||
		strings.EqualFold(status, services.StatusSessionExpired)
}

// applyStatusIndicator sets the status dot bitmap. Call only from relayoutMenu
// (menuMu held): on macOS the bitmap repaints via the relayout's trailing
// SetMenu, not here — the tree is half-built.
func (t *Tray) applyStatusIndicator(status string) {
	if t.statusItem == nil {
		return
	}
	t.statusItem.SetBitmap(statusIndicatorBitmap(status))
}

func statusIndicatorBitmap(status string) []byte {
	switch {
	case strings.EqualFold(status, services.StatusConnected):
		return iconMenuDotConnected
	case strings.EqualFold(status, services.StatusConnecting):
		return iconMenuDotConnecting
	case strings.EqualFold(status, services.StatusNeedsLogin),
		strings.EqualFold(status, services.StatusSessionExpired):
		return iconMenuDotConnecting
	case strings.EqualFold(status, services.StatusLoginFailed),
		strings.EqualFold(status, statusError):
		return iconMenuDotError
	case services.IsDaemonOutage(status):
		return iconMenuDotOffline
	default:
		return iconMenuDotIdle
	}
}
