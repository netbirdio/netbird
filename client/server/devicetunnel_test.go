package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
)

// withDeviceTunnelProfile points profilemanager.DeviceTunnelProfileStatePath
// at a temp file naming id as the device tunnel profile under mode, and
// isolates DeviceTunnelPendingRestorePath to a temp file alongside it, so a
// fallback-mode switch's restore bookkeeping never touches the real
// production path.
func withDeviceTunnelProfile(t *testing.T, id profilemanager.ID, mode profilemanager.DeviceTunnelMode) {
	t.Helper()
	dir := t.TempDir()

	origState := profilemanager.DeviceTunnelProfileStatePath
	statePath := filepath.Join(dir, "device_profile.json")
	profilemanager.DeviceTunnelProfileStatePath = statePath
	t.Cleanup(func() { profilemanager.DeviceTunnelProfileStatePath = origState })

	origRestore := profilemanager.DeviceTunnelPendingRestorePath
	profilemanager.DeviceTunnelPendingRestorePath = filepath.Join(dir, "device_tunnel_pending_restore.json")
	t.Cleanup(func() { profilemanager.DeviceTunnelPendingRestorePath = origRestore })

	data, err := json.Marshal(profilemanager.DeviceTunnelState{ID: id, Mode: mode})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(statePath, data, 0o600))
}

// withDeviceTunnelPendingRestorePath isolates
// profilemanager.DeviceTunnelPendingRestorePath to a temp file, for a test
// that drives switchToDeviceTunnelOnLogoff or revertToDeviceTunnel with a
// DeviceTunnelState built by hand rather than through withDeviceTunnelProfile.
func withDeviceTunnelPendingRestorePath(t *testing.T) {
	t.Helper()
	orig := profilemanager.DeviceTunnelPendingRestorePath
	profilemanager.DeviceTunnelPendingRestorePath = filepath.Join(t.TempDir(), "device_tunnel_pending_restore.json")
	t.Cleanup(func() { profilemanager.DeviceTunnelPendingRestorePath = orig })
}

func TestSwitchActiveProfileTo_AlreadyActiveIsNoOp(t *testing.T) {
	s, _, profName, _, _ := setupServerWithProfile(t)

	switched, err := s.switchActiveProfileTo(profilemanager.ID(profName))

	require.NoError(t, err)
	assert.False(t, switched, "switching to the already-active profile must be a no-op")
}

func TestSwitchActiveProfileTo_SwitchesToADifferentExistingProfile(t *testing.T) {
	s, _, profName, _, cfgPath := setupServerWithProfile(t)
	addOtherUsersProfile(t, cfgPath, "https://other.example.com:443")

	switched, err := s.switchActiveProfileTo(profilemanager.ID(otherUsersProfile))

	require.NoError(t, err)
	assert.True(t, switched)

	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(otherUsersProfile), active.ID)
	require.NotNil(t, s.config)
	assert.Equal(t, "https://other.example.com:443", s.config.ManagementURL.String())

	// The original profile must still be there, untouched, for a later switch back.
	orig, err := s.profileManager.ProfileByID(profilemanager.ID(profName))
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(profName), orig.ID)
}

func TestSwitchActiveProfileTo_UnknownProfileErrors(t *testing.T) {
	s, _, _, _, _ := setupServerWithProfile(t)

	switched, err := s.switchActiveProfileTo(profilemanager.ID("does-not-exist"))

	assert.Error(t, err)
	assert.False(t, switched)
}

func TestPreselectDeviceTunnelOnBoot_AlwaysModeSwitchesUnconditionally(t *testing.T) {
	s, _, _, _, cfgPath := setupServerWithProfile(t)
	addOtherUsersProfile(t, cfgPath, "https://other.example.com:443")
	withDeviceTunnelProfile(t, profilemanager.ID(otherUsersProfile), profilemanager.DeviceTunnelModeAlways)

	s.mutex.Lock()
	s.preselectDeviceTunnelOnBoot()
	s.mutex.Unlock()

	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(otherUsersProfile), active.ID,
		"always mode has no boot gate, not even an already signed-in console user")
}

func TestPreselectDeviceTunnelOnBoot_StickyModeSwitchesWhenActiveProfileWouldNotAutoConnect(t *testing.T) {
	s, _, _, _, cfgPath := setupServerWithProfile(t)
	addOtherUsersProfile(t, cfgPath, "https://other.example.com:443")
	withDeviceTunnelProfile(t, profilemanager.ID(otherUsersProfile), profilemanager.DeviceTunnelModeSticky)
	disable := true
	_, err := profilemanager.UpdateOrCreateConfig(profilemanager.ConfigInput{
		ConfigPath:         cfgPath,
		DisableAutoConnect: &disable,
	})
	require.NoError(t, err)

	s.mutex.Lock()
	s.preselectDeviceTunnelOnBoot()
	s.mutex.Unlock()

	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(otherUsersProfile), active.ID,
		"sticky mode shares fallback's gate: nothing would have come up on its own")

	_, ok, err := s.profileManager.GetDeviceTunnelPendingRestore()
	require.NoError(t, err)
	assert.False(t, ok, "sticky mode never records anything to restore")
}

func TestPreselectDeviceTunnelOnBoot_StickyModeLeavesActiveProfileWhenItWouldAutoConnect(t *testing.T) {
	s, _, profName, _, cfgPath := setupServerWithProfile(t)
	addOtherUsersProfile(t, cfgPath, "https://other.example.com:443")
	withDeviceTunnelProfile(t, profilemanager.ID(otherUsersProfile), profilemanager.DeviceTunnelModeSticky)
	// The active profile's config already exists with auto-connect enabled
	// (setupServerWithProfile's default), same as a profile that was
	// connected before a reboot.

	s.mutex.Lock()
	s.preselectDeviceTunnelOnBoot()
	s.mutex.Unlock()

	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(profName), active.ID,
		"a profile that would auto-connect on its own must not be displaced")
}

func TestPreselectDeviceTunnelOnBoot_FallbackModeSwitchesWhenActiveProfileWouldNotAutoConnect(t *testing.T) {
	s, _, profName, _, cfgPath := setupServerWithProfile(t)
	addOtherUsersProfile(t, cfgPath, "https://other.example.com:443")
	withDeviceTunnelProfile(t, profilemanager.ID(otherUsersProfile), profilemanager.DeviceTunnelModeFallback)
	disable := true
	_, err := profilemanager.UpdateOrCreateConfig(profilemanager.ConfigInput{
		ConfigPath:         cfgPath,
		DisableAutoConnect: &disable,
	})
	require.NoError(t, err)

	s.mutex.Lock()
	s.preselectDeviceTunnelOnBoot()
	s.mutex.Unlock()

	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(otherUsersProfile), active.ID,
		"nothing would have come up on its own, the device tunnel must fill in")

	pending, ok, err := s.profileManager.GetDeviceTunnelPendingRestore()
	require.NoError(t, err)
	require.True(t, ok, "fallback mode must record what it displaced at boot too")
	assert.Equal(t, profilemanager.ID(profName), pending.ID)
}

func TestPreselectDeviceTunnelOnBoot_FallbackModeLeavesActiveProfileWhenItWouldAutoConnect(t *testing.T) {
	s, _, profName, _, cfgPath := setupServerWithProfile(t)
	addOtherUsersProfile(t, cfgPath, "https://other.example.com:443")
	withDeviceTunnelProfile(t, profilemanager.ID(otherUsersProfile), profilemanager.DeviceTunnelModeFallback)
	// The active profile's config already exists with auto-connect enabled
	// (setupServerWithProfile's default), same as a profile that was
	// connected before a reboot.

	s.mutex.Lock()
	s.preselectDeviceTunnelOnBoot()
	s.mutex.Unlock()

	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(profName), active.ID,
		"a profile that would auto-connect on its own must not be displaced")
}

func TestPreselectDeviceTunnelOnBoot_NotConfiguredIsNoOp(t *testing.T) {
	s, _, profName, _, _ := setupServerWithProfile(t)

	s.mutex.Lock()
	s.preselectDeviceTunnelOnBoot()
	s.mutex.Unlock()

	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(profName), active.ID)
}

func TestRevertToDeviceTunnel_AlreadyOnItIsNoOp(t *testing.T) {
	s, ctx, profName, _, _ := setupServerWithProfile(t)
	withDeviceTunnelPendingRestorePath(t)

	// Nothing to tear down or bring up: the active profile already is the
	// device tunnel, so a real Down/Up would be an unwanted disruption.
	state := profilemanager.DeviceTunnelState{ID: profilemanager.ID(profName), Mode: profilemanager.DeviceTunnelModeAlways}
	err := s.revertToDeviceTunnel(ctx, state)

	require.NoError(t, err)
	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(profName), active.ID)
}

func TestSwitchToDeviceTunnelOnLogoff_FallbackModeDeclinesWhenConnected(t *testing.T) {
	s, _, profName, _, cfgPath := setupServerWithProfile(t)
	addOtherUsersProfile(t, cfgPath, "https://other.example.com:443")
	withDeviceTunnelPendingRestorePath(t)
	s.clientRunning = true
	s.clientGiveUpChan = make(chan struct{})

	state := profilemanager.DeviceTunnelState{ID: profilemanager.ID(otherUsersProfile), Mode: profilemanager.DeviceTunnelModeFallback}
	switched, err := s.switchToDeviceTunnelOnLogoff(state)

	require.NoError(t, err)
	assert.False(t, switched, "fallback mode must not take over a connection that is already up")

	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(profName), active.ID)
}

func TestSwitchToDeviceTunnelOnLogoff_FallbackModeSwitchesWhenNotConnected(t *testing.T) {
	s, _, profName, _, cfgPath := setupServerWithProfile(t)
	addOtherUsersProfile(t, cfgPath, "https://other.example.com:443")
	withDeviceTunnelPendingRestorePath(t)
	s.clientRunning = false

	state := profilemanager.DeviceTunnelState{ID: profilemanager.ID(otherUsersProfile), Mode: profilemanager.DeviceTunnelModeFallback}
	switched, err := s.switchToDeviceTunnelOnLogoff(state)

	require.NoError(t, err)
	assert.True(t, switched)

	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(otherUsersProfile), active.ID)

	pending, ok, err := s.profileManager.GetDeviceTunnelPendingRestore()
	require.NoError(t, err)
	require.True(t, ok, "fallback mode must record what it displaced")
	assert.Equal(t, profilemanager.ID(profName), pending.ID)
}

func TestSwitchToDeviceTunnelOnLogoff_StickyModeDeclinesWhenConnected(t *testing.T) {
	s, _, profName, _, cfgPath := setupServerWithProfile(t)
	addOtherUsersProfile(t, cfgPath, "https://other.example.com:443")
	withDeviceTunnelPendingRestorePath(t)
	s.clientRunning = true
	s.clientGiveUpChan = make(chan struct{})

	state := profilemanager.DeviceTunnelState{ID: profilemanager.ID(otherUsersProfile), Mode: profilemanager.DeviceTunnelModeSticky}
	switched, err := s.switchToDeviceTunnelOnLogoff(state)

	require.NoError(t, err)
	assert.False(t, switched, "sticky mode shares fallback's gate: it must not take over a connection that is already up")

	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(profName), active.ID)
}

func TestSwitchToDeviceTunnelOnLogoff_StickyModeSwitchesWhenNotConnectedAndDoesNotRecordPendingRestore(t *testing.T) {
	s, _, _, _, cfgPath := setupServerWithProfile(t)
	addOtherUsersProfile(t, cfgPath, "https://other.example.com:443")
	withDeviceTunnelPendingRestorePath(t)
	s.clientRunning = false

	state := profilemanager.DeviceTunnelState{ID: profilemanager.ID(otherUsersProfile), Mode: profilemanager.DeviceTunnelModeSticky}
	switched, err := s.switchToDeviceTunnelOnLogoff(state)

	require.NoError(t, err)
	assert.True(t, switched)

	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(otherUsersProfile), active.ID)

	_, ok, err := s.profileManager.GetDeviceTunnelPendingRestore()
	require.NoError(t, err)
	assert.False(t, ok, "sticky mode's takeover is permanent, unlike fallback it never records anything to restore")
}

func TestRestorePreviousProfileOnLogon_RestoresRecordedProfile(t *testing.T) {
	s, _, profName, _, cfgPath := setupServerWithProfile(t)
	addOtherUsersProfile(t, cfgPath, "https://other.example.com:443")
	withDeviceTunnelProfile(t, profilemanager.ID(otherUsersProfile), profilemanager.DeviceTunnelModeFallback)

	// Simulate fallback having already taken over: active profile is the
	// device tunnel, and it recorded profName as what to restore.
	_, err := s.switchActiveProfileTo(profilemanager.ID(otherUsersProfile))
	require.NoError(t, err)
	require.NoError(t, s.profileManager.SetDeviceTunnelPendingRestore(&profilemanager.ActiveProfileState{ID: profilemanager.ID(profName)}))

	s.restorePreviousProfileOnLogon()

	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(profName), active.ID)

	_, ok, err := s.profileManager.GetDeviceTunnelPendingRestore()
	require.NoError(t, err)
	assert.False(t, ok, "a restored record must be cleared")

	assert.False(t, s.clientRunning, "restoring on logon must not trigger a connection")
}

func TestRestorePreviousProfileOnLogon_NoPendingRestoreIsNoOp(t *testing.T) {
	s, _, profName, _, cfgPath := setupServerWithProfile(t)
	addOtherUsersProfile(t, cfgPath, "https://other.example.com:443")
	withDeviceTunnelProfile(t, profilemanager.ID(otherUsersProfile), profilemanager.DeviceTunnelModeFallback)

	s.restorePreviousProfileOnLogon()

	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(profName), active.ID)
}

func TestRestorePreviousProfileOnLogon_StaleRecordIsClearedWithoutSwitching(t *testing.T) {
	s, _, profName, _, cfgPath := setupServerWithProfile(t)
	addOtherUsersProfile(t, cfgPath, "https://other.example.com:443")
	withDeviceTunnelProfile(t, profilemanager.ID(otherUsersProfile), profilemanager.DeviceTunnelModeFallback)
	require.NoError(t, s.profileManager.SetDeviceTunnelPendingRestore(&profilemanager.ActiveProfileState{ID: "some-earlier-profile"}))

	// The active profile was never actually the device tunnel's (something
	// else changed it since the record was written), so the record is stale.
	s.restorePreviousProfileOnLogon()

	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(profName), active.ID, "a stale record must not switch anything")

	_, ok, err := s.profileManager.GetDeviceTunnelPendingRestore()
	require.NoError(t, err)
	assert.False(t, ok, "a stale record must still be cleared")
}

func TestRestoreProfileOnLogonLocked_ReportsWasRunning(t *testing.T) {
	s, _, profName, _, cfgPath := setupServerWithProfile(t)
	addOtherUsersProfile(t, cfgPath, "https://other.example.com:443")
	_, err := s.switchActiveProfileTo(profilemanager.ID(otherUsersProfile))
	require.NoError(t, err)
	s.clientRunning = true

	switched, wasRunning, _ := s.restoreProfileOnLogonLocked(&profilemanager.ActiveProfileState{ID: profilemanager.ID(profName)}, profilemanager.ID(otherUsersProfile))

	assert.True(t, switched)
	assert.True(t, wasRunning, "a connection running at the time of the switch must be reported")

	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(profName), active.ID)
}

func TestRestoreProfileOnLogonLocked_ReportsNotRunning(t *testing.T) {
	s, _, profName, _, cfgPath := setupServerWithProfile(t)
	addOtherUsersProfile(t, cfgPath, "https://other.example.com:443")
	_, err := s.switchActiveProfileTo(profilemanager.ID(otherUsersProfile))
	require.NoError(t, err)
	s.clientRunning = false

	switched, wasRunning, _ := s.restoreProfileOnLogonLocked(&profilemanager.ActiveProfileState{ID: profilemanager.ID(profName)}, profilemanager.ID(otherUsersProfile))

	assert.True(t, switched)
	assert.False(t, wasRunning)
}

// TestRestorePreviousProfileOnLogon_TearsDownRunningConnection covers the bug
// this guards against: switching the active profile alone only swaps config
// and ActiveProfileState, it does not touch a connection already running
// under the displaced device tunnel identity. Without tearing that
// connection down, the daemon would report "connected" with the restored
// profile selected while the live session still belongs to the device
// tunnel.
func TestRestorePreviousProfileOnLogon_TearsDownRunningConnection(t *testing.T) {
	s, _, profName, _, cfgPath := setupServerWithProfile(t)
	addOtherUsersProfile(t, cfgPath, "https://other.example.com:443")
	withDeviceTunnelProfile(t, profilemanager.ID(otherUsersProfile), profilemanager.DeviceTunnelModeFallback)

	// Simulate fallback having taken over and connected the device tunnel.
	_, err := s.switchActiveProfileTo(profilemanager.ID(otherUsersProfile))
	require.NoError(t, err)
	require.NoError(t, s.profileManager.SetDeviceTunnelPendingRestore(&profilemanager.ActiveProfileState{ID: profilemanager.ID(profName)}))
	s.rootCtx = internal.CtxInitState(s.rootCtx)
	s.actCancel = func() {}
	s.clientRunning = true

	s.restorePreviousProfileOnLogon()

	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(profName), active.ID)

	assert.False(t, s.clientRunning, "the leftover device tunnel connection must be torn down")
	assert.Nil(t, s.connectClient, "restoring on logon must not start a new connection")

	_, ok, err := s.profileManager.GetDeviceTunnelPendingRestore()
	require.NoError(t, err)
	assert.False(t, ok)
}

// TestRestorePreviousProfileOnLogon_IgnoresStaleRecordAfterModeSwitchedAway
// covers switching device_profile.json's mode away from
// DeviceTunnelModeFallback (to DeviceTunnelModeAlways or
// DeviceTunnelModeSticky) before the next logon consumes a pending
// restore recorded under fallback. Those modes want the device tunnel to
// stay put through logon, so the stale record must be discarded rather than
// acted on.
func TestRestorePreviousProfileOnLogon_IgnoresStaleRecordAfterModeSwitchedAway(t *testing.T) {
	s, _, profName, _, cfgPath := setupServerWithProfile(t)
	addOtherUsersProfile(t, cfgPath, "https://other.example.com:443")
	// A fallback takeover recorded profName as the profile to restore, then
	// device_profile.json's mode was switched to sticky before logon.
	withDeviceTunnelProfile(t, profilemanager.ID(otherUsersProfile), profilemanager.DeviceTunnelModeSticky)
	_, err := s.switchActiveProfileTo(profilemanager.ID(otherUsersProfile))
	require.NoError(t, err)
	require.NoError(t, s.profileManager.SetDeviceTunnelPendingRestore(&profilemanager.ActiveProfileState{ID: profilemanager.ID(profName)}))

	s.restorePreviousProfileOnLogon()

	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(otherUsersProfile), active.ID,
		"sticky mode must stay on the device tunnel profile through logon")

	_, ok, err := s.profileManager.GetDeviceTunnelPendingRestore()
	require.NoError(t, err)
	assert.False(t, ok, "the stale record must be discarded")
}
