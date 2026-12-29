package server

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	gstatus "google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/client/iface/netstack"
	"github.com/netbirdio/netbird/client/internal"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/mdm"
	"github.com/netbirdio/netbird/client/proto"
)

func TestSessionOwnerFollowsTheConnection(t *testing.T) {
	s, ctx, config, cfgPath := isolatedServer(t, profilemanager.RegistrationSSO)
	other := addProfile(t, filepath.Dir(cfgPath), "lab", profilemanager.RegistrationSetupKey)
	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	s.running = s.newRunningProfile(config, active)
	s.clientRunning = true

	// Selecting another profile leaves the connection up.
	name := "lab"
	_, err = s.SwitchProfile(withTarget(ctx, other), &proto.SwitchProfileRequest{ProfileName: &name})
	require.NoError(t, err)

	owner, _, running := s.sessionOwner(isolationMode{})
	assert.True(t, running, "still connected")
	assert.True(t, owner.owned, "the connection keeps its owner")
	assert.Equal(t, active.ID, owner.profile, "and is still the connected profile's")
}

func TestLearnRegistrationFromSessionDeadline(t *testing.T) {
	s, _, config, cfgPath := isolatedServer(t, profilemanager.RegistrationUnknown)
	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	s.running = s.newRunningProfile(config, active)
	s.clientRunning = true

	s.learnRegistration()
	assert.Equal(t, profilemanager.RegistrationUnknown, s.running.config.Registration, "no deadline, nothing learned")

	s.statusRecorder.SetSessionExpiresAt(time.Now().Add(time.Hour))
	s.learnRegistration()
	assert.Equal(t, profilemanager.RegistrationSSO, s.running.config.Registration, "a deadline means an SSO peer")
	stored, err := profilemanager.GetExistingConfig(cfgPath)
	require.NoError(t, err)
	assert.Equal(t, profilemanager.RegistrationSSO, stored.Registration, "and it is persisted")
}

// The MDM setup key enrolls from the connect goroutine; the peer it registers
// is the machine's, so strict mode must not take it for a user's.
func TestLearnRegistrationFromEnrollment(t *testing.T) {
	s, _, config, cfgPath := isolatedServer(t, profilemanager.RegistrationUnknown)
	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	s.running = s.newRunningProfile(config, active)
	s.clientRunning = true

	s.noteEnrollment(config, profilemanager.RegistrationSetupKey)
	other := *config
	other.PrivateKey = "another peer"
	s.running.config = &other
	s.learnRegistration()
	s.running.config = config
	s.learnRegistration()

	owner, _, _ := s.sessionOwner(isolationMode{strict: true})
	assert.False(t, owner.owned, "a setup-key connection is not isolated")
	stored, err := profilemanager.GetExistingConfig(cfgPath)
	require.NoError(t, err)
	assert.Equal(t, profilemanager.RegistrationSetupKey, stored.Registration, "and it is persisted")
}

type flakyObserver struct{ failures, calls int }

func (o *flakyObserver) observe() (consoleState, error) {
	o.calls++
	if o.calls <= o.failures {
		return consoleState{}, errObserve
	}
	return consoleState{Console: sidA}, nil
}

func TestRetryingObserver(t *testing.T) {
	once := &flakyObserver{failures: 1}
	st, err := retryingObserver{inner: once}.observe()
	require.NoError(t, err, "a single failed read is read again")
	assert.Equal(t, sidA, st.Console, "with the result of the good read")

	always := &flakyObserver{failures: 100}
	_, err = retryingObserver{inner: always}.observe()
	assert.ErrorIs(t, err, errObserve, "a failure that persists is reported")
	assert.Equal(t, observeAttempts, always.calls, "after a bounded number of reads")
}

type fixedObserver struct{ state consoleState }

func (o fixedObserver) observe() (consoleState, error) { return o.state, nil }

// isolatedServer returns a server with session isolation on, another user at
// the console, and an active profile owned by the test user with the given
// registration.
func isolatedServer(t *testing.T, kind profilemanager.RegistrationKind) (*Server, context.Context, *profilemanager.Config, string) {
	t.Helper()
	s, ctx, _, _, cfgPath := setupServerWithProfile(t)
	config, err := profilemanager.UpdateConfig(profilemanager.ConfigInput{ConfigPath: cfgPath, Registration: &kind})
	require.NoError(t, err)
	s.config = config
	s.rootCtx = internal.CtxInitState(s.rootCtx)
	s.isolation = &sessionIsolation{
		server:   s,
		observer: fixedObserver{consoleState{Console: sidB, Active: principals(sidB), SignedIn: principals(sidB)}},
		filter:   &recordingFilter{},
		wake:     make(chan struct{}, 1),
		parked:   map[string]profilemanager.ID{},
	}
	return s, ctx, config, cfgPath
}

func addProfile(t *testing.T, dir, name string, kind profilemanager.RegistrationKind) string {
	t.Helper()
	path := filepath.Join(dir, name+".json")
	_, err := profilemanager.UpdateOrCreateConfig(profilemanager.ConfigInput{
		ConfigPath:    path,
		ManagementURL: "https://api.netbird.io:443",
		Owner:         testProfileOwner(),
	})
	require.NoError(t, err)
	_, err = profilemanager.UpdateConfig(profilemanager.ConfigInput{ConfigPath: path, Registration: &kind})
	require.NoError(t, err)
	return path
}

func TestRefusedUpKeepsTheActiveProfile(t *testing.T) {
	s, ctx, _, cfgPath := isolatedServer(t, profilemanager.RegistrationSetupKey)
	other := addProfile(t, filepath.Dir(cfgPath), "work", profilemanager.RegistrationSSO)
	before, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)

	name := "work"
	_, err = s.Up(withTarget(ctx, other), &proto.UpRequest{ProfileName: &name, Async: true})
	assert.Equal(t, codes.FailedPrecondition, gstatus.Code(err), "another user is at the console: %v", err)

	after, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, before.ID, after.ID, "a refused connect must not switch the profile")
}

// The CLI selects the profile before it connects, so selecting is gated too.
func TestRefusedSwitchKeepsTheActiveProfile(t *testing.T) {
	s, ctx, _, cfgPath := isolatedServer(t, profilemanager.RegistrationSetupKey)
	other := addProfile(t, filepath.Dir(cfgPath), "work", profilemanager.RegistrationSSO)
	before, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)

	name := "work"
	_, err = s.SwitchProfile(withTarget(ctx, other), &proto.SwitchProfileRequest{ProfileName: &name})
	assert.Equal(t, codes.FailedPrecondition, gstatus.Code(err), "another user is at the console: %v", err)

	after, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, before.ID, after.ID, "a refused select must not switch the profile")
}

// `netbird up` logs in before it connects, and a login switches profiles too.
func TestRefusedLoginKeepsTheActiveProfile(t *testing.T) {
	s, ctx, _, cfgPath := isolatedServer(t, profilemanager.RegistrationSetupKey)
	other := addProfile(t, filepath.Dir(cfgPath), "work", profilemanager.RegistrationSSO)
	before, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	cancelled := false
	s.actCancel = func() { cancelled = true }

	name := "work"
	_, err = s.Login(withTarget(ctx, other), &proto.LoginRequest{ProfileName: &name})
	assert.Equal(t, codes.FailedPrecondition, gstatus.Code(err), "another user is at the console: %v", err)

	after, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, before.ID, after.ID, "a refused login must not switch the profile")
	assert.False(t, cancelled, "nor cancel what is running")
}

func TestMDMRestartHonoursIsolation(t *testing.T) {
	s, _, _, _ := isolatedServer(t, profilemanager.RegistrationSSO)
	s.clientRunning = true
	t.Cleanup(func() {
		if s.actCancel != nil {
			s.actCancel()
		}
	})

	require.NoError(t, s.restartEngineForMDMLocked())
	assert.False(t, s.clientRunning, "the profile of a user who is not at the console stays down")
	assert.NotEmpty(t, s.isolation.parked, "it is remembered for when the owner is back")
}

// Netstack mode has no interface to restrict, so strict mode refuses the
// connection before it starts, on RPC connects and on the daemon's own.
func TestStrictModeRefusesNetstackBeforeConnecting(t *testing.T) {
	t.Setenv(netstack.EnvUseNetstackMode, "true")
	s, _, config, _ := isolatedServer(t, profilemanager.RegistrationSSO)
	owner := isolationSubject(config, isolationMode{strict: true}).principal
	s.isolation.observer = fixedObserver{consoleState{Console: owner, Active: principals(owner), SignedIn: principals(owner)}}
	id := profilemanager.ID("owned")

	require.NoError(t, s.isolation.checkConnect(config, id), "netstack mode is unaffected outside strict mode")
	assert.False(t, s.isolation.blockAutoconnect(config, id), "netstack mode is unaffected outside strict mode")

	withMDMPolicy(t, s, mdm.NewPolicy(map[string]any{mdm.KeyStrictSessionIsolation: true}))
	assert.ErrorContains(t, s.isolation.checkConnect(config, id), reasonNetstack, "an RPC connect is refused")
	assert.True(t, s.isolation.blockAutoconnect(config, id), "the daemon does not autoconnect either")
}

// Saving another interface name does not move a running connection, so the
// account filter must stay on the interface the connection was started on.
func TestSessionOwnerKeepsTheInterfaceOfTheConnection(t *testing.T) {
	s, _, config, cfgPath := isolatedServer(t, profilemanager.RegistrationSSO)
	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	s.running = s.newRunningProfile(config, active)
	s.clientRunning = true

	renamed := "other0"
	_, err = profilemanager.UpdateConfig(profilemanager.ConfigInput{ConfigPath: cfgPath, InterfaceName: &renamed})
	require.NoError(t, err)
	s.reloadActiveConfig()
	require.Equal(t, renamed, s.running.config.WgIface, "the reload picked up the saved name")

	_, ifaceName, _ := s.sessionOwner(isolationMode{strict: true})
	assert.Equal(t, config.WgIface, ifaceName, "the filter stays on the connected interface")
}
