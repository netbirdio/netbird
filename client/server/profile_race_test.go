package server

import (
	"context"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	gstatus "google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/client/internal"
	"github.com/netbirdio/netbird/client/internal/auth"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/proto"
)

const testSetupKey = "A2C8E32F-AEB2-4B45-8FD3-8A0C1B2D3E4F"

// Another user may switch the daemon to a profile of theirs while a login is
// asking Management whether it is needed. The setup key must still go to the
// Management of the profile it was given for.
func TestLogin_SetupKeyStaysWithItsProfileAcrossAProfileSwitch(t *testing.T) {
	s, ctx, _, username, cfgPath := setupServerWithProfile(t)
	s.rootCtx = internal.CtxInitState(context.Background())

	loginCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	own, ownDials := dialCountingManagement(t, cancel)
	others, othersDials := dialCountingManagement(t, nil)
	_, err := profilemanager.UpdateConfig(profilemanager.ConfigInput{ConfigPath: cfgPath, ManagementURL: own})
	require.NoError(t, err)
	otherConfig, err := profilemanager.CreateInMemoryConfig(profilemanager.ConfigInput{ManagementURL: others})
	require.NoError(t, err)

	// What a SwitchProfile landing during the probe leaves behind.
	s.isLoginRequiredFn = func(context.Context) (bool, error) {
		s.mutex.Lock()
		defer s.mutex.Unlock()
		s.config = otherConfig
		return true, nil
	}

	_, err = s.Login(loginCtx, &proto.LoginRequest{Username: &username, SetupKey: testSetupKey})
	require.Error(t, err, "nothing answers on either listener")
	assert.Zero(t, othersDials.Load(), "the setup key was sent to the other profile's Management")
	assert.NotZero(t, ownDials.Load(), "the login never reached its own profile's Management")
}

// A switch can also land after the login read the active profile and before
// it switches. The login names its profile, so it switches to it and goes on
// with it instead of the one the other switch activated.
func TestLogin_NamedProfileIsNotReplacedByAConcurrentSwitch(t *testing.T) {
	s, ctx, profName, username, cfgPath := setupServerWithProfile(t)
	s.rootCtx = internal.CtxInitState(context.Background())

	loginCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	own, ownDials := dialCountingManagement(t, cancel)
	others, othersDials := dialCountingManagement(t, nil)
	_, err := profilemanager.UpdateConfig(profilemanager.ConfigInput{ConfigPath: cfgPath, ManagementURL: own})
	require.NoError(t, err)
	addOtherUsersProfile(t, cfgPath, others)

	afterLoginPreCheck = func() { activateOtherUsersProfile(t) }
	t.Cleanup(func() { afterLoginPreCheck = nil })
	s.isLoginRequiredFn = func(context.Context) (bool, error) { return true, nil }

	_, err = s.Login(loginCtx, &proto.LoginRequest{Username: &username, ProfileName: &profName, SetupKey: testSetupKey})
	require.Error(t, err, "nothing answers on either listener")
	assert.NotEqual(t, codes.Aborted, gstatus.Code(err), "a named login was refused instead of switching to its profile")
	assert.Zero(t, othersDials.Load(), "the setup key was sent to the other profile's Management")
	assert.NotZero(t, ownDials.Load(), "the login never reached its own profile's Management")
}

// A login that fails after it switched the profile must leave the daemon with
// that profile's config loaded. Otherwise the new profile's owner can act on the
// previous profile's key, for example deregister its peer with a plain Logout.
func TestLogin_FailureAfterTheSwitchLoadsTheNewProfilesConfig(t *testing.T) {
	s, _, activeProfile, username, _ := setupServerWithProfile(t)
	s.rootCtx = internal.CtxInitState(context.Background())

	// The daemon is idle with the first profile loaded, as after a Down.
	loaded, _, err := s.getConfig(&profilemanager.ActiveProfileState{ID: profilemanager.ID(activeProfile), Username: username})
	require.NoError(t, err)
	s.config = loaded

	target := "callers-own"
	targetPath := filepath.Join(profilemanager.DefaultConfigPathDir, target+".json")
	_, err = profilemanager.UpdateOrCreateConfig(profilemanager.ConfigInput{
		ConfigPath:       targetPath,
		ManagementURL:    "https://api.netbird.io:443",
		ServerSSHAllowed: boolPtr(false),
		Owner:            testProfileOwner(),
	})
	require.NoError(t, err)

	// The management URL does not parse, which fails the login while it
	// persists its overrides, after the switch.
	_, err = s.Login(withTarget(userCtx(), targetPath), &proto.LoginRequest{
		ProfileName:   &target,
		Username:      &username,
		ManagementUrl: "://",
	})
	require.Error(t, err, "the login has to fail for this scenario")

	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	activePath, err := s.profileManager.ActiveProfilePath(active)
	require.NoError(t, err)
	require.Equal(t, targetPath, activePath, "the login has to switch before it fails for this scenario")

	stored, err := profilemanager.GetExistingConfig(activePath)
	require.NoError(t, err)
	require.NotEqual(t, loaded.PrivateKey, stored.PrivateKey, "the two profiles need keys of their own for this scenario")
	assert.Equal(t, stored.PrivateKey, s.config.PrivateKey,
		"the daemon still holds the previous profile's key under the new active profile")
}

// A switch to a profile whose config cannot be loaded must not be recorded,
// or the active profile changes while the previous config stays loaded.
func TestSwitchProfile_UnloadableConfigLeavesTheProfileAlone(t *testing.T) {
	s, _, activeProfile, username, _ := setupServerWithProfile(t)
	s.rootCtx = internal.CtxInitState(context.Background())

	loaded, _, err := s.getConfig(&profilemanager.ActiveProfileState{ID: profilemanager.ID(activeProfile), Username: username})
	require.NoError(t, err)
	s.config = loaded

	// Enough of a profile file for the handle to resolve, but not a config the
	// daemon can load.
	target := "unloadable"
	targetPath := filepath.Join(profilemanager.DefaultConfigPathDir, target+".json")
	require.NoError(t, os.WriteFile(targetPath, []byte(`{"WgPort": "not-a-port"}`), 0o600))

	_, err = s.SwitchProfile(withTarget(userCtx(), targetPath), &proto.SwitchProfileRequest{
		ProfileName: &target,
		Username:    &username,
	})
	require.Error(t, err, "a switch to a profile whose config does not load must fail")

	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID(activeProfile), active.ID, "the failed switch changed the active profile anyway")
	assert.Equal(t, loaded.PrivateKey, s.config.PrivateKey, "the failed switch changed the loaded config")
}

// The gate lets anyone switch to their own profile while no session runs. If
// another user's Up starts one before the switch gets the lock, the switch
// must be refused: it would make the caller the holder of that session.
func TestSwitchProfile_RefusedOnceAnotherUsersSessionStarted(t *testing.T) {
	s, _, profName, username, cfgPath := setupServerWithProfile(t)
	victimCfg := runOtherUsersSession(t, s, cfgPath)

	_, err := s.SwitchProfile(withTarget(userCtx(), cfgPath), &proto.SwitchProfileRequest{
		ProfileName: &profName,
		Username:    &username,
	})
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, gstatus.Code(err), "got: %v", err)
	assertOtherUsersSessionKept(t, s, victimCfg)
}

// The same holds for a login that names a profile: its switch must not hand
// another user's running session to the caller.
func TestLogin_NamedSwitchRefusedOnceAnotherUsersSessionStarted(t *testing.T) {
	s, _, profName, username, cfgPath := setupServerWithProfile(t)
	s.rootCtx = internal.CtxInitState(context.Background())
	s.isLoginRequiredFn = func(context.Context) (bool, error) { return false, nil }
	victimCfg := runOtherUsersSession(t, s, cfgPath)

	_, err := s.Login(withTarget(userCtx(), cfgPath), &proto.LoginRequest{
		ProfileName: &profName,
		Username:    &username,
	})
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, gstatus.Code(err), "got: %v", err)
	assertOtherUsersSessionKept(t, s, victimCfg)
}

// A plain Up is authorized for the profile active when the gate ran. Once
// another user's connection runs on another profile, the stale Up must neither
// cancel that connection nor wait on it as if it were its own.
func TestUp_UnnamedRefusedOnceAnotherProfilesConnectionRuns(t *testing.T) {
	s, _, _, _, cfgPath := setupServerWithProfile(t)
	s.rootCtx = internal.CtxInitState(context.Background())
	runOtherUsersSession(t, s, cfgPath)
	s.clientGiveUpChan = make(chan struct{})
	internal.CtxGetState(s.rootCtx).Set(internal.StatusNeedsLogin)
	cancelled := false
	s.actCancel = func() { cancelled = true }

	ctx, cancel := context.WithTimeout(withTarget(userCtx(), cfgPath), 2*time.Second)
	defer cancel()
	_, err := s.Up(ctx, &proto.UpRequest{})
	require.Error(t, err)
	assert.Equal(t, codes.Aborted, gstatus.Code(err), "got: %v", err)
	assert.False(t, cancelled, "the stale Up cancelled the other profile's connection")
}

// An Up naming the caller's own profile, admitted while nothing ran, must not
// treat another user's connection that started since as its own.
func TestUp_NamedRefusedOnceAnotherUsersConnectionRuns(t *testing.T) {
	s, _, profName, username, cfgPath := setupServerWithProfile(t)
	s.rootCtx = internal.CtxInitState(context.Background())
	victimCfg := runOtherUsersSession(t, s, cfgPath)
	s.clientGiveUpChan = make(chan struct{})
	internal.CtxGetState(s.rootCtx).Set(internal.StatusNeedsLogin)
	cancelled := false
	s.actCancel = func() { cancelled = true }

	ctx, cancel := context.WithTimeout(withTarget(userCtx(), cfgPath), 2*time.Second)
	defer cancel()
	_, err := s.Up(ctx, &proto.UpRequest{ProfileName: &profName, Username: &username})
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, gstatus.Code(err), "got: %v", err)
	assert.False(t, cancelled, "the Up cancelled another user's connection")
	assertOtherUsersSessionKept(t, s, victimCfg)
}

// A plain Logout is authorized for the profile active when the gate ran. After
// a switch, s.config is another user's, and deregistering it would delete
// their peer.
func TestLogout_UnnamedRefusedOnceTheActiveProfileChanged(t *testing.T) {
	s, _, _, _, cfgPath := setupServerWithProfile(t)
	s.rootCtx = internal.CtxInitState(context.Background())

	others, othersDials := dialCountingManagement(t, nil)
	addOtherUsersProfile(t, cfgPath, others)
	activateOtherUsersProfile(t)
	otherConfig, err := profilemanager.CreateInMemoryConfig(profilemanager.ConfigInput{ManagementURL: others})
	require.NoError(t, err)
	s.config = otherConfig

	_, err = s.Logout(withTarget(userCtx(), cfgPath), &proto.LogoutRequest{})
	require.Error(t, err)
	assert.Equal(t, codes.Aborted, gstatus.Code(err), "got: %v", err)
	assert.Zero(t, othersDials.Load(), "the logout reached the other profile's Management")
}

// RequestJWTAuth opens the flow against s.config, so it is refused the same way
// once the profile it was authorized for is no longer active.
func TestRequestJWTAuth_RefusedOnceTheActiveProfileChanged(t *testing.T) {
	s, _, _, _, cfgPath := setupServerWithProfile(t)

	others, othersDials := dialCountingManagement(t, nil)
	addOtherUsersProfile(t, cfgPath, others)
	activateOtherUsersProfile(t)
	otherConfig, err := profilemanager.CreateInMemoryConfig(profilemanager.ConfigInput{ManagementURL: others})
	require.NoError(t, err)
	s.config = otherConfig

	_, err = s.RequestJWTAuth(withTarget(userCtx(), cfgPath), &proto.RequestJWTAuthRequest{})
	require.Error(t, err)
	assert.Equal(t, codes.Aborted, gstatus.Code(err), "got: %v", err)
	assert.Zero(t, othersDials.Load(), "the auth flow was opened against the other profile's Management")
}

// The sleep handler brings the daemon back up with an in-process Up that
// carries no caller and no authorized profile. The check is for requests the
// gate admitted, so it must not refuse that one.
func TestRequireTargetStillActive_InProcessCallIsNotRefused(t *testing.T) {
	s, _, _, _, cfgPath := setupServerWithProfile(t)
	addOtherUsersProfile(t, cfgPath, "https://api.netbird.io:443")
	activateOtherUsersProfile(t)

	s.mutex.Lock()
	defer s.mutex.Unlock()
	assert.NoError(t, s.requireTargetStillActive(context.Background()),
		"the sleep handler's Up would be refused after a profile switch")
}

// The browser leg of an SSO login can outlast a profile switch. The token it
// returns belongs to the Management of the profile the flow was opened for.
func TestWaitSSOLogin_TokenGoesToTheManagementOfItsFlow(t *testing.T) {
	s := newSSOTestServer(t, "", false, "user@example.com")

	// The login round trip that follows the wait runs on the daemon's context.
	rootCtx, cancel := context.WithTimeout(s.rootCtx, 2*time.Second)
	defer cancel()
	s.rootCtx = rootCtx
	own, ownDials := dialCountingManagement(t, cancel)
	others, othersDials := dialCountingManagement(t, nil)
	ownConfig, err := profilemanager.CreateInMemoryConfig(profilemanager.ConfigInput{ManagementURL: own})
	require.NoError(t, err)
	otherConfig, err := profilemanager.CreateInMemoryConfig(profilemanager.ConfigInput{ManagementURL: others})
	require.NoError(t, err)

	s.oauthAuthFlow.config = ownConfig
	// What a SwitchProfile landing after the IdP answered leaves behind.
	s.oauthAuthFlow.flow.(*stubOAuthFlow).onWait = func() {
		s.mutex.Lock()
		defer s.mutex.Unlock()
		s.config = otherConfig
	}

	_, err = s.WaitSSOLogin(callerCtx(t), &proto.WaitSSOLoginRequest{UserCode: "code"})
	require.Error(t, err, "nothing answers on either listener")
	assert.Zero(t, othersDials.Load(), "the token was sent to the other profile's Management")
	assert.NotZero(t, ownDials.Load(), "the token never reached the Management of its flow")
}

// A flow left behind by another profile's login must not be handed to this
// one, since its token is submitted with the config that flow was opened for.
func TestReuseOAuthFlow_RefusesAFlowOpenedForAnotherLoginTarget(t *testing.T) {
	s := New(internal.CtxInitState(context.Background()), "console", "", false, false, false, false)
	ownConfig, err := profilemanager.CreateInMemoryConfig(profilemanager.ConfigInput{ManagementURL: "https://own.example:443"})
	require.NoError(t, err)
	otherConfig, err := profilemanager.CreateInMemoryConfig(profilemanager.ConfigInput{ManagementURL: "https://other.example:443"})
	require.NoError(t, err)
	s.oauthAuthFlow = oauthAuthFlow{
		flow:      &stubOAuthFlow{},
		info:      auth.AuthFlowInfo{UserCode: "code"},
		config:    otherConfig,
		expiresAt: time.Now().Add(time.Hour),
	}

	state := internal.CtxGetState(s.rootCtx)
	assert.Nil(t, s.reuseOAuthFlow(context.Background(), &stubOAuthFlow{}, ownConfig, state, false),
		"a login was handed the flow of another profile")
	assert.NotNil(t, s.reuseOAuthFlow(context.Background(), &stubOAuthFlow{}, otherConfig, state, false),
		"a login stopped reusing its own live flow")
}

// A login or RequestJWTAuth opens its flow, then talks to the IdP without the
// lock. A switch landing then drops the pending flows, and the flow must not be
// stored afterwards, or the new profile's waiter would collect it.
func TestReplaceOAuthFlow_RefusesAFlowForAProfileNoLongerActive(t *testing.T) {
	s := New(internal.CtxInitState(context.Background()), "console", "", false, false, false, false)
	ownConfig, err := profilemanager.CreateInMemoryConfig(profilemanager.ConfigInput{ManagementURL: "https://own.example:443"})
	require.NoError(t, err)
	otherConfig, err := profilemanager.CreateInMemoryConfig(profilemanager.ConfigInput{ManagementURL: "https://other.example:443"})
	require.NoError(t, err)

	// The switch to the other profile already ran and left no pending flow.
	s.config = otherConfig

	err = s.replaceOAuthFlow(oauthAuthFlow{
		flow:   &stubOAuthFlow{},
		info:   auth.AuthFlowInfo{UserCode: "stale"},
		config: ownConfig,
	})
	require.Error(t, err)
	assert.Equal(t, codes.Aborted, gstatus.Code(err), "want a retryable refusal, got %v", err)
	assert.Nil(t, s.oauthAuthFlow.flow, "a flow of the previous profile was stored after the switch")
	assert.Empty(t, s.oauthAuthFlow.info.UserCode, "a flow of the previous profile was stored after the switch")
}

// Configs without a key name no peer, so sharing a Management URL must not make
// two of them the same login target.
func TestSameLoginTarget_KeylessConfigsMatchNothing(t *testing.T) {
	mgmt, err := url.Parse("https://own.example:443")
	require.NoError(t, err)
	keyless := &profilemanager.Config{ManagementURL: mgmt}
	otherKeyless := &profilemanager.Config{ManagementURL: mgmt}

	assert.False(t, sameLoginTarget(keyless, otherKeyless), "two keyless configs matched on the URL alone")
	assert.False(t, sameLoginTarget(keyless, keyless), "a keyless config matched itself")
	assert.False(t, sameLoginTarget(nil, nil), "two missing configs matched")
}

const otherUsersProfile = "other"

// addOtherUsersProfile creates a second profile next to the fixture's, pointing
// at its own Management, and returns its config file.
func addOtherUsersProfile(t *testing.T, cfgPath, managementURL string) string {
	t.Helper()
	otherPath := filepath.Join(filepath.Dir(cfgPath), otherUsersProfile+".json")
	_, err := profilemanager.UpdateOrCreateConfig(profilemanager.ConfigInput{
		ConfigPath:    otherPath,
		ManagementURL: managementURL,
		Owner:         testProfileOwner(),
	})
	require.NoError(t, err)
	return otherPath
}

// activateOtherUsersProfile leaves the active profile state as a SwitchProfile
// to that profile would.
func activateOtherUsersProfile(t *testing.T) {
	t.Helper()
	pm := profilemanager.ServiceManager{}
	require.NoError(t, pm.SetActiveProfileState(&profilemanager.ActiveProfileState{ID: otherUsersProfile}))
}

// runOtherUsersSession leaves the daemon as another user's Up does: their
// profile active, its config loaded, and the session running.
func runOtherUsersSession(t *testing.T, s *Server, cfgPath string) *profilemanager.Config {
	t.Helper()
	victimPath := filepath.Join(filepath.Dir(cfgPath), "victim.json")
	victimOwner := privilegedIdentity()
	victimCfg, err := profilemanager.UpdateOrCreateConfig(profilemanager.ConfigInput{
		ConfigPath:    victimPath,
		ManagementURL: "https://api.netbird.io:443",
		Owner:         &victimOwner,
	})
	require.NoError(t, err)

	pm := profilemanager.ServiceManager{}
	require.NoError(t, pm.SetActiveProfileState(&profilemanager.ActiveProfileState{ID: "victim"}))
	s.mutex.Lock()
	s.config = victimCfg
	s.clientRunning = true
	s.mutex.Unlock()
	return victimCfg
}

func assertOtherUsersSessionKept(t *testing.T, s *Server, victimCfg *profilemanager.Config) {
	t.Helper()
	active, err := s.profileManager.GetActiveProfileState()
	require.NoError(t, err)
	assert.Equal(t, profilemanager.ID("victim"), active.ID, "the running session's profile was switched away")
	assert.Equal(t, victimCfg.PrivateKey, s.config.PrivateKey, "the running session's config was replaced")

	holder, held := s.SessionHolder()
	require.True(t, held, "the session must still be held")
	assert.True(t, holder.Matches(privilegedIdentity()), "the session was handed to the caller")
}

// dialCountingManagement listens where a profile's Management would be, hangs
// up on whoever dials it and counts them. onDial, when set, runs on every dial,
// which lets a test end a login as soon as it is known where it went.
func dialCountingManagement(t *testing.T, onDial func()) (string, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	var dials atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			_ = conn.Close()
			if onDial != nil {
				onDial()
			}
		}
	}()
	return "http://" + listener.Addr().String(), &dials
}
