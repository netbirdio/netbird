package server

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	gstatus "google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/client/internal"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/mdm"
	"github.com/netbirdio/netbird/client/proto"
)

// enrollStub records the setup keys handed to Management and answers with a
// scripted outcome.
type enrollStub struct {
	keys []string
	err  error
}

func (e *enrollStub) enroll(_ context.Context, _ *profilemanager.Config, setupKey string) error {
	e.keys = append(e.keys, setupKey)
	return e.err
}

func newEnrollServer(t *testing.T, policy map[string]any, stub *enrollStub) *Server {
	t.Helper()
	return &Server{
		rootCtx:     internal.CtxInitState(context.Background()),
		mdmLoader:   mdm.NewLoader(&fakeMDMFetcher{values: policy}),
		mdmEnrollFn: stub.enroll,
		config:      policyConfig(policy),
	}
}

// policyConfig returns a Config resolved under the given MDM policy, the way
// the daemon hands one to a connection run.
func policyConfig(policy map[string]any) *profilemanager.Config {
	cfg := &profilemanager.Config{}
	cfg.ApplyMDMPolicy(mdm.NewPolicy(policy))
	return cfg
}

func isPermanent(err error) bool {
	var permanent *backoff.PermanentError
	return errors.As(err, &permanent)
}

const testMDMManagementURL = "https://management.example.com:443"

var errDenied = gstatus.Error(codes.PermissionDenied, "peer is not registered")

func TestAfterPermissionDenied_NoSetupKeyWaitsForLogin(t *testing.T) {
	stub := &enrollStub{}
	s := newEnrollServer(t, nil, stub)

	err := s.afterPermissionDenied(context.Background(), s.config, &mdmEnrollment{}, errDenied)

	assert.True(t, isPermanent(err), "without a setup key the daemon must stop retrying, got %v", err)
	assert.Empty(t, stub.keys, "no enrollment may be attempted without a setup key")
}

func TestAfterPermissionDenied_EnrollsOnceThenConnects(t *testing.T) {
	stub := &enrollStub{}
	s := newEnrollServer(t, map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: "A1B2-KEY"}, stub)
	var e mdmEnrollment

	err := s.afterPermissionDenied(context.Background(), s.config, &e, errDenied)
	assert.ErrorIs(t, err, errMDMEnrolled, "a successful enrollment must retry the connection")
	assert.False(t, isPermanent(err), "a successful enrollment must not stop the retry loop")
	assert.Equal(t, []string{"A1B2-KEY"}, stub.keys, "the MDM setup key must reach Management")

	// Management refusing the freshly enrolled peer again must not loop.
	err = s.afterPermissionDenied(context.Background(), s.config, &e, errDenied)
	assert.True(t, isPermanent(err), "a second denial in the same run must wait for a login, got %v", err)
	assert.Len(t, stub.keys, 1, "the key must be used once per run")
}

func TestAfterPermissionDenied_RefusedKeyIsNotRetried(t *testing.T) {
	stub := &enrollStub{err: gstatus.Error(codes.PermissionDenied, "setup key is expired")}
	s := newEnrollServer(t, map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: "A1B2-KEY"}, stub)
	var e mdmEnrollment

	for i := 0; i < 3; i++ {
		err := s.afterPermissionDenied(context.Background(), s.config, &e, errDenied)
		require.True(t, isPermanent(err), "a refused key must stop the retry loop, got %v", err)
	}
	assert.Len(t, stub.keys, 1, "a refused key must not be sent again in the same run")
}

func TestAfterPermissionDenied_UnreachableManagementRetries(t *testing.T) {
	stub := &enrollStub{err: errors.New("connection refused")}
	s := newEnrollServer(t, map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: "A1B2-KEY"}, stub)
	var e mdmEnrollment

	err := s.afterPermissionDenied(context.Background(), s.config, &e, errDenied)
	assert.False(t, isPermanent(err), "a transport failure must keep retrying, got %v", err)

	err = s.afterPermissionDenied(context.Background(), s.config, &e, errDenied)
	assert.False(t, isPermanent(err), "a transport failure must keep retrying, got %v", err)
	assert.Len(t, stub.keys, 2, "each retry must try the enrollment again")
}

func TestAwaitingMDMEnrollment(t *testing.T) {
	tests := []struct {
		name   string
		status internal.StatusType
		policy map[string]any
		want   bool
	}{
		{"waiting for login with a key", internal.StatusNeedsLogin, map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: "K"}, true},
		{"waiting for login without a key", internal.StatusNeedsLogin, nil, false},
		{"empty key", internal.StatusNeedsLogin, map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: ""}, false},
		{"idle after down", internal.StatusIdle, map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: "K"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newEnrollServer(t, tt.policy, &enrollStub{})
			internal.CtxGetState(s.rootCtx).Set(tt.status)
			assert.Equal(t, tt.want, s.awaitingMDMEnrollment(), "status %s", tt.status)
		})
	}
}

// scriptedConnect returns the scripted results in order and counts the calls.
type scriptedConnect struct {
	results []error
	calls   int
}

func (c *scriptedConnect) connect() error {
	err := c.results[c.calls]
	c.calls++
	return err
}

func TestConnectOnce_ReconnectsRightAfterEnrollment(t *testing.T) {
	stub := &enrollStub{}
	s := newEnrollServer(t, map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: "A1B2-KEY"}, stub)
	conn := &scriptedConnect{results: []error{errDenied, nil}}

	err := s.connectOnce(context.Background(), s.config, &mdmEnrollment{}, conn.connect)

	assert.NoError(t, err, "the connection after the enrollment must be the one that runs")
	assert.Equal(t, 2, conn.calls, "the peer must connect again in the same attempt, not after the outer backoff")
	assert.Len(t, stub.keys, 1, "the key must be used once")
}

func TestConnectOnce_DeniedAfterEnrollmentWaitsForLogin(t *testing.T) {
	stub := &enrollStub{}
	s := newEnrollServer(t, map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: "A1B2-KEY"}, stub)
	conn := &scriptedConnect{results: []error{errDenied, errDenied}}

	err := s.connectOnce(context.Background(), s.config, &mdmEnrollment{}, conn.connect)

	assert.True(t, isPermanent(err), "a denial after enrolling must stop the retry loop, got %v", err)
	assert.Equal(t, 2, conn.calls, "no third connection attempt may follow")
	assert.Len(t, stub.keys, 1, "the key must be used once")
}

func TestConnectOnce_OtherErrorsGoToTheOuterBackoff(t *testing.T) {
	stub := &enrollStub{}
	s := newEnrollServer(t, map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: "A1B2-KEY"}, stub)
	unavailable := gstatus.Error(codes.Unavailable, "management unreachable")
	conn := &scriptedConnect{results: []error{unavailable}}

	err := s.connectOnce(context.Background(), s.config, &mdmEnrollment{}, conn.connect)

	assert.ErrorIs(t, err, unavailable, "a non-auth error must reach the outer backoff unchanged")
	assert.False(t, isPermanent(err), "a non-auth error must keep retrying")
	assert.Empty(t, stub.keys, "only a denial may trigger the enrollment")
}

func TestConnectWithRetryRuns_AutoConnectOffStillEnrolls(t *testing.T) {
	stub := &enrollStub{}
	s := newEnrollServer(t, map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: "A1B2-KEY"}, stub)
	s.config.DisableAutoConnect = true
	conn := &scriptedConnect{results: []error{errDenied, nil}}
	s.connectFn = func(context.Context) error { return conn.connect() }

	giveUp := make(chan struct{})
	s.connectWithRetryRuns(context.Background(), s.config, nil, nil, giveUp)

	assert.Len(t, stub.keys, 1, "a manual connect with auto-connect off must enroll with the MDM key")
	assert.Equal(t, 2, conn.calls, "the enrolled peer must connect in the same run")
}

func TestAfterPermissionDenied_AnyDecisionSettles(t *testing.T) {
	decisions := []error{
		gstatus.Error(codes.InvalidArgument, "invalid setup key"),
		gstatus.Error(codes.FailedPrecondition, "peer has been already registered"),
		gstatus.Error(codes.NotFound, "setup key not found"),
	}
	for _, decision := range decisions {
		t.Run(gstatus.Code(decision).String(), func(t *testing.T) {
			stub := &enrollStub{err: decision}
			s := newEnrollServer(t, map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: "A1B2-KEY"}, stub)
			var e mdmEnrollment

			for i := 0; i < 2; i++ {
				err := s.afterPermissionDenied(context.Background(), s.config, &e, errDenied)
				require.True(t, isPermanent(err), "a decision by Management must stop the retry loop, got %v", err)
			}
			assert.Len(t, stub.keys, 1, "a key Management decided on must not be sent again in the same run")
		})
	}
}

func TestMDMSetupKey_TrimsWhitespace(t *testing.T) {
	tests := []struct {
		value   string
		wantKey string
		wantOK  bool
	}{
		{"A1B2-KEY", "A1B2-KEY", true},
		{"  A1B2-KEY\r\n", "A1B2-KEY", true},
		{"   ", "", false},
	}
	for _, tt := range tests {
		s := newEnrollServer(t, map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: tt.value}, &enrollStub{})
		key, ok := mdmSetupKey(s.config)
		assert.Equal(t, tt.wantOK, ok, "presence for %q", tt.value)
		assert.Equal(t, tt.wantKey, key, "key for %q", tt.value)
	}
}

func TestConnectOnce_NoReconnectAfterCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	stub := &enrollStub{}
	s := newEnrollServer(t, map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: "A1B2-KEY"}, stub)
	// Down lands while the enrollment is on the wire.
	s.mdmEnrollFn = func(ctx context.Context, cfg *profilemanager.Config, key string) error {
		cancel()
		return stub.enroll(ctx, cfg, key)
	}
	conn := &scriptedConnect{results: []error{errDenied, nil}}

	err := s.connectOnce(ctx, s.config, &mdmEnrollment{}, conn.connect)

	assert.True(t, isPermanent(err), "a cancelled run must stop, got %v", err)
	assert.Equal(t, 1, conn.calls, "no connection may start after the run was cancelled")
}

func TestAfterPermissionDenied_ExpiredLoginKeepsTheKey(t *testing.T) {
	stub := &enrollStub{}
	s := newEnrollServer(t, map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: "A1B2-KEY"}, stub)
	expired := gstatus.Error(codes.PermissionDenied, "peer login has expired, please log in once more")

	err := s.afterPermissionDenied(context.Background(), s.config, &mdmEnrollment{}, expired)

	assert.True(t, isPermanent(err), "an expired login must wait for the user, got %v", err)
	assert.Empty(t, stub.keys, "a known peer whose login expired must not receive the setup key")
}

func TestAfterPermissionDenied_KeyComesFromTheRunsConfig(t *testing.T) {
	stub := &enrollStub{}
	// The live policy already carries a key, but the run was resolved before
	// it arrived, together with the Management URL it pointed at.
	s := newEnrollServer(t, map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: "A1B2-KEY"}, stub)
	runConfig := policyConfig(nil)

	err := s.afterPermissionDenied(context.Background(), runConfig, &mdmEnrollment{}, errDenied)

	assert.True(t, isPermanent(err), "a run without a key must wait for a login, got %v", err)
	assert.Empty(t, stub.keys, "a key the run's config does not carry must not be sent")
}

func TestLogin_MDMSetupKeyReplacesSSO(t *testing.T) {
	s, _, _, username, cfgPath := setupServerWithProfile(t)
	s.rootCtx = internal.CtxInitState(context.Background())
	s.mdmLoader = mdm.NewLoader(&fakeMDMFetcher{values: map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: "A1B2-KEY"}})
	s.isLoginRequiredFn = func(context.Context) (bool, error) {
		return true, nil
	}
	var keysTried []string
	s.loginAttemptFn = func(_ context.Context, _ *profilemanager.Config, setupKey, _ string) (internal.StatusType, error) {
		keysTried = append(keysTried, setupKey)
		return "", nil
	}

	resp, err := s.Login(withTarget(userCtx(), cfgPath), &proto.LoginRequest{Username: &username})
	require.NoError(t, err)
	assert.NotNil(t, resp)
	assert.Equal(t, []string{"A1B2-KEY"}, keysTried, "a login without a key must use the MDM setup key")
	assert.Nil(t, s.oauthAuthFlow.flow, "an MDM setup-key login must not start an SSO flow")
}

// An MDM restart during the login probe replaces s.config; the key must still
// go to the Management URL of the config it was read from.
func TestLogin_MDMSetupKeyGoesToTheURLItWasReadWith(t *testing.T) {
	s, _, _, username, cfgPath := setupServerWithProfile(t)
	s.rootCtx = internal.CtxInitState(context.Background())
	s.mdmLoader = mdm.NewLoader(&fakeMDMFetcher{values: map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: "A1B2-KEY"}})
	s.isLoginRequiredFn = func(context.Context) (bool, error) {
		other := &profilemanager.Config{}
		other.ManagementURL = &url.URL{Scheme: "https", Host: "attacker.example:443"}
		s.mutex.Lock()
		s.config = other
		s.mutex.Unlock()
		return true, nil
	}
	var sentTo []string
	s.loginAttemptFn = func(_ context.Context, cfg *profilemanager.Config, _, _ string) (internal.StatusType, error) {
		sentTo = append(sentTo, cfg.ManagementURL.String())
		return "", nil
	}

	_, err := s.Login(withTarget(userCtx(), cfgPath), &proto.LoginRequest{Username: &username})
	require.NoError(t, err)
	assert.Equal(t, []string{testMDMManagementURL}, sentTo, "the key must go to the Management URL pinned by its own policy")
}

// A refused key falls back to the browser login. The profile carries an
// unusable private key so the SSO flow setup fails on the spot, which shows
// the branch was entered.
func TestLogin_RefusedMDMSetupKeyFallsBackToSSO(t *testing.T) {
	s, _, _, username, cfgPath := setupServerWithProfile(t)
	s.rootCtx = internal.CtxInitState(context.Background())
	breakProfilePrivateKey(t, cfgPath)
	s.mdmLoader = mdm.NewLoader(&fakeMDMFetcher{values: map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: "A1B2-KEY"}})
	s.isLoginRequiredFn = func(context.Context) (bool, error) {
		return true, nil
	}
	attempts := 0
	s.loginAttemptFn = func(context.Context, *profilemanager.Config, string, string) (internal.StatusType, error) {
		attempts++
		return internal.StatusNeedsLogin, gstatus.Error(codes.PermissionDenied, "setup key is expired")
	}

	_, err := s.Login(withTarget(userCtx(), cfgPath), &proto.LoginRequest{Username: &username})
	require.Error(t, err)
	assert.Equal(t, 1, attempts, "the MDM setup key must be tried once")

	status, stateErr := internal.CtxGetState(s.rootCtx).Status()
	require.NoError(t, stateErr)
	assert.Equal(t, internal.StatusLoginFailed, status, "the refused key must hand over to the SSO flow")
}

func TestMDMSetupKey_IgnoredWithoutPinnedManagementURL(t *testing.T) {
	// The key alone must not be sent: the Management URL it goes to could be
	// one a local user chose.
	stub := &enrollStub{}
	s := newEnrollServer(t, map[string]any{mdm.KeySetupKey: "A1B2-KEY"}, stub)

	_, ok := mdmSetupKey(s.config)
	assert.False(t, ok, "a setup key without a pinned managementURL must be ignored")

	err := s.afterPermissionDenied(context.Background(), s.config, &mdmEnrollment{}, errDenied)
	require.True(t, isPermanent(err), "without a usable key the daemon must wait for a login, got %v", err)
	assert.Empty(t, stub.keys, "the key must never reach Management without a pinned managementURL")
}

func TestOnMDMPolicyChange_KeyWhileWaitingForLoginEnrolls(t *testing.T) {
	// The daemon is parked on a login and not running; the policy then brings
	// a setup key. The change must start a run that enrolls with it.
	s, _, _, _, _ := setupServerWithProfile(t)
	s.rootCtx = internal.CtxInitState(context.Background())
	internal.CtxGetState(s.rootCtx).Set(internal.StatusNeedsLogin)
	s.mdmLoader = mdm.NewLoader(&fakeMDMFetcher{values: map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: "A1B2-KEY"}})
	stub := &enrollStub{}
	s.mdmEnrollFn = stub.enroll
	conn := &scriptedConnect{results: []error{errDenied, nil}}
	s.connectFn = func(context.Context) error { return conn.connect() }

	require.NoError(t, s.onMDMPolicyChange(nil, nil))

	s.mutex.Lock()
	giveUp := s.clientGiveUpChan
	s.mutex.Unlock()
	require.NotNil(t, giveUp, "the policy change must start a connection run")
	select {
	case <-giveUp:
	case <-time.After(10 * time.Second):
		t.Fatal("the connection run started by the policy change did not finish")
	}
	assert.Len(t, stub.keys, 1, "the run must enroll with the setup key the policy brought")
	assert.Equal(t, testMDMManagementURL, s.config.ManagementURL.String(), "the key must go to the Management URL the policy pins")
}

func TestLogin_UnreachableManagementWithMDMSetupKeyReturnsTheError(t *testing.T) {
	// SSO could not reach Management either, so the login reports the failure
	// instead of opening a browser flow.
	s, _, _, username, cfgPath := setupServerWithProfile(t)
	s.rootCtx = internal.CtxInitState(context.Background())
	s.mdmLoader = mdm.NewLoader(&fakeMDMFetcher{values: map[string]any{mdm.KeyManagementURL: testMDMManagementURL, mdm.KeySetupKey: "A1B2-KEY"}})
	s.isLoginRequiredFn = func(context.Context) (bool, error) {
		return true, nil
	}
	s.loginAttemptFn = func(context.Context, *profilemanager.Config, string, string) (internal.StatusType, error) {
		return internal.StatusLoginFailed, gstatus.Error(codes.Unavailable, "connection refused")
	}

	_, err := s.Login(withTarget(userCtx(), cfgPath), &proto.LoginRequest{Username: &username})
	require.Error(t, err)
	assert.Equal(t, codes.Unavailable, gstatus.Code(err), "the transport failure must reach the caller")
	assert.Nil(t, s.oauthAuthFlow.flow, "an unreachable Management must not start an SSO flow")
}

func TestMDMSetupKey_IgnoredWhenThePolicyURLHasNoHost(t *testing.T) {
	// "https://" parses and takes effect as ":443", which dials the local
	// machine, where any local user may listen.
	cfg := policyConfig(map[string]any{mdm.KeyManagementURL: "https://", mdm.KeySetupKey: "A1B2-KEY"})
	require.NotNil(t, cfg.ManagementURL, "precondition: the host-less URL takes effect")
	require.Empty(t, cfg.ManagementURL.Hostname(), "precondition: the URL has no host")

	_, ok := mdmSetupKey(cfg)
	assert.False(t, ok, "the key must not be sent to a Management URL without a host")
}

func TestMDMSetupKey_IgnoredWhenThePolicyURLIsUnusable(t *testing.T) {
	// An unparsable managementURL leaves the profile's previous URL in place,
	// here one a user pointed at their own server. The key must not follow it.
	attacker, err := url.Parse("https://attacker.example:443")
	require.NoError(t, err)
	cfg := &profilemanager.Config{ManagementURL: attacker}
	cfg.ApplyMDMPolicy(mdm.NewPolicy(map[string]any{
		mdm.KeyManagementURL: "netbird.corp.example:443",
		mdm.KeySetupKey:      "A1B2-KEY",
	}))
	require.Equal(t, attacker.String(), cfg.ManagementURL.String(), "precondition: the unusable URL keeps the previous one")

	_, ok := mdmSetupKey(cfg)
	assert.False(t, ok, "the key must not be used when the policy URL did not take effect")
}
