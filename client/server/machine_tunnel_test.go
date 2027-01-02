package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	gstatus "google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/client/internal"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/mdm"
	"github.com/netbirdio/netbird/client/proto"
)

const testMachineKey = "00000000-0000-0000-0000-000000000001"

type mutableFetcher struct{ values map[string]any }

func (f *mutableFetcher) Fetch() map[string]any { return f.values }

func machinePolicy() map[string]any {
	return map[string]any{
		mdm.KeyMachineSetupKey: testMachineKey,
		mdm.KeyManagementURL:   "https://api.netbird.io:443",
	}
}

// machineServer returns a server whose machine connection stays up until it is
// stopped, and the policy it reads. The owner of its profile is at the console.
func machineServer(t *testing.T) (*Server, context.Context, *mutableFetcher) {
	t.Helper()
	s, ctx, _, _ := isolatedServer(t, profilemanager.RegistrationSetupKey)
	owner := isolationSubject(s.config, isolationMode{machineTunnel: true}).principal
	s.isolation.observer = fixedObserver{consoleState{Console: owner, Active: principals(owner), SignedIn: principals(owner)}}
	policy := &mutableFetcher{values: machinePolicy()}
	s.mdmLoader = mdm.NewLoader(policy)
	s.machine = newMachineTunnel(s)
	s.machine.settleDelay = 0
	s.machine.connectFn = func(ctx context.Context) error {
		internal.CtxGetState(ctx).Set(internal.StatusConnected)
		<-ctx.Done()
		return nil
	}
	t.Cleanup(func() {
		s.StopMachineTunnel()
		if s.actCancel != nil {
			s.actCancel()
		}
	})
	return s, ctx, policy
}

func TestMachineTunnelConnectsWithoutAProfile(t *testing.T) {
	s, _, _ := machineServer(t)

	s.machine.reconcile()
	run := s.machine.run
	require.NotNil(t, run, "nothing else is connected")

	s.machine.reconcile()
	assert.Same(t, run, s.machine.run, "a running connection is kept")
	assert.False(t, s.clientRunning, "it is not the user's connection")
	assert.Equal(t, internal.StatusIdle, internal.CtxGetState(s.rootCtx).CurrentStatus(), "nor in the user's status")
}

func TestMachineTunnelNeedsKeyAndServer(t *testing.T) {
	for _, missing := range []string{mdm.KeyMachineSetupKey, mdm.KeyManagementURL} {
		s, _, policy := machineServer(t)
		delete(policy.values, missing)
		s.machine.reconcile()
		assert.Nil(t, s.machine.run, "must not connect without %s", missing)
	}
}

func TestProfileReplacesMachineTunnel(t *testing.T) {
	s, ctx, _ := machineServer(t)
	s.machine.reconcile()
	run := s.machine.run
	require.NotNil(t, run)

	s.connectFn = func(ctx context.Context) error {
		assert.True(t, run.finished(), "the interface is free before the profile connects")
		<-ctx.Done()
		return nil
	}
	_, err := s.Up(ctx, &proto.UpRequest{Async: true})
	require.NoError(t, err)

	s.machine.reconcile()
	assert.Nil(t, s.machine.run, "the profile holds the interface")

	_, err = s.Down(ctx, &proto.DownRequest{})
	require.NoError(t, err)
	s.machine.reconcile()
	assert.NotNil(t, s.machine.run, "the device takes over when the profile disconnects")
}

// Two connections on one interface would break both, so the profile waits.
func TestProfileDoesNotConnectNextToAStuckMachineTunnel(t *testing.T) {
	s, ctx, _ := machineServer(t)
	release := make(chan struct{})
	s.machine.stopTimeout = 10 * time.Millisecond
	s.machine.connectFn = func(context.Context) error {
		<-release
		return nil
	}
	s.machine.reconcile()

	_, err := s.Up(ctx, &proto.UpRequest{Async: true})
	assert.Equal(t, codes.Unavailable, gstatus.Code(err), "got %v", err)
	assert.False(t, s.clientRunning)
	close(release)
}

func TestMachineTunnelFollowsThePolicy(t *testing.T) {
	s, _, policy := machineServer(t)
	s.machine.reconcile()
	first := s.machine.run
	require.NotNil(t, first)

	policy.values = machinePolicy()
	policy.values[mdm.KeyBlockInbound] = true
	s.machine.reconcile()
	assert.True(t, first.finished(), "the old settings no longer apply")
	require.NotNil(t, s.machine.run)
	assert.NotSame(t, first, s.machine.run, "and the new ones are in effect")

	second := s.machine.run
	policy.values = map[string]any{mdm.KeyManagementURL: "https://api.netbird.io:443"}
	s.machine.reconcile()
	assert.True(t, second.finished())
	assert.Nil(t, s.machine.run, "removing the key turns the tunnel off")
}

// Windows applies a group policy over this very connection, and rewrites the
// values one by one.
func TestMachineTunnelOutlastsAPolicyBeingApplied(t *testing.T) {
	s, _, policy := machineServer(t)
	s.machine.reconcile()
	run := s.machine.run
	require.NotNil(t, run)
	s.machine.settleDelay = time.Hour

	policy.values = map[string]any{}
	s.machine.reconcile()
	assert.Same(t, run, s.machine.run, "the values are gone for a moment")
	policy.values = machinePolicy()
	s.machine.reconcile()
	assert.True(t, s.machine.pendingSince.IsZero(), "and back")

	policy.values = machinePolicy()
	policy.values[mdm.KeyBlockInbound] = true
	s.machine.reconcile()
	assert.Same(t, run, s.machine.run, "a new policy waits")
	s.machine.pendingSince = time.Now().Add(-s.machine.settleDelay)
	s.machine.reconcile()
	assert.NotSame(t, run, s.machine.run, "until it has settled")
}

func TestMachineTunnelWaitsAfterItEnded(t *testing.T) {
	s, _, policy := machineServer(t)
	s.machine.connectFn = func(context.Context) error { return nil }
	s.machine.reconcile()
	require.NotNil(t, s.machine.run)
	<-s.machine.run.done

	s.machine.reconcile()
	assert.Nil(t, s.machine.run, "a connection that ended is not retried in a loop")

	policy.values = machinePolicy()
	policy.values[mdm.KeyMachineSetupKey] = "00000000-0000-0000-0000-000000000002"
	s.machine.reconcile()
	assert.NotNil(t, s.machine.run, "a new key is tried at once")
}

func TestMachineTunnelStaysDownOnceClosed(t *testing.T) {
	s, _, _ := machineServer(t)
	s.machine.reconcile()
	run := s.machine.run
	s.StopMachineTunnel()
	assert.True(t, run.finished())
	s.machine.reconcile()
	assert.Nil(t, s.machine.run)
}

func TestMachineTunnelEnrollsWithItsOwnKey(t *testing.T) {
	s, _, policy := machineServer(t)
	policy.values[mdm.KeySetupKey] = "00000000-0000-0000-0000-00000000000f"
	keys := make(chan string, 1)
	s.mdmEnrollFn = func(_ context.Context, _ *profilemanager.Config, key string) error {
		keys <- key
		return nil
	}
	enrolled := false
	s.machine.connectFn = func(ctx context.Context) error {
		if !enrolled {
			enrolled = true
			return gstatus.Error(codes.PermissionDenied, "peer is not registered")
		}
		<-ctx.Done()
		return nil
	}

	s.machine.reconcile()
	select {
	case key := <-keys:
		assert.Equal(t, testMachineKey, key)
	case <-time.After(5 * time.Second):
		t.Fatal("the machine peer did not enroll")
	}
}

func TestMachineTunnelModeKeepsUsersOffTheLogonScreen(t *testing.T) {
	tunnel := isolationMode{machineTunnel: true}
	signedIn := consoleState{Console: sidA, Active: principals(sidA), SignedIn: principals(sidA)}
	tests := []struct {
		name  string
		mode  isolationMode
		owner isolationOwner
		st    consoleState
		err   error
		want  bool
	}{
		{name: "owner signed in", mode: tunnel, owner: ownedByA, st: signedIn, want: true},
		{name: "logon screen", mode: tunnel, owner: ownedByA, want: false},
		{name: "logon screen without machine tunnel", owner: ownedByA, want: true},
		{name: "switched away, logon screen", mode: tunnel, owner: ownedByA, st: consoleState{SignedIn: principals(sidA)}, want: false},
		{name: "remote session", mode: tunnel, owner: ownedByA, st: consoleState{Active: principals(sidA), SignedIn: principals(sidA)}, want: true},
		{name: "another user", mode: tunnel, owner: ownedByA, st: consoleState{Console: sidB, SignedIn: principals(sidA, sidB)}, want: false},
		{name: "sessions unreadable", mode: tunnel, owner: ownedByA, st: signedIn, err: errors.New("wts"), want: false},
		{name: "device-wide profile", mode: tunnel, owner: unowned, want: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := tc.mode.mayHold(tc.owner, tc.st, tc.err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestIsolationModeFollowsOwner(t *testing.T) {
	assert.True(t, isolationMode{machineTunnel: true}.followsOwner())
	assert.True(t, isolationMode{strict: true}.followsOwner())
	assert.False(t, isolationMode{}.followsOwner())
}

// A user can register their profile with a setup key too. It must not stay up
// at the logon screen in place of the machine tunnel.
func TestMachineTunnelModeIncludesSetupKeyProfiles(t *testing.T) {
	s, _, _ := machineServer(t)
	assert.True(t, isolationSubject(s.config, isolationMode{machineTunnel: true}).owned)
	assert.False(t, isolationSubject(s.config, isolationMode{strict: true}).owned, "without a machine tunnel it is the device's connection")
}

func TestMachineTunnelWaitsLongerAfterARefusal(t *testing.T) {
	refused := gstatus.Error(codes.PermissionDenied, "peer is not registered")
	tests := []struct {
		name   string
		enroll error
		want   time.Duration
	}{
		{name: "key refused", enroll: gstatus.Error(codes.PermissionDenied, "setup key is expired"), want: machineTunnelRefusedDelay},
		{name: "network failure", enroll: gstatus.Error(codes.Unavailable, "no route"), want: machineTunnelRetryDelay},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := machineServer(t)
			s.machine.connectFn = func(context.Context) error { return refused }
			s.mdmEnrollFn = func(context.Context, *profilemanager.Config, string) error { return tc.enroll }
			s.machine.reconcile()
			<-s.machine.run.done
			s.machine.reconcile()
			assert.WithinDuration(t, time.Now().Add(tc.want), s.machine.retryAt, 10*time.Second)
		})
	}
}

func TestStuckMachineTunnelIsWaitedForOnce(t *testing.T) {
	s, _, policy := machineServer(t)
	release := make(chan struct{})
	s.machine.stopTimeout = 10 * time.Millisecond
	s.machine.connectFn = func(context.Context) error {
		<-release
		return nil
	}
	s.machine.reconcile()
	run := s.machine.run
	policy.values = map[string]any{}
	s.machine.reconcile()
	require.True(t, run.stuck)

	s.machine.stopTimeout = time.Hour
	s.machine.reconcile()
	assert.Error(t, s.machine.stopLocked("test"), "refused without waiting")

	close(release)
	<-run.done
	s.machine.reconcile()
	assert.Nil(t, s.machine.run)
}

func TestSignInTracker(t *testing.T) {
	start := time.Now()
	later := start.Add(signInSettleDelay)
	var tr signInTracker

	tr.update(principals(sidA), start)
	assert.True(t, tr.settled(sidA, start), "signed in before the daemon looked")

	tr.update(principals(sidA, sidB), start)
	assert.False(t, tr.settled(sidB, start), "just signed in")
	tr.update(principals(sidA, sidB), later)
	assert.True(t, tr.settled(sidB, later), "the sign-in time is kept")

	tr.update(principals(sidA), later)
	tr.update(principals(sidA, sidB), later)
	assert.False(t, tr.settled(sidB, later), "signed out and in again")
}

// The switch cuts access to the domain controller, which Windows needs while
// it signs a user in.
func TestMachineTunnelOutlastsTheSignIn(t *testing.T) {
	s, ctx, _ := machineServer(t)
	observer := &changingObserver{}
	s.isolation.observer = observer
	s.isolation.tick(ctx)
	s.machine.reconcile()
	require.NotNil(t, s.machine.run)
	s.machine.run.recorder.MarkManagementConnected()

	s.isolation.parked[sidA.String()] = "gone"
	observer.state = consoleState{Console: sidA, Active: principals(sidA), SignedIn: principals(sidA)}
	s.isolation.tick(ctx)
	assert.Contains(t, s.isolation.parked, sidA.String(), "the profile waits for the sign-in to finish")

	s.isolation.signIns.since[sidA.String()] = time.Now().Add(-signInSettleDelay)
	s.isolation.tick(ctx)
	assert.NotContains(t, s.isolation.parked, sidA.String(), "then its turn comes")
}

func TestProfileDoesNotWaitForADisconnectedMachineTunnel(t *testing.T) {
	s, ctx, _ := machineServer(t)
	observer := &changingObserver{}
	s.isolation.observer = observer
	s.isolation.tick(ctx)

	s.isolation.parked[sidA.String()] = "gone"
	observer.state = consoleState{Console: sidA, Active: principals(sidA), SignedIn: principals(sidA)}
	s.isolation.tick(ctx)
	assert.NotContains(t, s.isolation.parked, sidA.String())
}

type changingObserver struct{ state consoleState }

func (o *changingObserver) observe() (consoleState, error) { return o.state, nil }

// The machine connection has its own status recorder, so the subscribers of the
// profile's status must be told about it.
func TestStatusReportsMachineTunnel(t *testing.T) {
	s, ctx, _ := machineServer(t)
	subID, changes := s.statusRecorder.SubscribeToStateChanges()
	defer s.statusRecorder.UnsubscribeFromStateChanges(subID)
	reported := func() bool {
		s.machine.reconcile()
		select {
		case <-changes:
			return true
		default:
			return false
		}
	}
	connected := func() bool {
		resp, err := s.buildStatusResponse(ctx, &proto.StatusRequest{})
		require.NoError(t, err)
		return resp.GetMachineTunnelConnected()
	}

	assert.False(t, reported(), "connecting is not connected")
	assert.False(t, connected())

	s.machine.run.recorder.MarkManagementConnected()
	assert.True(t, reported(), "went up")
	assert.True(t, connected())
	assert.False(t, reported(), "reported once")

	s.machine.run.recorder.MarkManagementDisconnected(errors.New("network lost"))
	assert.True(t, reported(), "went down")
	assert.False(t, connected())

	s.machine.close()
	s.machine = nil
	assert.False(t, connected(), "a daemon without a machine connection")
}

// Windows writes the values one by one, so a new key can be next to the old
// Management URL.
func TestMachineTunnelWaitsForANewPolicyBeforeConnecting(t *testing.T) {
	s, _, policy := machineServer(t)
	s.machine.settleDelay = time.Hour
	policy.values = map[string]any{mdm.KeyManagementURL: "https://old.example.com:443"}
	s.machine.reconcile()

	policy.values = machinePolicy()
	s.machine.reconcile()
	assert.Nil(t, s.machine.run, "the values may still be changing")
	s.machine.pendingSince = time.Now().Add(-s.machine.settleDelay)
	s.machine.reconcile()
	assert.NotNil(t, s.machine.run)
}

func TestMachineTunnelRefusesPlaintextManagement(t *testing.T) {
	s, _, policy := machineServer(t)
	policy.values[mdm.KeyManagementURL] = "http://vpn.example.com:80"
	s.machine.reconcile()
	assert.Nil(t, s.machine.run, "the setup key must not travel without TLS")
	assert.False(t, s.isolation.modeNow().machineTunnel, "profiles are not held back for a tunnel that cannot start")
}

// A profile that waits for a login keeps counting as running after its
// connection ended, but the machine tunnel is not its owner's to use alone.
func TestStrictModeDoesNotRestrictTheMachineTunnel(t *testing.T) {
	s, ctx, policy := machineServer(t)
	policy.values[mdm.KeyStrictSessionIsolation] = true
	filter := &recordingFilter{}
	s.isolation.filter = filter
	s.clientRunning = true
	s.running = runningProfile{id: "work", config: s.config, ifaceName: "wt0"}

	s.isolation.tick(ctx)
	require.NotEmpty(t, filter.applied, "the profile's interface is its owner's")

	s.machine.reconcile()
	require.NotNil(t, s.machine.run)
	filter.applied, filter.removed = nil, 0
	s.isolation.tick(ctx)
	assert.Empty(t, filter.applied)
	assert.Positive(t, filter.removed)
}

// The installation and the policy can arrive together on a new device.
func TestMachineTunnelWaitsForTheFirstPolicyOfANewDevice(t *testing.T) {
	s, _, _ := machineServer(t)
	s.machine.settleDelay = time.Hour
	s.machine.reconcile()
	require.Nil(t, s.machine.run, "the values may still be arriving")
	s.machine.pendingSince = time.Now().Add(-s.machine.settleDelay)
	s.machine.reconcile()
	require.NotNil(t, s.machine.run)
	s.machine.close()

	s.machine = newMachineTunnel(s)
	s.machine.settleDelay = time.Hour
	s.machine.connectFn = func(ctx context.Context) error {
		<-ctx.Done()
		return nil
	}
	s.machine.reconcile()
	assert.NotNil(t, s.machine.run, "a known device connects right after a restart")
}

// A profile that did not start must not count as running, or nothing would
// connect it again.
func TestFailedPolicyRestartLeavesTheProfileDown(t *testing.T) {
	s, _, _ := machineServer(t)
	release := make(chan struct{})
	s.machine.stopTimeout = 10 * time.Millisecond
	s.machine.connectFn = func(context.Context) error {
		<-release
		return nil
	}
	s.machine.reconcile()
	defer close(release)

	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.clientRunning = true
	require.ErrorIs(t, s.restartEngineForMDMLocked(), errMachineTunnelBusy)
	assert.False(t, s.clientRunning)
}
