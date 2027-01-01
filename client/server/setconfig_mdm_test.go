package server

import (
	"context"
	"os/user"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	gstatus "google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/netbirdio/netbird/client/internal/ipcauth"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/mdm"
	"github.com/netbirdio/netbird/client/proto"
)

// fakeMDMFetcher implements mdm.PolicyFetcher returning a pre-set
// policy map. Tests build one per Server instance to inject a
// scripted MDM overlay via a Loader rather than via package-level state.
type fakeMDMFetcher struct{ values map[string]any }

func (f *fakeMDMFetcher) Fetch() map[string]any { return f.values }

// withMDMPolicy installs an mdm.Loader on the given Server whose
// loadPlatform returns the supplied Policy's underlying values. Use
// after setupServerWithProfile to inject the scripted policy the
// SetConfig / Login MDM gates will observe.
func withMDMPolicy(t *testing.T, s *Server, policy *mdm.Policy) {
	t.Helper()
	values := map[string]any{}
	if policy != nil {
		for _, k := range policy.ManagedKeys() {
			if v, ok := policy.GetString(k); ok {
				values[k] = v
				continue
			}
			if v, ok := policy.GetInt(k); ok {
				values[k] = v
				continue
			}
			if v, ok := policy.GetBool(k); ok {
				values[k] = v
				continue
			}
			if v, ok := policy.GetStringSlice(k); ok {
				values[k] = v
			}
		}
	}
	s.mdmLoader = mdm.NewLoader(&fakeMDMFetcher{values: values})
}

// setupServerWithProfile mirrors the boilerplate of TestSetConfig_AllFieldsSaved:
// overrides profilemanager paths to a temp dir, seeds a profile, sets it
// active, and constructs a Server instance. Returns the constructed server
// plus context + profile name + username + cfgPath for the seeded profile.
func setupServerWithProfile(t *testing.T) (s *Server, ctx context.Context, profName, username, cfgPath string) {
	t.Helper()
	tempDir := t.TempDir()

	origDefaultProfileDir := profilemanager.DefaultConfigPathDir
	origDefaultConfigPath := profilemanager.DefaultConfigPath
	origActiveProfileStatePath := profilemanager.ActiveProfileStatePath
	origDeviceTunnelProfileStatePath := profilemanager.DeviceTunnelProfileStatePath
	origDeviceTunnelPendingRestorePath := profilemanager.DeviceTunnelPendingRestorePath
	profilemanager.ConfigDirOverride = tempDir
	profilemanager.DefaultConfigPathDir = tempDir
	profilemanager.ActiveProfileStatePath = tempDir + "/active_profile.json"
	profilemanager.DefaultConfigPath = filepath.Join(tempDir, "default.json")
	// Isolated even though most tests never touch the device tunnel: a few
	// drive code that reads or writes this state as a side effect, and a
	// forgotten isolation here would point them at the real production
	// files instead of a test's own temp dir.
	profilemanager.DeviceTunnelProfileStatePath = filepath.Join(tempDir, "device_profile.json")
	profilemanager.DeviceTunnelPendingRestorePath = filepath.Join(tempDir, "device_tunnel_pending_restore.json")
	t.Cleanup(func() {
		profilemanager.DefaultConfigPathDir = origDefaultProfileDir
		profilemanager.ActiveProfileStatePath = origActiveProfileStatePath
		profilemanager.DefaultConfigPath = origDefaultConfigPath
		profilemanager.ConfigDirOverride = ""
		profilemanager.DeviceTunnelProfileStatePath = origDeviceTunnelProfileStatePath
		profilemanager.DeviceTunnelPendingRestorePath = origDeviceTunnelPendingRestorePath
	})

	currUser, err := user.Current()
	require.NoError(t, err)

	profName = "test-profile-mdm"
	cfgPath = filepath.Join(tempDir, profName+".json")

	_, err = profilemanager.UpdateOrCreateConfig(profilemanager.ConfigInput{
		ConfigPath:    cfgPath,
		ManagementURL: "https://api.netbird.io:443",
		Owner:         testProfileOwner(),
	})
	require.NoError(t, err)

	pm := profilemanager.ServiceManager{}
	require.NoError(t, pm.SetActiveProfileState(&profilemanager.ActiveProfileState{
		ID:       profilemanager.ID(profName),
		Username: currUser.Username,
	}))

	// The privileged-change gate reads the caller's kernel identity from the
	// context, which a real caller gets from the daemon's transport credentials.
	// This test drives the handler directly, so it stands in for a root caller;
	// without an identity the gate would (correctly) refuse the SSH fields.
	ctx = privilegedTestCtx()
	s = New(ctx, "console", "", false, false, false, false)

	// The gate resolves the request's handle before the handler runs and hands
	// the profile down in the context. Driving the handler directly skips the
	// gate, so the fixture stands in for it with the profile these requests
	// name.
	ctx = withTarget(ctx, cfgPath)
	return s, ctx, profName, currUser.Username, cfgPath
}

// testProfileOwner is the identity the unprivileged test contexts carry, so a
// fixture profile can be owned by the very caller that drives the handler.
// Without an owner the profile is unowned, which the loader hides from every
// unprivileged caller.
func testProfileOwner() *ipcauth.Identity {
	id := unprivilegedIdentity()
	return &id
}

// extractViolation pulls the MDMManagedFieldsViolation detail from a
// FailedPrecondition error. Fails the test if absent or malformed.
func extractViolation(t *testing.T, err error) *proto.MDMManagedFieldsViolation {
	t.Helper()
	require.Error(t, err)
	st, ok := gstatus.FromError(err)
	require.True(t, ok, "error must be a gRPC status: %v", err)
	require.Equal(t, codes.FailedPrecondition, st.Code(), "expected FailedPrecondition, got %s", st.Code())
	for _, d := range st.Details() {
		if v, ok := d.(*proto.MDMManagedFieldsViolation); ok {
			return v
		}
	}
	t.Fatalf("MDMManagedFieldsViolation detail not found on status; details: %v", st.Details())
	return nil
}

func TestSetConfig_MDMReject_SingleField(t *testing.T) {
	s, ctx, profName, username, _ := setupServerWithProfile(t)
	withMDMPolicy(t, s, mdm.NewPolicy(map[string]any{
		mdm.KeyManagementURL: "https://mdm.example.com:443",
	}))

	_, err := s.SetConfig(ctx, &proto.SetConfigRequest{
		ProfileName:   profName,
		Username:      username,
		ManagementUrl: "https://user.tried.this.com:443",
	})

	v := extractViolation(t, err)
	assert.Equal(t, []string{mdm.KeyManagementURL}, v.GetFields())
}

func TestSetConfig_MDMReject_VNCFields(t *testing.T) {
	s, ctx, profName, username, _ := setupServerWithProfile(t)
	withMDMPolicy(t, s, mdm.NewPolicy(map[string]any{
		mdm.KeyAllowServerVNC:     true,
		mdm.KeyDisableVNCApproval: false,
	}))

	vncAllowed := false
	disableApproval := true
	_, err := s.SetConfig(ctx, &proto.SetConfigRequest{
		ProfileName:        profName,
		Username:           username,
		ServerVNCAllowed:   &vncAllowed,
		DisableVNCApproval: &disableApproval,
	})

	v := extractViolation(t, err)
	assert.ElementsMatch(t, []string{
		mdm.KeyAllowServerVNC,
		mdm.KeyDisableVNCApproval,
	}, v.GetFields())
}

func TestSetConfig_MDMReject_MultipleFields(t *testing.T) {
	s, ctx, profName, username, _ := setupServerWithProfile(t)
	withMDMPolicy(t, s, mdm.NewPolicy(map[string]any{
		mdm.KeyManagementURL:    "https://mdm.example.com:443",
		mdm.KeyBlockInbound:     true,
		mdm.KeyRosenpassEnabled: true,
	}))

	blockInbound := false
	rosenpassEnabled := false
	_, err := s.SetConfig(ctx, &proto.SetConfigRequest{
		ProfileName:      profName,
		Username:         username,
		ManagementUrl:    "https://user.tried.this.com:443",
		BlockInbound:     &blockInbound,
		RosenpassEnabled: &rosenpassEnabled,
	})

	v := extractViolation(t, err)
	assert.ElementsMatch(t, []string{
		mdm.KeyManagementURL,
		mdm.KeyBlockInbound,
		mdm.KeyRosenpassEnabled,
	}, v.GetFields())
}

func TestSetConfig_MDMReject_LocalMetrics(t *testing.T) {
	s, ctx, profName, username, _ := setupServerWithProfile(t)
	withMDMPolicy(t, s, mdm.NewPolicy(map[string]any{
		mdm.KeyEnableLocalMetrics:  true,
		mdm.KeyLocalMetricsAddress: "127.0.0.1:9191",
	}))

	enabled := false
	addr := "0.0.0.0:9999"
	_, err := s.SetConfig(ctx, &proto.SetConfigRequest{
		ProfileName:         profName,
		Username:            username,
		EnableLocalMetrics:  &enabled,
		LocalMetricsAddress: &addr,
	})

	v := extractViolation(t, err)
	assert.ElementsMatch(t, []string{
		mdm.KeyEnableLocalMetrics,
		mdm.KeyLocalMetricsAddress,
	}, v.GetFields())
}

// An explicitly empty address still changes the effective listen address
// (the manager falls back to the default), so presence must be honored
// rather than collapsed to "field not set".
func TestSetConfig_MDMReject_LocalMetricsEmptyAddress(t *testing.T) {
	s, ctx, profName, username, _ := setupServerWithProfile(t)
	withMDMPolicy(t, s, mdm.NewPolicy(map[string]any{
		mdm.KeyLocalMetricsAddress: "127.0.0.1:9999",
	}))

	addr := ""
	_, err := s.SetConfig(ctx, &proto.SetConfigRequest{
		ProfileName:         profName,
		Username:            username,
		LocalMetricsAddress: &addr,
	})

	v := extractViolation(t, err)
	assert.ElementsMatch(t, []string{mdm.KeyLocalMetricsAddress}, v.GetFields())
}

func TestSetConfig_MDMReject_EmptyPreSharedKey(t *testing.T) {
	s, ctx, profName, username, _ := setupServerWithProfile(t)
	withMDMPolicy(t, s, mdm.NewPolicy(map[string]any{
		mdm.KeyPreSharedKey: "mdm-enforced-psk",
	}))

	psk := ""
	_, err := s.SetConfig(ctx, &proto.SetConfigRequest{
		ProfileName:          profName,
		Username:             username,
		OptionalPreSharedKey: &psk,
	})

	v := extractViolation(t, err)
	assert.ElementsMatch(t, []string{mdm.KeyPreSharedKey}, v.GetFields())
}

func TestSetConfig_MDMAllow_PreSharedKeySentinelEcho(t *testing.T) {
	s, ctx, profName, username, _ := setupServerWithProfile(t)
	withMDMPolicy(t, s, mdm.NewPolicy(map[string]any{
		mdm.KeyPreSharedKey: "mdm-enforced-psk",
	}))

	psk := mdm.PreSharedKeyRedactedSentinel
	resp, err := s.SetConfig(ctx, &proto.SetConfigRequest{
		ProfileName:          profName,
		Username:             username,
		OptionalPreSharedKey: &psk,
	})

	require.NoError(t, err)
	require.NotNil(t, resp)
}

func TestLoginRequestMDMConflicts_PreSharedKey(t *testing.T) {
	policy := mdm.NewPolicy(map[string]any{
		mdm.KeyPreSharedKey: "mdm-enforced-psk",
	})
	empty := ""
	sentinel := mdm.PreSharedKeyRedactedSentinel
	same := "mdm-enforced-psk"
	other := "user-psk"

	tests := []struct {
		name string
		msg  *proto.LoginRequest
		want []string
	}{
		{name: "unset", msg: &proto.LoginRequest{}, want: nil},
		{name: "optional empty", msg: &proto.LoginRequest{OptionalPreSharedKey: &empty}, want: []string{mdm.KeyPreSharedKey}},
		{name: "optional sentinel echo", msg: &proto.LoginRequest{OptionalPreSharedKey: &sentinel}, want: nil},
		{name: "optional same value", msg: &proto.LoginRequest{OptionalPreSharedKey: &same}, want: nil},
		{name: "optional divergent", msg: &proto.LoginRequest{OptionalPreSharedKey: &other}, want: []string{mdm.KeyPreSharedKey}},
		{name: "legacy empty is unset", msg: &proto.LoginRequest{PreSharedKey: ""}, want: nil},                         //nolint:staticcheck // SA1019: legacy proto field still accepted by Login
		{name: "legacy sentinel echo", msg: &proto.LoginRequest{PreSharedKey: sentinel}, want: nil},                    //nolint:staticcheck // SA1019: legacy proto field still accepted by Login
		{name: "legacy divergent", msg: &proto.LoginRequest{PreSharedKey: other}, want: []string{mdm.KeyPreSharedKey}}, //nolint:staticcheck // SA1019: legacy proto field still accepted by Login
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, loginRequestMDMConflicts(tc.msg, policy))
		})
	}
}

func TestSetConfig_MDMReject_AllOrNothing(t *testing.T) {
	// MDM enforces ManagementURL only; user request touches both the
	// enforced field AND a non-enforced field (RosenpassEnabled).
	// The whole request must be rejected — non-conflicting fields are not
	// applied either.
	s, ctx, profName, username, cfgPath := setupServerWithProfile(t)
	withMDMPolicy(t, s, mdm.NewPolicy(map[string]any{
		mdm.KeyManagementURL: "https://mdm.example.com:443",
	}))

	rosenpassEnabled := true
	_, err := s.SetConfig(ctx, &proto.SetConfigRequest{
		ProfileName:      profName,
		Username:         username,
		ManagementUrl:    "https://user.tried.this.com:443",
		RosenpassEnabled: &rosenpassEnabled,
	})

	v := extractViolation(t, err)
	assert.Equal(t, []string{mdm.KeyManagementURL}, v.GetFields())

	// Confirm RosenpassEnabled was NOT applied even though it was not
	// in the conflict list: the request was rejected as a whole.
	reloaded, err := profilemanager.GetExistingConfig(cfgPath)
	require.NoError(t, err)
	assert.False(t, reloaded.RosenpassEnabled, "non-conflicting field must not be applied when request is rejected")
}

func TestSetConfig_MDMAllow_NonManagedFields(t *testing.T) {
	// MDM enforces ManagementURL but the user only writes RosenpassEnabled.
	// Request must succeed.
	s, ctx, profName, username, _ := setupServerWithProfile(t)
	withMDMPolicy(t, s, mdm.NewPolicy(map[string]any{
		mdm.KeyManagementURL: "https://mdm.example.com:443",
	}))

	rosenpassEnabled := true
	resp, err := s.SetConfig(ctx, &proto.SetConfigRequest{
		ProfileName:      profName,
		Username:         username,
		RosenpassEnabled: &rosenpassEnabled,
	})

	require.NoError(t, err)
	require.NotNil(t, resp)
}

// TestSetConfig_MDMAllow_ManagementURLPortNormalized covers the
// regression from discussion #6483: MDM URL without explicit port vs
// UI echo with the parseURL-appended default port must be treated as
// a no-op echo, not a conflict.
func TestSetConfig_MDMAllow_ManagementURLPortNormalized(t *testing.T) {
	tests := []struct {
		name      string
		mdmURL    string
		submitURL string
	}{
		{"policy_no_port_submit_with_443", "https://netbird.corp.example", "https://netbird.corp.example:443"},
		{"policy_with_443_submit_no_port", "https://netbird.corp.example:443", "https://netbird.corp.example"},
		{"http_policy_no_port_submit_with_80", "http://netbird.corp.example", "http://netbird.corp.example:80"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, ctx, profName, username, _ := setupServerWithProfile(t)
			withMDMPolicy(t, s, mdm.NewPolicy(map[string]any{
				mdm.KeyManagementURL: tc.mdmURL,
			}))

			rosenpassEnabled := true
			resp, err := s.SetConfig(ctx, &proto.SetConfigRequest{
				ProfileName:      profName,
				Username:         username,
				ManagementUrl:    tc.submitURL,
				RosenpassEnabled: &rosenpassEnabled,
			})

			require.NoError(t, err, "port-normalized URL echo must not trip MDM conflict gate")
			require.NotNil(t, resp)
		})
	}
}

func TestSetConfig_MDMEmpty_NoEnforcement(t *testing.T) {
	// No MDM policy active: any field can be written.
	s, ctx, profName, username, _ := setupServerWithProfile(t)
	withMDMPolicy(t, s, mdm.NewPolicy(nil))

	resp, err := s.SetConfig(ctx, &proto.SetConfigRequest{
		ProfileName:   profName,
		Username:      username,
		ManagementUrl: "https://user.changed.url.com:443",
	})

	require.NoError(t, err)
	require.NotNil(t, resp)
}

func TestSetConfig_MDMReject_NetworkBoolKeys(t *testing.T) {
	s, ctx, profName, username, _ := setupServerWithProfile(t)
	withMDMPolicy(t, s, mdm.NewPolicy(map[string]any{
		mdm.KeyDisableDNS:           true,
		mdm.KeyDisableIPv6:          true,
		mdm.KeyDisableFirewall:      true,
		mdm.KeyBlockLANAccess:       true,
		mdm.KeyDisableNotifications: true,
		mdm.KeyNetworkMonitor:       false,
	}))

	off, on := false, true
	_, err := s.SetConfig(ctx, &proto.SetConfigRequest{
		ProfileName:          profName,
		Username:             username,
		DisableDns:           &off,
		DisableIpv6:          &off,
		DisableFirewall:      &off,
		BlockLanAccess:       &off,
		DisableNotifications: &off,
		NetworkMonitor:       &on,
	})

	v := extractViolation(t, err)
	assert.ElementsMatch(t, []string{
		mdm.KeyDisableDNS, mdm.KeyDisableIPv6, mdm.KeyDisableFirewall,
		mdm.KeyBlockLANAccess, mdm.KeyDisableNotifications, mdm.KeyNetworkMonitor,
	}, v.GetFields(), "every divergent network key must be reported")
}

func TestLoginRequestMDMConflicts_NetworkBoolKeys(t *testing.T) {
	policy := mdm.NewPolicy(map[string]any{
		mdm.KeyDisableDNS:     true,
		mdm.KeyNetworkMonitor: false,
	})
	off, on := false, true

	assert.Empty(t, loginRequestMDMConflicts(&proto.LoginRequest{DisableDns: &on, NetworkMonitor: &off}, policy),
		"values equal to the enforced ones are an echo")
	assert.Equal(t, []string{mdm.KeyDisableDNS, mdm.KeyNetworkMonitor},
		loginRequestMDMConflicts(&proto.LoginRequest{DisableDns: &off, NetworkMonitor: &on}, policy),
		"divergent values must be reported")
}

func TestSetConfigRequestMDMConflicts_NetworkValueKeys(t *testing.T) {
	policy := mdm.NewPolicy(map[string]any{
		mdm.KeyInterfaceName:    "utun100",
		mdm.KeyMTU:              int64(1280),
		mdm.KeyDNSRouteInterval: "90s",
		mdm.KeyNATExternalIPs:   []string{"203.0.113.7"},
	})
	iface, mtu := "utun100", int64(1280)
	otherIface, otherMTU := "utun7", int64(1400)

	tests := []struct {
		name string
		msg  *proto.SetConfigRequest
		want []string
	}{
		{name: "unset", msg: &proto.SetConfigRequest{}, want: nil},
		{name: "echo", msg: &proto.SetConfigRequest{
			InterfaceName:    &iface,
			Mtu:              &mtu,
			DnsRouteInterval: durationpb.New(90 * time.Second),
			NatExternalIPs:   []string{"203.0.113.7"},
		}, want: nil},
		{name: "divergent", msg: &proto.SetConfigRequest{
			InterfaceName:    &otherIface,
			Mtu:              &otherMTU,
			DnsRouteInterval: durationpb.New(time.Minute),
			NatExternalIPs:   []string{"203.0.113.9"},
		}, want: []string{
			mdm.KeyInterfaceName, mdm.KeyMTU,
			mdm.KeyDNSRouteInterval, mdm.KeyNATExternalIPs,
		}},
		{name: "clear marker", msg: &proto.SetConfigRequest{
			CleanNATExternalIPs: true,
		}, want: []string{mdm.KeyNATExternalIPs}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, mdmManagedFieldConflicts(tc.msg, policy), "SetConfig conflicts")
			login := &proto.LoginRequest{
				InterfaceName:       tc.msg.InterfaceName,
				Mtu:                 tc.msg.Mtu,
				DnsRouteInterval:    tc.msg.DnsRouteInterval,
				NatExternalIPs:      tc.msg.NatExternalIPs,
				CleanNATExternalIPs: tc.msg.CleanNATExternalIPs,
			}
			assert.Equal(t, tc.want, loginRequestMDMConflicts(login, policy), "Login conflicts")
		})
	}
}

func TestSetConfig_MDMReject_SSHKeys(t *testing.T) {
	s, ctx, profName, username, _ := setupServerWithProfile(t)
	withMDMPolicy(t, s, mdm.NewPolicy(map[string]any{
		mdm.KeyEnableSSHRoot:                 false,
		mdm.KeyEnableSSHSFTP:                 false,
		mdm.KeyEnableSSHLocalPortForwarding:  false,
		mdm.KeyEnableSSHRemotePortForwarding: false,
		mdm.KeyDisableSSHAuth:                false,
		mdm.KeySSHJWTCacheTTL:                int64(0),
	}))

	on := true
	ttl := int32(60)
	_, err := s.SetConfig(ctx, &proto.SetConfigRequest{
		ProfileName:                   profName,
		Username:                      username,
		EnableSSHRoot:                 &on,
		EnableSSHSFTP:                 &on,
		EnableSSHLocalPortForwarding:  &on,
		EnableSSHRemotePortForwarding: &on,
		DisableSSHAuth:                &on,
		SshJWTCacheTTL:                &ttl,
	})

	v := extractViolation(t, err)
	assert.ElementsMatch(t, []string{
		mdm.KeyEnableSSHRoot, mdm.KeyEnableSSHSFTP, mdm.KeyEnableSSHLocalPortForwarding,
		mdm.KeyEnableSSHRemotePortForwarding, mdm.KeyDisableSSHAuth, mdm.KeySSHJWTCacheTTL,
	}, v.GetFields(), "every divergent SSH key must be reported")
}

func TestLoginRequestMDMConflicts_SSHKeys(t *testing.T) {
	policy := mdm.NewPolicy(map[string]any{
		mdm.KeyDisableSSHAuth: false,
		mdm.KeySSHJWTCacheTTL: int64(3600),
	})
	off, on := false, true
	same, other := int32(3600), int32(60)

	assert.Empty(t, loginRequestMDMConflicts(&proto.LoginRequest{DisableSSHAuth: &off, SshJWTCacheTTL: &same}, policy),
		"values equal to the enforced ones are an echo")
	assert.Equal(t, []string{mdm.KeyDisableSSHAuth, mdm.KeySSHJWTCacheTTL},
		loginRequestMDMConflicts(&proto.LoginRequest{DisableSSHAuth: &on, SshJWTCacheTTL: &other}, policy),
		"divergent values must be reported")
}

func TestSetConfig_MDMReject_ForceRelay(t *testing.T) {
	s, ctx, profName, username, _ := setupServerWithProfile(t)
	withMDMPolicy(t, s, mdm.NewPolicy(map[string]any{mdm.KeyForceRelay: true}))

	off := false
	_, err := s.SetConfig(ctx, &proto.SetConfigRequest{ProfileName: profName, Username: username, ForceRelay: &off})

	v := extractViolation(t, err)
	assert.Equal(t, []string{mdm.KeyForceRelay}, v.GetFields(), "a divergent force relay must be reported")
}

func TestLoginRequestMDMConflicts_ForceRelay(t *testing.T) {
	policy := mdm.NewPolicy(map[string]any{mdm.KeyForceRelay: true})
	off, on := false, true

	assert.Empty(t, loginRequestMDMConflicts(&proto.LoginRequest{ForceRelay: &on}, policy), "a value equal to the enforced one is an echo")
	assert.Equal(t, []string{mdm.KeyForceRelay}, loginRequestMDMConflicts(&proto.LoginRequest{ForceRelay: &off}, policy),
		"a divergent value must be reported")
}

func TestSetConfig_MDMReject_MLKEM(t *testing.T) {
	s, ctx, profName, username, _ := setupServerWithProfile(t)
	withMDMPolicy(t, s, mdm.NewPolicy(map[string]any{mdm.KeyMLKEMEnabled: true, mdm.KeyMLKEMStrict: true}))

	off := false
	_, err := s.SetConfig(ctx, &proto.SetConfigRequest{ProfileName: profName, Username: username, PqMlkemEnabled: &off, PqMlkemStrict: &off})

	v := extractViolation(t, err)
	assert.Equal(t, []string{mdm.KeyMLKEMEnabled, mdm.KeyMLKEMStrict}, v.GetFields(), "divergent ML-KEM settings must be reported")
}

func TestLoginRequestMDMConflicts_MLKEM(t *testing.T) {
	policy := mdm.NewPolicy(map[string]any{mdm.KeyMLKEMEnabled: true, mdm.KeyMLKEMStrict: false})
	off, on := false, true

	assert.Empty(t, loginRequestMDMConflicts(&proto.LoginRequest{PqMlkemEnabled: &on, PqMlkemStrict: &off}, policy),
		"values equal to the enforced ones are an echo")
	assert.Equal(t, []string{mdm.KeyMLKEMEnabled, mdm.KeyMLKEMStrict},
		loginRequestMDMConflicts(&proto.LoginRequest{PqMlkemEnabled: &off, PqMlkemStrict: &on}, policy),
		"divergent values must be reported")
}

// A settings write while a policy is active must persist only the user's own
// values: the enforced copy lives in memory, and a write that started from it
// would pin the policy in the profile after the policy goes away.
func TestSetConfig_MDMValuesNeverReachTheProfileFile(t *testing.T) {
	s, ctx, profName, username, cfgPath := setupServerWithProfile(t)
	managed := []string{"DisableDNS", "BlockLANAccess", "MTU", "ForceRelay", "NATExternalIPs", "EnableSSHRoot"}
	before := readProfileFile(t, cfgPath)
	withMDMPolicy(t, s, mdm.NewPolicy(map[string]any{
		mdm.KeyDisableDNS:     true,
		mdm.KeyBlockLANAccess: true,
		mdm.KeyMTU:            int64(1300),
		mdm.KeyForceRelay:     true,
		mdm.KeyNATExternalIPs: "203.0.113.7",
		mdm.KeyEnableSSHRoot:  true,
	}))

	rosenpass := true
	_, err := s.SetConfig(ctx, &proto.SetConfigRequest{ProfileName: profName, Username: username, RosenpassEnabled: &rosenpass})
	require.NoError(t, err, "a write of an unmanaged field must succeed")

	after := readProfileFile(t, cfgPath)
	require.Equal(t, true, after["RosenpassEnabled"], "precondition: the write reached the profile file")
	for _, field := range managed {
		assert.Equal(t, before[field], after[field], "%s must keep the user's value on disk", field)
	}
}
