package grpc

import (
	"context"
	"errors"
	"testing"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/server/mock_server"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/client/common"
	"github.com/netbirdio/netbird/shared/management/proto"
)

func TestApplySessionExtendFlowPolicy(t *testing.T) {
	tests := []struct {
		name               string
		flow               *proto.PKCEAuthorizationFlow
		sessionExtend      bool
		disablePromptLogin bool
		loginFlag          uint32
	}{
		{
			name: "extend replaces max_age=0 so login_hint is honoured",
			flow: &proto.PKCEAuthorizationFlow{
				ProviderConfig: &proto.ProviderConfig{
					DisablePromptLogin: false,
					LoginFlag:          uint32(common.LoginFlagMaxAge0),
				},
			},
			sessionExtend:      true,
			disablePromptLogin: false,
			loginFlag:          uint32(common.LoginFlagPromptLogin),
		},
		{
			name: "extend replaces the none flag so the extend is not silent",
			flow: &proto.PKCEAuthorizationFlow{
				ProviderConfig: &proto.ProviderConfig{
					DisablePromptLogin: false,
					LoginFlag:          uint32(common.LoginFlagNone),
				},
			},
			sessionExtend:      true,
			disablePromptLogin: false,
			loginFlag:          uint32(common.LoginFlagPromptLogin),
		},
		{
			name: "extend respects DisablePromptLogin",
			flow: &proto.PKCEAuthorizationFlow{
				ProviderConfig: &proto.ProviderConfig{
					DisablePromptLogin: true,
					LoginFlag:          uint32(common.LoginFlagMaxAge0),
				},
			},
			sessionExtend:      true,
			disablePromptLogin: true,
			loginFlag:          uint32(common.LoginFlagMaxAge0),
		},
		{
			name: "login keeps the configured flow untouched",
			flow: &proto.PKCEAuthorizationFlow{
				ProviderConfig: &proto.ProviderConfig{
					DisablePromptLogin: false,
					LoginFlag:          uint32(common.LoginFlagMaxAge0),
				},
			},
			sessionExtend:      false,
			disablePromptLogin: false,
			loginFlag:          uint32(common.LoginFlagMaxAge0),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			applySessionExtendFlowPolicy(tc.flow, tc.sessionExtend)
			cfg := tc.flow.GetProviderConfig()
			assert.Equal(t, tc.disablePromptLogin, cfg.GetDisablePromptLogin())
			assert.Equal(t, tc.loginFlag, cfg.GetLoginFlag())
		})
	}
}

// A provider config is not guaranteed to be present on the response; clearing
// the flag must not panic when the validator returned an empty flow.
func TestApplySessionExtendFlowPolicyWithoutProviderConfig(t *testing.T) {
	assert.NotPanics(t, func() {
		applySessionExtendFlowPolicy(&proto.PKCEAuthorizationFlow{}, true)
		applySessionExtendFlowPolicy(nil, true)
	})
}

// The extend policy forces prompt=login for clients that only know LoginFlag, but must
// keep SelectAccount so clients that honour it still show the account picker.
func TestApplySessionExtendFlowPolicyKeepsSelectAccount(t *testing.T) {
	flow := &proto.PKCEAuthorizationFlow{
		ProviderConfig: &proto.ProviderConfig{
			LoginFlag:     uint32(common.LoginFlagNone),
			SelectAccount: true,
		},
	}

	applySessionExtendFlowPolicy(flow, true)

	assert.True(t, flow.GetProviderConfig().GetSelectAccount(), "extend must keep SelectAccount")
	assert.Equal(t, uint32(common.LoginFlagPromptLogin), flow.GetProviderConfig().GetLoginFlag(),
		"extend must still force prompt=login as the fallback for older clients")
}

func TestApplyAccountLoginSettings(t *testing.T) {
	const (
		accountID      = "bf1c8084-ba50-4ce7-9439-34653001fc3b"
		registeredPeer = "6kjbmVq1hmucVzvBXo5OucY5OYv+jSsB1jUTLq291Do="
		unknownPeer    = "Mhf6MZCdo9ufw9QBUozJ9HrxDiSeyXc9F5Zaiax1iR0="
	)

	ctx := context.Background()
	testStore, cleanup, err := store.NewTestStoreFromSQL(ctx, "../../../server/testdata/store.sql", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)

	srv := &Server{accountManager: &mock_server.MockAccountManager{
		GetStoreFunc: func() store.Store { return testStore },
	}}

	setSelectAccount := func(t *testing.T, enabled bool) {
		t.Helper()
		settings, err := testStore.GetAccountSettings(ctx, store.LockingStrengthNone, accountID)
		require.NoError(t, err)
		settings.PeerLoginSelectAccountEnabled = enabled
		require.NoError(t, testStore.SaveAccountSettings(ctx, accountID, settings))
	}

	// Each flow starts with SelectAccount set to the opposite of the expected value so
	// that a value left untouched fails the test.
	tests := []struct {
		name       string
		enabled    bool
		newPeerEnv bool
		peerKey    string
		expected   bool
	}{
		{name: "registered peer of an account with the setting on", enabled: true, peerKey: registeredPeer, expected: true},
		{name: "registered peer of an account with the setting off", enabled: false, peerKey: registeredPeer, expected: false},
		{name: "registered peer ignores the new peer setting on", enabled: false, newPeerEnv: true, peerKey: registeredPeer, expected: false},
		{name: "registered peer ignores the new peer setting off", enabled: true, newPeerEnv: false, peerKey: registeredPeer, expected: true},
		{name: "unregistered peer with the new peer setting off", enabled: true, newPeerEnv: false, peerKey: unknownPeer, expected: false},
		{name: "unregistered peer with the new peer setting on", enabled: false, newPeerEnv: true, peerKey: unknownPeer, expected: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setSelectAccount(t, tc.enabled)
			srv.newPeerSelectAccount = tc.newPeerEnv
			flow := &proto.PKCEAuthorizationFlow{ProviderConfig: &proto.ProviderConfig{SelectAccount: !tc.expected}}

			srv.applyAccountLoginSettings(ctx, tc.peerKey, flow)

			assert.Equal(t, tc.expected, flow.GetProviderConfig().GetSelectAccount(), "SelectAccount on the flow")
		})
	}

	setSelectAccount(t, true)
	noConfig := &proto.PKCEAuthorizationFlow{}
	assert.NotPanics(t, func() {
		srv.applyAccountLoginSettings(ctx, registeredPeer, noConfig)
	}, "a flow without a provider config must not panic")
	assert.Nil(t, noConfig.GetProviderConfig(), "a flow without a provider config must be left alone")
}

// A peer that is not registered yet is the expected case and must stay quiet. A store
// failure for any peer is logged at warn, and the flow still goes out with the defaults
// so the peer can log in.
func TestApplyAccountLoginSettingsLookupFailures(t *testing.T) {
	const (
		registeredPeer = "6kjbmVq1hmucVzvBXo5OucY5OYv+jSsB1jUTLq291Do="
		unknownPeer    = "Mhf6MZCdo9ufw9QBUozJ9HrxDiSeyXc9F5Zaiax1iR0="
	)

	ctx := context.Background()
	testStore, cleanup, err := store.NewTestStoreFromSQL(ctx, "../../../server/testdata/store.sql", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)

	srv := &Server{accountManager: &mock_server.MockAccountManager{
		GetStoreFunc: func() store.Store { return testStore },
	}}

	warnings := func(hook *logtest.Hook) int {
		n := 0
		for _, e := range hook.AllEntries() {
			if e.Level == log.WarnLevel {
				n++
			}
		}
		return n
	}

	hook := logtest.NewGlobal()
	t.Cleanup(hook.Reset)

	flow := &proto.PKCEAuthorizationFlow{ProviderConfig: &proto.ProviderConfig{}}
	srv.applyAccountLoginSettings(ctx, unknownPeer, flow)
	assert.Equal(t, 0, warnings(hook), "an unregistered peer must not log a warning")
	assert.False(t, flow.GetProviderConfig().GetSelectAccount(), "an unregistered peer keeps the default")

	// The peer resolves to its account, but reading the account settings fails. The
	// new peer setting only applies to new peers, so a registered peer must not get it.
	settingsFailure := &Server{
		accountManager: &mock_server.MockAccountManager{
			GetStoreFunc: func() store.Store { return failingSettingsStore{Store: testStore} },
		},
		newPeerSelectAccount: true,
	}
	flow = &proto.PKCEAuthorizationFlow{ProviderConfig: &proto.ProviderConfig{}}
	settingsFailure.applyAccountLoginSettings(ctx, registeredPeer, flow)
	assert.Equal(t, 1, warnings(hook), "a settings lookup failure must be logged at warn")
	assert.Contains(t, hook.LastEntry().Message, "settings", "the warning must come from the settings lookup")
	hook.Reset()
	assert.False(t, flow.GetProviderConfig().GetSelectAccount(), "a settings lookup failure must not apply the new peer default")

	require.NoError(t, testStore.Close(ctx))
	hook.Reset()

	srv.newPeerSelectAccount = true
	flow = &proto.PKCEAuthorizationFlow{ProviderConfig: &proto.ProviderConfig{}}
	srv.applyAccountLoginSettings(ctx, unknownPeer, flow)
	assert.Equal(t, 1, warnings(hook), "a store failure must be logged at warn")
	assert.NotNil(t, flow.GetProviderConfig(), "the flow must still be returned to the peer")
	// The store cannot tell whether the peer is new, so the new peer default is not applied.
	assert.False(t, flow.GetProviderConfig().GetSelectAccount(), "a store failure must not apply the new peer default")
}

func TestNewPeerSelectAccountFromEnv(t *testing.T) {
	tests := []struct {
		name     string
		value    string
		expected bool
	}{
		{name: "unset", value: "", expected: false},
		{name: "true", value: "true", expected: true},
		{name: "one", value: "1", expected: true},
		{name: "false", value: "false", expected: false},
		{name: "unparseable value is off", value: "yes please", expected: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(envNewPeerLoginSelectAccount, tc.value)
			assert.Equal(t, tc.expected, newPeerSelectAccountFromEnv(), "default parsed from %q", tc.value)
		})
	}
}

// failingSettingsStore serves every call from the wrapped store except the account
// settings lookup, which fails.
type failingSettingsStore struct {
	store.Store
}

func (failingSettingsStore) GetAccountSettings(context.Context, store.LockingStrength, string) (*types.Settings, error) {
	return nil, errors.New("settings unavailable")
}
