package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	gstatus "google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/mdm"
	"github.com/netbirdio/netbird/client/proto"
)

// networkPolicyServer builds a daemon with no engine running, so a request the
// network gates let through fails later with "not connected" instead.
func networkPolicyServer(flag bool, values map[string]any) *Server {
	cfg := &profilemanager.Config{}
	cfg.ApplyMDMPolicy(mdm.NewPolicy(values))
	return &Server{config: cfg, networksDisabled: flag}
}

func TestNetworkGates(t *testing.T) {
	type outcome int
	const (
		allowed outcome = iota
		hidden
		locked
	)

	tests := []struct {
		name      string
		flag      bool
		values    map[string]any
		list      outcome
		selection outcome
	}{
		{name: "no policy", list: allowed, selection: allowed},
		{name: "disableNetworks", values: map[string]any{mdm.KeyDisableNetworks: true}, list: hidden, selection: hidden},
		{name: "--disable-networks", flag: true, list: hidden, selection: hidden},
		{name: "lockNetworks", values: map[string]any{mdm.KeyLockNetworks: true}, list: allowed, selection: locked},
		{name: "lockNetworks false", values: map[string]any{mdm.KeyLockNetworks: false}, list: allowed, selection: allowed},
		{
			name:   "lockNetworks wins over disableNetworks",
			values: map[string]any{mdm.KeyDisableNetworks: true, mdm.KeyLockNetworks: true},
			list:   allowed, selection: locked,
		},
		{
			name:   "lockNetworks wins over --disable-networks",
			flag:   true,
			values: map[string]any{mdm.KeyLockNetworks: true},
			list:   allowed, selection: locked,
		},
		{
			// An unreadable value must not hand the selection back to the user.
			name:   "unreadable lockNetworks",
			values: map[string]any{mdm.KeyLockNetworks: "sometimes"},
			list:   allowed, selection: locked,
		},
	}

	check := func(t *testing.T, what string, want outcome, err error) {
		t.Helper()
		require.Error(t, err, "%s: a daemon with no engine never succeeds", what)
		switch want {
		case hidden:
			assert.Equal(t, codes.Unavailable, gstatus.Code(err), "%s must be refused as hidden", what)
		case locked:
			v := extractViolation(t, err)
			assert.Equal(t, []string{mdm.KeyLockNetworks}, v.GetFields(), "%s must name lockNetworks", what)
			assert.Contains(t, err.Error(), "managed by MDM", "%s: the UI maps this text to the MDM notice", what)
		default:
			assert.Contains(t, err.Error(), "not connected", "%s must pass the network gates", what)
		}
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := networkPolicyServer(tt.flag, tt.values)
			ctx := context.Background()

			_, err := s.ListNetworks(ctx, &proto.ListNetworksRequest{})
			check(t, "ListNetworks", tt.list, err)

			_, err = s.SelectNetworks(ctx, &proto.SelectNetworksRequest{NetworkIDs: []string{"net"}})
			check(t, "SelectNetworks", tt.selection, err)

			_, err = s.DeselectNetworks(ctx, &proto.SelectNetworksRequest{All: true})
			check(t, "DeselectNetworks", tt.selection, err)
		})
	}
}

func TestGetFeatures_LockNetworks(t *testing.T) {
	tests := []struct {
		name        string
		values      map[string]any
		wantDisable bool
		wantLock    bool
	}{
		{name: "no policy"},
		{name: "lockNetworks", values: map[string]any{mdm.KeyLockNetworks: true}, wantLock: true},
		{
			name:        "both keys report their own value",
			values:      map[string]any{mdm.KeyDisableNetworks: true, mdm.KeyLockNetworks: true},
			wantDisable: true, wantLock: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := networkPolicyServer(false, tt.values).GetFeatures(context.Background(), &proto.GetFeaturesRequest{})
			require.NoError(t, err)
			assert.Equal(t, tt.wantDisable, resp.GetDisableNetworks(), "disable_networks")
			assert.Equal(t, tt.wantLock, resp.GetLockNetworks(), "lock_networks")
		})
	}
}

func TestNetworkSelectionLockedFor(t *testing.T) {
	tests := []struct {
		name   string
		flag   bool
		values map[string]any
		want   bool
	}{
		{name: "no policy", want: false},
		{name: "disableNetworks", values: map[string]any{mdm.KeyDisableNetworks: true}, want: true},
		{name: "--disable-networks", flag: true, want: true},
		{name: "lockNetworks", values: map[string]any{mdm.KeyLockNetworks: true}, want: true},
		{name: "policy re-enables over the flag", flag: true, values: map[string]any{mdm.KeyDisableNetworks: false}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := networkPolicyServer(tt.flag, tt.values)
			assert.Equal(t, tt.want, s.networkSelectionLockedFor(s.config), "the engine must drop and freeze the selection exactly when the user cannot change it")
		})
	}
}

func TestNetworkSelectionLockedByPolicy(t *testing.T) {
	tests := []struct {
		name   string
		values map[string]any
		want   bool
	}{
		{name: "no policy", want: false},
		{name: "disableNetworks", values: map[string]any{mdm.KeyDisableNetworks: true}, want: true},
		{name: "disableNetworks false", values: map[string]any{mdm.KeyDisableNetworks: false}, want: false},
		{name: "lockNetworks", values: map[string]any{mdm.KeyLockNetworks: true}, want: true},
		{name: "lockNetworks unreadable", values: map[string]any{mdm.KeyLockNetworks: "sometimes"}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &profilemanager.Config{}
			cfg.ApplyMDMPolicy(mdm.NewPolicy(tt.values))
			assert.Equal(t, tt.want, NetworkSelectionLockedByPolicy(cfg), "a foreground run must drop and freeze the selection exactly when the policy locks it")
		})
	}
}
