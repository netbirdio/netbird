package networkmapdb

import (
	"context"
	"database/sql"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/management/networkmap"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
)

func exitNodePeerRow(exitNodeID, peerID string, metric int64, peerEnabled bool) ExitNodePeer {
	return ExitNodePeer{
		ID:           exitNodeID,
		PublicID:     sql.NullString{String: exitNodeID + "-public", Valid: true},
		Name:         sql.NullString{String: exitNodeID + "-name", Valid: true},
		Description:  sql.NullString{String: exitNodeID + "-description", Valid: true},
		Enabled:      sql.NullBool{Bool: true, Valid: true},
		AutoApply:    sql.NullBool{Bool: true, Valid: true},
		PeerID:       sql.NullString{String: peerID, Valid: true},
		PeerPublicID: sql.NullString{String: peerID + "-public", Valid: true},
		Metric:       sql.NullInt64{Int64: metric, Valid: true},
		PeerEnabled:  sql.NullBool{Bool: peerEnabled, Valid: true},
	}
}

// readExitNodeData reads network map data from a store holding the exit node peers and
// one policy whose destination is exit node en-1.
func readExitNodeData(t *testing.T, rows ...ExitNodePeer) *networkmap.NetworkMapData {
	t.Helper()
	store := &fakeNmdataStore{
		policies:          []nmdata.Policy{{ID: "policy-exit", Enabled: true}},
		policyResourceIdx: map[string]map[string]any{"policy-exit": {"en-1": struct{}{}}},
		exitNodePeers:     rows,
	}
	s := &NetworkMapDBStoreImpl{Store: store}

	data, err := s.readNetworkMapData(context.Background(), "account")
	require.NoError(t, err)
	return data
}

func TestReadNetworkMapData_ExitNodeAsNetworkResource(t *testing.T) {
	got := readExitNodeData(t,
		exitNodePeerRow("en-1", "exit-a", 10, true),
		exitNodePeerRow("en-1", "exit-b", 20, true),
		exitNodePeerRow("en-1", "exit-c", 30, false),
	)

	require.Len(t, got.NetworkResources, 1, "the exit node should be sent as one network resource")
	assert.Equal(t, nmdata.NetworkResource{
		ID:          "en-1",
		NetworkID:   "en-1",
		AccountID:   "account",
		PublicID:    "en-1-public",
		Name:        "en-1-name",
		Description: "en-1-description",
		Type:        "subnet",
		Prefix:      netip.MustParsePrefix("0.0.0.0/0"),
		Enabled:     true,
	}, *got.NetworkResources[0], "the exit node should be a 0.0.0.0/0 subnet resource named after it")

	assert.Equal(t, map[string]*nmdata.NetworkRouter{
		"exit-a": {PublicID: "exit-a-public", Masquerade: true, Metric: 10, Enabled: true},
		"exit-b": {PublicID: "exit-b-public", Masquerade: true, Metric: 20, Enabled: true},
	}, got.Routers["en-1"], "the enabled exit node peers should route it, masquerading")

	assert.Equal(t, "en-1-public", got.NetworkXIDToPublicID["en-1"], "the exit node network should carry its public ID")

	require.Len(t, got.ResourcePolicies["en-1"], 1, "the policy targeting the exit node should apply to its resource")
	assert.Equal(t, "policy-exit", got.ResourcePolicies["en-1"][0].ID, "the resource should carry the policy that targets it")
}

func TestReadNetworkMapData_ExitNodeAutoApplyOff(t *testing.T) {
	row := exitNodePeerRow("en-1", "exit-a", 10, true)
	row.AutoApply = sql.NullBool{Bool: false, Valid: true}

	got := readExitNodeData(t, row)

	require.Len(t, got.NetworkResources, 1, "an exit node that is not auto applied should still be sent")
	assert.True(t, got.NetworkResources[0].SkipAutoApply, "the resource should tell the client not to apply it")
}

func TestReadNetworkMapData_ExitNodeRoutingNothingIsLeftOut(t *testing.T) {
	disabled := exitNodePeerRow("en-1", "exit-a", 10, true)
	disabled.Enabled = sql.NullBool{Bool: false, Valid: true}

	tests := map[string][]ExitNodePeer{
		"disabled exit node":   {disabled},
		"no enabled peer":      {exitNodePeerRow("en-1", "exit-a", 10, false)},
		"account without them": nil,
	}
	for name, rows := range tests {
		t.Run(name, func(t *testing.T) {
			got := readExitNodeData(t, rows...)

			assert.Empty(t, got.NetworkResources, "an exit node that routes nothing should not be sent")
			assert.NotContains(t, got.Routers, "en-1", "an exit node that routes nothing should have no routers")
			assert.NotContains(t, got.NetworkXIDToPublicID, "en-1", "an exit node that routes nothing should have no network")
			assert.NotContains(t, got.ResourcePolicies, "en-1", "a policy should not apply to an exit node that is left out")
		})
	}
}
