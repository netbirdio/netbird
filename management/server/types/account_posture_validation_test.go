package types_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map/nmaptest"
	"github.com/netbirdio/netbird/management/server/posture"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
)

func TestPrecomputePostureValidation_MatchesDirectEvaluation(t *testing.T) {
	account, validatedPeers := scalableTestAccount(60, 5)

	account.PostureChecks = append(account.PostureChecks, &posture.Checks{
		ID: "posture-check-strict", Name: "Strict version",
		Checks: posture.ChecksDefinition{
			NBVersionCheck: &posture.NBVersionCheck{MinVersion: "0.50.0"},
		},
	})
	account.Policies[0].SourcePostureChecks = []string{"posture-check-ver", "posture-check-unknown"}
	account.Policies[1].SourcePostureChecks = []string{"posture-check-strict"}
	account.Policies[2].SourcePostureChecks = []string{"posture-check-ver"}
	account.Policies[2].Enabled = false

	nmData := nmaptest.StoreNetworkMapData(t, account)
	nmData.ValidatedPeers = validatedPeers

	type result struct {
		peers              map[string]struct{}
		postureFailedPeers map[string]map[string]struct{}
	}
	snapshot := func() map[string]result {
		results := make(map[string]result, len(account.Peers))
		for peerID := range account.Peers {
			components := nmData.GetPeerNetworkMapComponents(peerID, nmdata.CustomZone{})
			require.NotNil(t, components)
			peerSet := make(map[string]struct{}, len(components.Peers))
			for id := range components.Peers {
				peerSet[id] = struct{}{}
			}
			results[peerID] = result{peers: peerSet, postureFailedPeers: components.PostureFailedPeers}
		}
		return results
	}

	direct := snapshot()
	nmData.PrecomputePostureValidation()
	memoized := snapshot()

	require.Equal(t, len(direct), len(memoized))
	for peerID, want := range direct {
		got := memoized[peerID]
		assert.Equal(t, want.peers, got.peers, "visible peers changed for %s", peerID)
		assert.Equal(t, want.postureFailedPeers, got.postureFailedPeers, "posture failed peers changed for %s", peerID)
	}
}

func TestPrecomputePostureValidation_NoPostureChecks(t *testing.T) {
	account, validatedPeers := scalableTestAccount(10, 2)
	account.PostureChecks = nil

	nmData := nmaptest.StoreNetworkMapData(t, account)
	nmData.ValidatedPeers = validatedPeers
	nmData.PrecomputePostureValidation()

	components := nmData.GetPeerNetworkMapComponents("peer-0", nmdata.CustomZone{})
	require.NotNil(t, components)
	assert.NotEmpty(t, components.Peers)
}
