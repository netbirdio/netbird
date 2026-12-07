package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/exitnodes"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/status"
)

func TestSavePolicy_ExitNodeRuleMustBeTheOnlyRule(t *testing.T) {
	manager, _, account, peer1, _, _ := setupNetworkMapTest(t)
	ctx := context.Background()
	require.NoError(t, manager.CreateGroup(ctx, account.Id, userID, &types.Group{ID: "groupA", Name: "GroupA", Peers: []string{peer1.ID}}))

	exitNodeRule := func() *types.PolicyRule {
		return &types.PolicyRule{
			Name:                "exit",
			Enabled:             true,
			Action:              types.PolicyTrafficActionAccept,
			Protocol:            types.PolicyRuleProtocolALL,
			Sources:             []string{"groupA"},
			DestinationResource: types.Resource{ID: "en-1", Type: exitnodes.PolicyResourceType},
		}
	}
	peerRule := func() *types.PolicyRule {
		return &types.PolicyRule{
			Name:          "peers",
			Enabled:       true,
			Action:        types.PolicyTrafficActionAccept,
			Protocol:      types.PolicyRuleProtocolALL,
			Bidirectional: true,
			Sources:       []string{"groupA"},
			Destinations:  []string{"groupA"},
		}
	}

	// Deleting an exit node deletes the policies targeting it, and the network map grants
	// a policy's exit route to all of its sources. Both hold only while the exit node rule
	// is the policy's only rule.
	_, err := manager.SavePolicy(ctx, account.Id, userID, &types.Policy{
		Name:    "mixed",
		Enabled: true,
		Rules:   []*types.PolicyRule{exitNodeRule(), peerRule()},
	}, true)
	require.Error(t, err)
	assertStatusType(t, err, status.InvalidArgument)

	policy, err := manager.SavePolicy(ctx, account.Id, userID, &types.Policy{
		Name:    "exit only",
		Enabled: true,
		Rules:   []*types.PolicyRule{exitNodeRule()},
	}, true)
	require.NoError(t, err, "a policy whose only rule targets the exit node should be saved")

	policy.Rules = append(policy.Rules, peerRule())
	_, err = manager.SavePolicy(ctx, account.Id, userID, policy, false)
	require.Error(t, err)
	assertStatusType(t, err, status.InvalidArgument)
}

func assertStatusType(t *testing.T, err error, want status.Type) {
	t.Helper()
	sErr, ok := status.FromError(err)
	require.True(t, ok, "the error should be a status error: %v", err)
	assert.Equal(t, want, sErr.Type(), "unexpected error type: %v", err)
}
