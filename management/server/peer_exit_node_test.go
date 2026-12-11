package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/exitnodes"
	exitnodesmanager "github.com/netbirdio/netbird/management/internals/modules/exitnodes/manager"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/shared/management/status"
)

func TestDeletePeer_RefusedWhileRoutingForExitNode(t *testing.T) {
	manager, _, account, peer1, peer2, _ := setupNetworkMapTest(t)
	ctx := context.Background()

	cs, ok := manager.Store.(interface{ Conn() *db.Conn })
	require.True(t, ok, "the test store must expose its connection")
	node := &exitnodes.ExitNode{
		ID:        "en-1",
		AccountID: account.Id,
		Name:      "office exit",
		Enabled:   true,
		Peers:     []exitnodes.Peer{{PeerID: peer1.ID, Metric: 100, Enabled: true}},
	}
	node.BindPeers()
	repo := exitnodesmanager.NewRepository(cs.Conn())
	require.NoError(t, cs.Conn().RunInTx(ctx, func(tx *db.Tx) error {
		return repo.WithTx(tx).Create(ctx, node)
	}))

	// Like a network router's peer, a peer routing for an exit node must first be taken
	// out of it, so the exit node never lists a peer that no longer exists.
	err := manager.DeletePeer(ctx, account.Id, peer1.ID, userID)
	require.Error(t, err)
	sErr, ok := status.FromError(err)
	require.True(t, ok, "the error should be a status error: %v", err)
	assert.Equal(t, status.PreconditionFailed, sErr.Type(), "unexpected error: %v", err)
	_, err = manager.Store.GetPeerByID(ctx, store.LockingStrengthNone, account.Id, peer1.ID)
	assert.NoError(t, err, "a refused delete should keep the peer")

	assert.NoError(t, manager.DeletePeer(ctx, account.Id, peer2.ID, userID),
		"a peer that routes for no exit node should be deleted")
}
