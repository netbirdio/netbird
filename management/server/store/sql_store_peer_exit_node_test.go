package store

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/exitnodes"
)

func TestSqlStore_GetPeerExitNodeID(t *testing.T) {
	runTestForAllEngines(t, "../testdata/extended-store.sql", func(t *testing.T, store Store) {
		ctx := context.Background()
		gormDB := store.(*SqlStore).db

		const accountID = "account"
		require.NoError(t, gormDB.Exec("INSERT INTO accounts (id) VALUES (?), (?)", accountID, "other-account").Error)
		for _, node := range []*exitnodes.ExitNode{
			{ID: "en-office", AccountID: accountID, Name: "Office", Enabled: true, Peers: []exitnodes.Peer{
				{PeerID: "peer-a", Metric: 100, Enabled: true},
				{PeerID: "peer-disabled", Metric: 100, Enabled: false},
			}},
			{ID: "en-other", AccountID: "other-account", Name: "Other", Enabled: true, Peers: []exitnodes.Peer{
				{PeerID: "peer-b", Metric: 100, Enabled: true},
			}},
		} {
			node.BindPeers()
			require.NoError(t, gormDB.Create(node).Error)
		}

		for _, tc := range []struct {
			peerID, want, msg string
		}{
			{"peer-a", "en-office", "a peer routing for an exit node should return it"},
			{"peer-disabled", "en-office", "a disabled exit node peer is still part of the exit node"},
			{"peer-b", "", "a peer of another account's exit node should not match"},
			{"peer-none", "", "a peer routing for no exit node should return an empty ID"},
		} {
			got, err := store.GetPeerExitNodeID(ctx, LockingStrengthNone, accountID, tc.peerID)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got, tc.msg)
		}
	})
}
