package store

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/exitnodes"
)

func TestSqlStore_GetExitNodeRoutingPeers(t *testing.T) {
	runTestForAllEngines(t, "../testdata/extended-store.sql", func(t *testing.T, store Store) {
		ctx := context.Background()
		gormDB := store.(*SqlStore).db

		const accountID = "account"
		require.NoError(t, gormDB.Exec("INSERT INTO accounts (id) VALUES (?), (?)", accountID, "other-account").Error)

		for _, node := range []*exitnodes.ExitNode{
			{ID: "en-office", AccountID: accountID, Name: "Office", Enabled: true, Peers: []exitnodes.Peer{
				{PeerID: "peer-b", Metric: 100, Enabled: true},
				{PeerID: "peer-a", Metric: 100, Enabled: true},
				{PeerID: "peer-c", Metric: 100, Enabled: false},
			}},
			{ID: "en-disabled", AccountID: accountID, Name: "Disabled", Enabled: false, Peers: []exitnodes.Peer{
				{PeerID: "peer-d", Metric: 100, Enabled: true},
			}},
			{ID: "en-idle", AccountID: accountID, Name: "Idle", Enabled: true, Peers: []exitnodes.Peer{
				{PeerID: "peer-e", Metric: 100, Enabled: false},
			}},
			{ID: "en-other", AccountID: "other-account", Name: "Other", Enabled: true, Peers: []exitnodes.Peer{
				{PeerID: "peer-f", Metric: 100, Enabled: true},
			}},
		} {
			node.BindPeers()
			require.NoError(t, gormDB.Create(node).Error)
		}

		peers, err := store.GetExitNodeRoutingPeers(ctx, LockingStrengthNone, accountID)
		require.NoError(t, err)

		assert.Equal(t, map[string][]string{"en-office": {"peer-a", "peer-b"}}, peers,
			"only the enabled peers of the account's enabled exit nodes should route")
	})
}
