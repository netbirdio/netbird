package networkmap_pgsql_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	networkmap_pgsql "github.com/netbirdio/netbird/management/internals/network_map_db/pgsql"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
)

// GetExitNodePeersQuery names columns of the tables AutoMigrate creates from the exit node
// models, and pgx maps them to fields by name. Run the real query against a migrated
// Postgres store holding exit nodes, so a renamed column or field fails here.
func TestGetExitNodePeers_ReadsMigratedSchema(t *testing.T) {
	ctx := context.Background()
	t.Setenv("NETBIRD_STORE_ENGINE", string(types.PostgresStoreEngine))

	testStore, cleanup, err := store.NewTestStoreFromSQL(ctx, "", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)

	pool := testStore.Conn().Pool(nil)
	require.NotNil(t, pool, "the Postgres test store should have a connection pool")
	pg := &networkmap_pgsql.PgStore{Pool: pool}

	for _, stmt := range []string{
		`insert into exit_nodes (id, account_id, public_id, name, description, enabled, auto_apply)
		values ('en-1', 'acc', 'en-1-public', 'office-exit', 'office', true, false)`,
		`insert into exit_nodes (id, account_id, public_id, name, description, enabled, auto_apply)
		values ('en-other', 'other-acc', 'en-other-public', 'other-exit', '', true, true)`,
		`insert into exit_node_peers (exit_node_id, peer_id, public_id, account_id, metric, enabled)
		values ('en-1', 'exit-b', 'exit-b-public', 'acc', 20, false)`,
		`insert into exit_node_peers (exit_node_id, peer_id, public_id, account_id, metric, enabled)
		values ('en-1', 'exit-a', 'exit-a-public', 'acc', 10, true)`,
		`insert into exit_node_peers (exit_node_id, peer_id, public_id, account_id, metric, enabled)
		values ('en-other', 'other-peer', 'other-peer-public', 'other-acc', 10, true)`,
	} {
		require.NoError(t, pg.Exec(ctx, stmt))
	}

	tx, err := pg.BeginTx(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.RollbackTx(ctx) })

	rows, err := tx.GetExitNodePeers(ctx, "acc")
	require.NoError(t, err, "every column GetExitNodePeersQuery selects must exist in the migrated schema")

	require.Len(t, rows, 2, "the query should return one row per peer of the account's exit nodes")
	for i, peer := range []struct {
		id, publicID string
		metric       int64
		enabled      bool
	}{{"exit-a", "exit-a-public", 10, true}, {"exit-b", "exit-b-public", 20, false}} {
		row := rows[i]
		assert.Equal(t, "en-1", row.ID, "the row should carry the exit node ID")
		assert.Equal(t, "en-1-public", row.PublicID.String, "the row should carry the exit node public ID")
		assert.Equal(t, "office-exit", row.Name.String, "the row should carry the exit node name")
		assert.Equal(t, "office", row.Description.String, "the row should carry the exit node description")
		assert.True(t, row.Enabled.Bool, "the row should carry whether the exit node is enabled")
		assert.False(t, row.AutoApply.Bool, "the row should carry whether the exit node is auto applied")
		assert.Equal(t, peer.id, row.PeerID.String, "the rows should be ordered by peer")
		assert.Equal(t, peer.publicID, row.PeerPublicID.String, "the row should carry the peer's public ID")
		assert.Equal(t, peer.metric, row.Metric.Int64, "the row should carry the peer metric")
		assert.Equal(t, peer.enabled, row.PeerEnabled.Bool, "the row should carry whether the peer is enabled")
	}
}
