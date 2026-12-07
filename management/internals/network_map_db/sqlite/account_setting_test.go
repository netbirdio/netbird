package networkmap_sqlite_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	networkmap_sqlite "github.com/netbirdio/netbird/management/internals/network_map_db/sqlite"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
)

func TestGetAccountSettings_ReadsPQMLKEMSettings(t *testing.T) {
	const accountID = "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	ctx := context.Background()
	dir := t.TempDir()
	t.Setenv("NETBIRD_STORE_ENGINE", string(types.SqliteStoreEngine))

	s, cleanup, err := store.NewTestStoreFromSQL(ctx, "../../../server/testdata/store.sql", dir)
	require.NoError(t, err)
	t.Cleanup(cleanup)

	settings, err := s.GetAccountSettings(ctx, store.LockingStrengthNone, accountID)
	require.NoError(t, err)
	settings.PQMLKEMMode = types.PQMLKEMModeStrict
	settings.PQMLKEMGroups = []string{"pq-group-1", "pq-group-2"}
	require.NoError(t, s.SaveAccountSettings(ctx, accountID, settings))

	conn, err := networkmap_sqlite.NewSqliteStore("store.db", dir)
	require.NoError(t, err)

	info, err := conn.UsingConn().GetAccountSettings(ctx, accountID)
	require.NoError(t, err)
	assert.Equal(t, string(types.PQMLKEMModeStrict), info.PQMLKEMMode)
	assert.Equal(t, []string{"pq-group-1", "pq-group-2"}, info.PQMLKEMGroups, "ML-KEM groups must be read")
}
