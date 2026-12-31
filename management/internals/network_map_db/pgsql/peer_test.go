package networkmap_pgsql_test

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	networkmap_pgsql "github.com/netbirdio/netbird/management/internals/network_map_db/pgsql"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
)

// GetPeers derives SecurityKeyProvenAt from the latest unexpired proof of an approved key of
// the peer's user in the same account, and pgx maps them to fields by name. Run it
// against a migrated store so a renamed column, or a proof that must not count, fails here.
func TestGetPeers_SecurityKeyProvenAt(t *testing.T) {
	ctx := context.Background()
	t.Setenv("NETBIRD_STORE_ENGINE", string(types.PostgresStoreEngine))
	const accountID = "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	older := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second)
	newer := older.Add(5 * time.Minute)

	testStore, cleanup, err := store.NewTestStoreFromSQL(ctx, "../../../server/testdata/extended-store.sql", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)

	for i, peer := range []struct{ id, userID string }{
		{"sk-registered", "user-1"}, {"sk-unregistered", "user-1"}, {"sk-other-user", "user-2"},
		{"sk-expired", "user-1"}, {"sk-userless", ""}, {"sk-pending", "user-1"},
	} {
		require.NoError(t, testStore.AddPeerToAccount(ctx, &nbpeer.Peer{
			ID:        peer.id,
			AccountID: accountID,
			UserID:    peer.userID,
			Key:       "key-" + peer.id,
			DNSLabel:  peer.id,
			IP:        netip.AddrFrom4([4]byte{10, 9, 3, byte(i + 1)}),
			IPv6:      netip.MustParseAddr(fmt.Sprintf("fd00::9:3:%d", i+1)),
			Status:    &nbpeer.PeerStatus{},
		}))
	}

	pool := testStore.Conn().Pool(nil)
	require.NotNil(t, pool, "the Postgres test store should have a connection pool")
	conn := &networkmap_pgsql.PgStore{Pool: pool}

	for i, key := range []struct {
		accountID, userID string
		approved          bool
	}{
		{accountID, "user-1", true}, {accountID, "user-1", true}, {"other-account", "user-1", true}, {accountID, "user-1", false},
	} {
		require.NoError(t, conn.Exec(ctx, `insert into user_security_keys (id, account_id, user_id, credential_id, approved, name, created_by, created_at)
			values ($1, $2, $3, $4, $5, '', '', $6)`, fmt.Sprintf("key-%d", i), key.accountID, key.userID, fmt.Appendf(nil, "cred-%d", i), key.approved, older))
	}

	for _, proof := range []struct {
		peerID   string
		keyID    string
		provenAt time.Time
		expired  bool
	}{
		{"sk-registered", "key-0", older, false}, {"sk-registered", "key-1", newer, false},
		{"sk-unregistered", "key-unknown", newer, false}, {"sk-unregistered", "key-2", newer, false},
		{"sk-other-user", "key-0", newer, false},
		{"sk-expired", "key-0", newer, true},
		{"sk-userless", "key-0", newer, false},
		{"sk-pending", "key-3", newer, false},
	} {
		require.NoError(t, conn.Exec(ctx, `insert into peer_security_key_proofs (peer_id, key_id, account_id, proven_at, expired)
			values ($1, $2, $3, $4, $5)`, proof.peerID, proof.keyID, accountID, proof.provenAt, proof.expired))
	}

	tx, err := conn.BeginTx(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.RollbackTx(ctx) })

	peers, _, err := tx.GetPeers(ctx, accountID)
	require.NoError(t, err)

	provenAt := make(map[string]*time.Time, len(peers))
	for _, peer := range peers {
		provenAt[peer.ID] = peer.SecurityKeyProvenAt
	}
	require.NotNil(t, provenAt["sk-registered"], "the latest proof of an approved key counts")
	assert.WithinDuration(t, newer, *provenAt["sk-registered"], time.Second)
	assert.Nil(t, provenAt["sk-unregistered"], "a key not registered to the user in this account does not count")
	assert.Nil(t, provenAt["sk-other-user"], "a key registered to another user does not count")
	assert.Nil(t, provenAt["sk-expired"], "an expired proof does not count")
	assert.Nil(t, provenAt["sk-userless"], "a peer without a user has no proof")
	assert.Nil(t, provenAt["sk-pending"], "a key pending approval does not count")
}
