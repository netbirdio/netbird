package manager

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/securitykeys"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/management/internals/shared/db/dbtest"
	"github.com/netbirdio/netbird/shared/management/status"
)

func newTestRepository(t *testing.T) (securitykeys.Repository, *db.Conn) {
	conn := dbtest.NewConn(t, &securitykeys.UserSecurityKey{}, &securitykeys.PeerProof{})
	return NewRepository(conn), conn
}

func newKey(id, accountID, userID, credentialID string) *securitykeys.UserSecurityKey {
	return &securitykeys.UserSecurityKey{ID: id, AccountID: accountID, UserID: userID, CredentialID: []byte(credentialID), PublicKey: []byte{0x00, 0xff}, RPID: "app.example.com", AAGUID: []byte{0x01}, Name: id, CreatedBy: userID, CreatedAt: time.Now().UTC()}
}

func proofTimes(proofs []*securitykeys.PeerProof) map[string]time.Time {
	out := make(map[string]time.Time, len(proofs))
	for _, p := range proofs {
		out[p.KeyID] = p.ProvenAt
	}
	return out
}

func TestSqlRepository_Keys(t *testing.T) {
	repo, _ := newTestRepository(t)
	ctx := context.Background()

	require.NoError(t, repo.CreateKey(ctx, newKey("k1", "acc", "alice", "cred-1")))
	require.NoError(t, repo.CreateKey(ctx, newKey("k2", "acc", "bob", "cred-2")))
	require.NoError(t, repo.CreateKey(ctx, newKey("k3", "other", "carol", "cred-1")), "the same credential may be registered in another account")
	err := repo.CreateKey(ctx, newKey("k4", "acc", "bob", "cred-1"))
	s, ok := status.FromError(err)
	require.True(t, ok, "a credential belongs to one user per account")
	assert.Equal(t, status.AlreadyExists, s.Type())

	keys, err := repo.ListKeysByUser(ctx, db.LockingStrengthNone, "acc", "alice")
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, "k1", keys[0].ID)
	assert.Equal(t, []byte{0x00, 0xff}, keys[0].PublicKey)
	assert.False(t, keys[0].Approved)

	require.NoError(t, repo.ApproveKey(ctx, "other", "k1", "mallory"))
	require.NoError(t, repo.ApproveKey(ctx, "acc", "k2", "admin"))
	keys, err = repo.ListKeysByAccount(ctx, db.LockingStrengthNone, "acc")
	require.NoError(t, err)
	require.Len(t, keys, 2)
	for _, key := range keys {
		assert.Equal(t, key.ID == "k2", key.Approved, "approval is scoped to the account and key: %s", key.ID)
	}

	key, err := repo.GetKeyByCredentialID(ctx, db.LockingStrengthNone, "acc", []byte("cred-2"))
	require.NoError(t, err)
	assert.Equal(t, "bob", key.UserID)
	assert.Equal(t, "admin", key.ApprovedBy)
	_, err = repo.GetKeyByCredentialID(ctx, db.LockingStrengthNone, "acc", []byte("cred-3"))
	s, ok = status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.NotFound, s.Type())

	err = repo.DeleteKey(ctx, "acc", "alice", "k2")
	s, ok = status.FromError(err)
	require.True(t, ok, "a key of another user must not be deleted")
	assert.Equal(t, status.NotFound, s.Type())

	require.NoError(t, repo.DeleteKey(ctx, "acc", "bob", "k2"))
	keys, err = repo.ListKeysByAccount(ctx, db.LockingStrengthNone, "acc")
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, "k1", keys[0].ID)
}

func TestSqlRepository_UpsertProofsKeepsLatestAndClearsExpired(t *testing.T) {
	repo, _ := newTestRepository(t)
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	require.NoError(t, repo.UpsertProofs(ctx, []*securitykeys.PeerProof{
		{PeerID: "p1", KeyID: "k1", AccountID: "acc", ProvenAt: t0},
		{PeerID: "p1", KeyID: "k2", AccountID: "acc", ProvenAt: t0},
	}))
	claimed, err := repo.ClaimStaleProof(ctx, &securitykeys.PeerProof{PeerID: "p1", KeyID: "k2", ProvenAt: t0})
	require.NoError(t, err)
	require.True(t, claimed)

	require.NoError(t, repo.UpsertProofs(ctx, []*securitykeys.PeerProof{
		{PeerID: "p1", KeyID: "k1", AccountID: "acc", ProvenAt: t0.Add(-time.Minute)},
		{PeerID: "p1", KeyID: "k2", AccountID: "acc", ProvenAt: t0.Add(time.Minute)},
	}))

	proofs, err := repo.ListProofsByPeers(ctx, db.LockingStrengthNone, []string{"p1"})
	require.NoError(t, err)
	require.Len(t, proofs, 2)
	for _, p := range proofs {
		assert.False(t, p.Expired, "a new proof clears the expired flag of key %s", p.KeyID)
	}
	times := proofTimes(proofs)
	assert.True(t, times["k1"].Equal(t0), "an older proof must not move proven_at back")
	assert.True(t, times["k2"].Equal(t0.Add(time.Minute)), "a newer proof moves proven_at forward")
}

func TestSqlRepository_DeletePeerProofsExcept(t *testing.T) {
	repo, _ := newTestRepository(t)
	ctx := context.Background()
	now := time.Now().UTC()
	require.NoError(t, repo.UpsertProofs(ctx, []*securitykeys.PeerProof{
		{PeerID: "p1", KeyID: "k1", AccountID: "acc", ProvenAt: now},
		{PeerID: "p1", KeyID: "k2", AccountID: "acc", ProvenAt: now},
		{PeerID: "p2", KeyID: "k1", AccountID: "acc", ProvenAt: now},
	}))

	require.NoError(t, repo.DeletePeerProofsExcept(ctx, "p1", []string{"k2"}))
	proofs, err := repo.ListProofsByPeers(ctx, db.LockingStrengthNone, []string{"p1", "p2"})
	require.NoError(t, err)
	require.Len(t, proofs, 2)

	require.NoError(t, repo.DeletePeerProofsExcept(ctx, "p1", nil))
	proofs, err = repo.ListProofsByPeers(ctx, db.LockingStrengthNone, []string{"p1", "p2"})
	require.NoError(t, err)
	require.Len(t, proofs, 1, "an empty set deletes every proof of the peer only")
	assert.Equal(t, "p2", proofs[0].PeerID)
}

func TestSqlRepository_StaleProofsAreClaimedOnce(t *testing.T) {
	repo, _ := newTestRepository(t)
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	require.NoError(t, repo.UpsertProofs(ctx, []*securitykeys.PeerProof{
		{PeerID: "old", KeyID: "k1", AccountID: "acc", ProvenAt: now.Add(-time.Hour)},
		{PeerID: "fresh", KeyID: "k1", AccountID: "acc", ProvenAt: now},
	}))

	stale, err := repo.ListStaleProofs(ctx, db.LockingStrengthNone, now.Add(-30*time.Minute), 10)
	require.NoError(t, err)
	require.Len(t, stale, 1)
	assert.Equal(t, "old", stale[0].PeerID)

	claimed, err := repo.ClaimStaleProof(ctx, stale[0])
	require.NoError(t, err)
	assert.True(t, claimed)
	claimed, err = repo.ClaimStaleProof(ctx, stale[0])
	require.NoError(t, err)
	assert.False(t, claimed, "a proof is claimed by one instance only")

	stale, err = repo.ListStaleProofs(ctx, db.LockingStrengthNone, now.Add(-30*time.Minute), 10)
	require.NoError(t, err)
	assert.Empty(t, stale)

	refreshed := &securitykeys.PeerProof{PeerID: "fresh", KeyID: "k1", ProvenAt: now.Add(-time.Hour)}
	claimed, err = repo.ClaimStaleProof(ctx, refreshed)
	require.NoError(t, err)
	assert.False(t, claimed, "a proof refreshed since it was listed is not claimed")
}

func TestSqlRepository_RunInTxRollsBack(t *testing.T) {
	repo, conn := newTestRepository(t)
	ctx := context.Background()
	errAbort := errors.New("abort")

	err := conn.RunInTx(ctx, func(tx *db.Tx) error {
		if err := repo.WithTx(tx).CreateKey(ctx, newKey("k1", "acc", "alice", "cred-1")); err != nil {
			return err
		}
		return errAbort
	})
	require.ErrorIs(t, err, errAbort)

	keys, err := repo.ListKeysByAccount(ctx, db.LockingStrengthNone, "acc")
	require.NoError(t, err)
	assert.Empty(t, keys)
}

func TestSqlRepository_KeyProofsAndSignCount(t *testing.T) {
	repo, _ := newTestRepository(t)
	ctx := context.Background()
	now := time.Now().UTC()
	require.NoError(t, repo.CreateKey(ctx, newKey("k1", "acc", "alice", "cred-1")))
	require.NoError(t, repo.UpsertProofs(ctx, []*securitykeys.PeerProof{
		{PeerID: "p1", KeyID: "k1", AccountID: "acc", ProvenAt: now},
		{PeerID: "p2", KeyID: "k1", AccountID: "acc", ProvenAt: now},
		{PeerID: "p2", KeyID: "k2", AccountID: "acc", ProvenAt: now},
		{PeerID: "p3", KeyID: "k1", AccountID: "other", ProvenAt: now},
	}))

	require.NoError(t, repo.UpdateSignCount(ctx, "other", "k1", 9))
	require.NoError(t, repo.UpdateSignCount(ctx, "acc", "k1", 3))
	key, err := repo.GetKeyByCredentialID(ctx, db.LockingStrengthNone, "acc", []byte("cred-1"))
	require.NoError(t, err)
	assert.Equal(t, int64(3), key.SignCount)

	proofs, err := repo.ListProofsByKeys(ctx, db.LockingStrengthNone, "acc", []string{"k1"})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"p1", "p2"}, proofPeerIDs(proofs))

	require.NoError(t, repo.DeleteKeyProofsExceptPeer(ctx, "acc", []string{"k1"}, "p1"))
	proofs, err = repo.ListProofsByPeers(ctx, db.LockingStrengthNone, []string{"p1", "p2", "p3"})
	require.NoError(t, err)
	var left []string
	for _, p := range proofs {
		left = append(left, p.PeerID+"/"+p.KeyID)
	}
	assert.ElementsMatch(t, []string{"p1/k1", "p2/k2", "p3/k1"}, left)

	require.NoError(t, repo.DeleteProofsByKey(ctx, "acc", "k1"))
	proofs, err = repo.ListProofsByPeers(ctx, db.LockingStrengthNone, []string{"p1", "p2", "p3"})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"p2", "p3"}, proofPeerIDs(proofs), "only the key's proofs in the account are deleted")
}
