package manager

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	"github.com/netbirdio/netbird/management/internals/modules/securitykeys"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/management/internals/shared/db/dbtest"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/activity"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/securitykey"
	"github.com/netbirdio/netbird/shared/management/securitykey/keyproof"
	"github.com/netbirdio/netbird/shared/management/status"
)

const (
	testAccountID = "account-1"
	testUserID    = "user-1"
	testPeerID    = "peer-1"
)

type fakeVerifier struct {
	credential *securitykey.Credential
	err        error
}

func (v *fakeVerifier) RegistrationChallenge(accountID, userID, rpID string, _ time.Time) []byte {
	return []byte(accountID + "/" + userID + "/" + rpID)
}

func (v *fakeVerifier) VerifyRegistration(securitykey.Registration, string, string, time.Time) (*securitykey.Credential, error) {
	return v.credential, v.err
}

type managerFixture struct {
	manager  *managerImpl
	repo     *securitykeys.MockRepository
	store    *store.MockStore
	accounts *account.MockManager
	verifier *fakeVerifier
	updates  [][]string
}

func newManagerFixture(t *testing.T) *managerFixture {
	t.Helper()
	ctrl := gomock.NewController(t)
	f := &managerFixture{
		repo:     securitykeys.NewMockRepository(ctrl),
		store:    store.NewMockStore(ctrl),
		accounts: account.NewMockManager(ctrl),
		verifier: &fakeVerifier{credential: &securitykey.Credential{ID: []byte("cred-1"), PublicKey: []byte("cose"), RPID: "app.example.com", AAGUID: []byte("aaguid"), SignCount: 4}},
	}
	f.repo.EXPECT().WithTx(gomock.Any()).Return(f.repo).AnyTimes()
	m := NewManager(dbtest.NewConn(t), f.repo, f.store, f.accounts, nil, nil).(*managerImpl)
	m.verifier = f.verifier
	m.updatePeers = func(_ context.Context, accountID string, peerIDs []string) {
		assert.Equal(t, testAccountID, accountID)
		f.updates = append(f.updates, peerIDs)
	}
	f.manager = m
	return f
}

func (f *managerFixture) expectPeer(userID string) {
	f.store.EXPECT().GetPeerByID(gomock.Any(), store.LockingStrengthNone, testAccountID, testPeerID).
		Return(&nbpeer.Peer{ID: testPeerID, AccountID: testAccountID, UserID: userID}, nil)
}

func approvedKey(id string) *securitykeys.UserSecurityKey {
	return &securitykeys.UserSecurityKey{ID: id, AccountID: testAccountID, UserID: testUserID, Approved: true}
}

func (f *managerFixture) expectRecord(stored []*securitykeys.PeerProof, keys ...*securitykeys.UserSecurityKey) {
	f.repo.EXPECT().ListKeysByUser(gomock.Any(), db.LockingStrengthUpdate, testAccountID, testUserID).Return(slices.Clone(keys), nil).MaxTimes(1)
	f.repo.EXPECT().ListProofsByKeys(gomock.Any(), db.LockingStrengthUpdate, testAccountID, gomock.Any()).Return(nil, nil)
	f.repo.EXPECT().ListProofsByPeers(gomock.Any(), db.LockingStrengthUpdate, []string{testPeerID}).Return(stored, nil)
	f.repo.EXPECT().UpsertProofs(gomock.Any(), gomock.Any()).Return(nil)
	f.repo.EXPECT().DeletePeerProofsExcept(gomock.Any(), testPeerID, gomock.Any()).Return(nil)
	f.repo.EXPECT().DeleteKeyProofsExceptPeer(gomock.Any(), testAccountID, gomock.Any(), testPeerID).Return(nil)
}

func TestRecordProofs_PushesOnlyWhenPassingChanges(t *testing.T) {
	now := time.Now()
	fresh := now.Add(-time.Minute)
	stale := now.Add(-keyproof.ProofTTL() - time.Minute)
	approved := []*securitykeys.UserSecurityKey{approvedKey("k7")}
	proofAt := func(at time.Time) []securitykeys.Proven { return []securitykeys.Proven{{KeyID: "k7", ProvenAt: at}} }
	storedAt := func(at time.Time, expired bool) []*securitykeys.PeerProof {
		return []*securitykeys.PeerProof{{PeerID: testPeerID, KeyID: "k7", ProvenAt: at, Expired: expired}}
	}

	tests := []struct {
		name     string
		userID   string
		stored   []*securitykeys.PeerProof
		keys     []*securitykeys.UserSecurityKey
		proven   []securitykeys.Proven
		wantPush bool
	}{
		{name: "approved key appears", userID: testUserID, keys: approved, proven: proofAt(fresh), wantPush: true},
		{name: "approved key extended", userID: testUserID, stored: storedAt(fresh, false), keys: approved, proven: proofAt(now)},
		{name: "approved key removed", userID: testUserID, stored: storedAt(fresh, false), keys: approved, wantPush: true},
		{name: "approved key returns after its proof lapsed", userID: testUserID, stored: storedAt(stale, false), keys: approved, proven: proofAt(fresh), wantPush: true},
		{name: "approved key returns after the sweep expired it", userID: testUserID, stored: storedAt(fresh, true), keys: approved, proven: proofAt(fresh), wantPush: true},
		{name: "approved key removed after its proof lapsed but before the sweep", userID: testUserID, stored: storedAt(stale, false), keys: approved, wantPush: true},
		{name: "expired approved key stays removed", userID: testUserID, stored: storedAt(stale, true), keys: approved},
		{name: "unregistered key appears", userID: testUserID, keys: []*securitykeys.UserSecurityKey{approvedKey("k8")}, proven: proofAt(fresh)},
		{name: "pending key appears", userID: testUserID, keys: []*securitykeys.UserSecurityKey{{ID: "k7", UserID: testUserID}}, proven: proofAt(fresh)},
		{name: "peer without user", proven: proofAt(fresh)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newManagerFixture(t)
			f.expectPeer(tt.userID)
			f.expectRecord(tt.stored, tt.keys...)

			require.NoError(t, f.manager.RecordProofs(context.Background(), testAccountID, testPeerID, tt.proven))
			if tt.wantPush {
				assert.Equal(t, [][]string{{testPeerID}}, f.updates)
			} else {
				assert.Empty(t, f.updates)
			}
		})
	}
}

func TestRecordProofs_DedupesKeysAndKeepsOthersOnlyWhenProven(t *testing.T) {
	f := newManagerFixture(t)
	f.expectPeer(testUserID)
	now := time.Now().UTC()

	f.repo.EXPECT().ListKeysByUser(gomock.Any(), db.LockingStrengthUpdate, testAccountID, testUserID).
		Return([]*securitykeys.UserSecurityKey{approvedKey("k7"), approvedKey("k9")}, nil)
	f.repo.EXPECT().ListProofsByKeys(gomock.Any(), db.LockingStrengthUpdate, testAccountID, []string{"k7", "k9"}).Return(nil, nil)
	f.repo.EXPECT().ListProofsByPeers(gomock.Any(), db.LockingStrengthUpdate, []string{testPeerID}).Return(nil, nil)
	f.repo.EXPECT().UpsertProofs(gomock.Any(), []*securitykeys.PeerProof{
		{PeerID: testPeerID, KeyID: "k7", AccountID: testAccountID, ProvenAt: now},
		{PeerID: testPeerID, KeyID: "k9", AccountID: testAccountID, ProvenAt: now},
	}).Return(nil)
	f.repo.EXPECT().DeletePeerProofsExcept(gomock.Any(), testPeerID, []string{"k7", "k9"}).Return(nil)
	f.repo.EXPECT().DeleteKeyProofsExceptPeer(gomock.Any(), testAccountID, []string{"k7", "k9"}, testPeerID).Return(nil)

	require.NoError(t, f.manager.RecordProofs(context.Background(), testAccountID, testPeerID, []securitykeys.Proven{
		{KeyID: "k7", ProvenAt: now.Add(-time.Minute)},
		{KeyID: "k9", ProvenAt: now},
		{KeyID: "k7", ProvenAt: now},
	}))
}

func TestPeerCredentials(t *testing.T) {
	ctx := context.Background()

	t.Run("approved keys of the peer's user", func(t *testing.T) {
		f := newManagerFixture(t)
		f.expectPeer(testUserID)
		f.repo.EXPECT().ListKeysByUser(gomock.Any(), db.LockingStrengthNone, testAccountID, testUserID).
			Return([]*securitykeys.UserSecurityKey{{ID: "pending"}, approvedKey("approved")}, nil)

		keys, err := f.manager.PeerCredentials(ctx, testAccountID, testPeerID)
		require.NoError(t, err)
		require.Len(t, keys, 1)
		assert.Equal(t, "approved", keys[0].ID)
	})

	t.Run("peer without user", func(t *testing.T) {
		f := newManagerFixture(t)
		f.expectPeer("")

		keys, err := f.manager.PeerCredentials(ctx, testAccountID, testPeerID)
		require.NoError(t, err)
		assert.Empty(t, keys)
	})
}

func (f *managerFixture) expectUser(user *types.User) {
	f.store.EXPECT().GetUserByUserID(gomock.Any(), store.LockingStrengthNone, testUserID).Return(user, nil)
}

func TestRegistrationOptions(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name        string
		email       string
		userName    string
		wantName    string
		wantDisplay string
	}{
		{name: "email and name", email: "a@example.com", userName: "Alice", wantName: "a@example.com", wantDisplay: "Alice"},
		{name: "email only", email: "a@example.com", wantName: "a@example.com", wantDisplay: "a@example.com"},
		{name: "neither", wantName: testUserID, wantDisplay: testUserID},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newManagerFixture(t)
			f.expectUser(&types.User{Id: testUserID, AccountID: testAccountID, Email: tt.email, Name: tt.userName})
			f.repo.EXPECT().ListKeysByUser(gomock.Any(), db.LockingStrengthNone, testAccountID, testUserID).
				Return([]*securitykeys.UserSecurityKey{{CredentialID: []byte("a")}, {CredentialID: []byte("b")}}, nil)

			options, err := f.manager.RegistrationOptions(ctx, testAccountID, testUserID, "app.example.com")
			require.NoError(t, err)
			assert.Equal(t, &securitykeys.RegistrationOptions{
				Challenge:          []byte(testAccountID + "/" + testUserID + "/app.example.com"),
				RPID:               "app.example.com",
				RPName:             "NetBird",
				UserHandle:         userHandle(testAccountID, testUserID),
				UserName:           tt.wantName,
				UserDisplayName:    tt.wantDisplay,
				Algorithms:         []int{-7, -8},
				ExcludeCredentials: [][]byte{[]byte("a"), []byte("b")},
				Timeout:            5 * time.Minute,
			}, options)
		})
	}

	t.Run("missing relying party", func(t *testing.T) {
		f := newManagerFixture(t)
		_, err := f.manager.RegistrationOptions(ctx, testAccountID, testUserID, "")
		requireStatus(t, err, status.InvalidArgument)
	})
}

func requireStatus(t *testing.T, err error, want status.Type) {
	t.Helper()
	s, ok := status.FromError(err)
	require.True(t, ok, "status error expected, got %v", err)
	require.Equal(t, want, s.Type())
}

func (f *managerFixture) expectCreate() {
	f.expectUser(&types.User{Id: testUserID, AccountID: testAccountID})
	f.repo.EXPECT().GetKeyByCredentialID(gomock.Any(), db.LockingStrengthUpdate, testAccountID, []byte("cred-1")).Return(nil, status.Errorf(status.NotFound, "not found"))
	f.expectFind(db.LockingStrengthUpdate)
	f.repo.EXPECT().CreateKey(gomock.Any(), gomock.Any()).Return(nil)
}

func TestRegisterKey(t *testing.T) {
	ctx := context.Background()
	reg := securitykey.Registration{RPID: "app.example.com"}

	t.Run("name missing", func(t *testing.T) {
		f := newManagerFixture(t)
		_, err := f.manager.RegisterKey(ctx, testAccountID, testUserID, testUserID, "  ", reg, true)
		requireStatus(t, err, status.InvalidArgument)
	})

	t.Run("name too long", func(t *testing.T) {
		f := newManagerFixture(t)
		_, err := f.manager.RegisterKey(ctx, testAccountID, testUserID, testUserID, strings.Repeat("a", maxNameLength+1), reg, true)
		requireStatus(t, err, status.InvalidArgument)
	})

	t.Run("user of another account", func(t *testing.T) {
		f := newManagerFixture(t)
		f.expectUser(&types.User{Id: testUserID, AccountID: "other"})
		_, err := f.manager.RegisterKey(ctx, testAccountID, "admin", testUserID, "desk", reg, true)
		requireStatus(t, err, status.NotFound)
	})

	t.Run("rejected registration", func(t *testing.T) {
		f := newManagerFixture(t)
		f.expectUser(&types.User{Id: testUserID, AccountID: testAccountID})
		f.verifier.err = securitykey.ErrAttestationUntrusted
		_, err := f.manager.RegisterKey(ctx, testAccountID, "admin", testUserID, "desk", reg, true)
		requireStatus(t, err, status.InvalidArgument)
	})

	t.Run("credential already registered", func(t *testing.T) {
		f := newManagerFixture(t)
		f.expectUser(&types.User{Id: testUserID, AccountID: testAccountID})
		f.repo.EXPECT().GetKeyByCredentialID(gomock.Any(), db.LockingStrengthUpdate, testAccountID, []byte("cred-1")).Return(&securitykeys.UserSecurityKey{UserID: "user-2"}, nil)
		_, err := f.manager.RegisterKey(ctx, testAccountID, "admin", testUserID, "desk", reg, true)
		requireStatus(t, err, status.AlreadyExists)
	})

	t.Run("too many keys", func(t *testing.T) {
		f := newManagerFixture(t)
		f.expectUser(&types.User{Id: testUserID, AccountID: testAccountID})
		f.repo.EXPECT().GetKeyByCredentialID(gomock.Any(), db.LockingStrengthUpdate, testAccountID, []byte("cred-1")).Return(nil, status.Errorf(status.NotFound, "not found"))
		f.expectFind(db.LockingStrengthUpdate, make([]*securitykeys.UserSecurityKey, maxKeysPerUser)...)

		_, err := f.manager.RegisterKey(ctx, testAccountID, "admin", testUserID, "desk", reg, true)
		requireStatus(t, err, status.PreconditionFailed)
	})

	t.Run("approved pushes all of the user's peers", func(t *testing.T) {
		f := newManagerFixture(t)
		f.expectCreate()
		f.accounts.EXPECT().StoreEvent(gomock.Any(), "admin", testUserID, testAccountID, activity.UserSecurityKeyRegistered, gomock.Any())
		f.store.EXPECT().GetUserPeers(gomock.Any(), store.LockingStrengthNone, testAccountID, testUserID).
			Return([]*nbpeer.Peer{{ID: "peer-1"}, {ID: "peer-2"}}, nil)

		key, err := f.manager.RegisterKey(ctx, testAccountID, "admin", testUserID, " Desk key ", reg, true)
		require.NoError(t, err)
		assert.True(t, key.Approved)
		assert.Empty(t, key.ApprovedBy)
		assert.Equal(t, "Desk key", key.Name)
		assert.Equal(t, "admin", key.CreatedBy)
		assert.Equal(t, []byte("cred-1"), key.CredentialID)
		assert.Equal(t, []byte("cose"), key.PublicKey)
		assert.Equal(t, "app.example.com", key.RPID)
		assert.Equal(t, int64(4), key.SignCount)
		assert.Equal(t, [][]string{{"peer-1", "peer-2"}}, f.updates)
	})

	t.Run("pending does not push", func(t *testing.T) {
		f := newManagerFixture(t)
		f.expectCreate()
		f.accounts.EXPECT().StoreEvent(gomock.Any(), testUserID, testUserID, testAccountID, activity.UserSecurityKeyRegistered, gomock.Any())

		key, err := f.manager.RegisterKey(ctx, testAccountID, testUserID, testUserID, "desk", reg, false)
		require.NoError(t, err)
		assert.False(t, key.Approved)
		assert.Empty(t, f.updates)
	})
}

func (f *managerFixture) expectFind(lock db.LockingStrength, keys ...*securitykeys.UserSecurityKey) {
	f.repo.EXPECT().ListKeysByUser(gomock.Any(), lock, testAccountID, testUserID).Return(keys, nil)
}

func TestApproveKey(t *testing.T) {
	ctx := context.Background()

	t.Run("approves a pending key and pushes", func(t *testing.T) {
		f := newManagerFixture(t)
		f.expectFind(db.LockingStrengthUpdate, &securitykeys.UserSecurityKey{ID: "k1", UserID: testUserID, Name: "desk"})
		f.repo.EXPECT().ApproveKey(gomock.Any(), testAccountID, "k1", "admin").Return(nil)
		f.accounts.EXPECT().StoreEvent(gomock.Any(), "admin", testUserID, testAccountID, activity.SecurityKeyApproved, map[string]any{"key_id": "k1", "name": "desk"})
		f.store.EXPECT().GetUserPeers(gomock.Any(), store.LockingStrengthNone, testAccountID, testUserID).Return([]*nbpeer.Peer{{ID: testPeerID}}, nil)

		key, err := f.manager.ApproveKey(ctx, testAccountID, "admin", testUserID, "k1")
		require.NoError(t, err)
		assert.True(t, key.Approved)
		assert.Equal(t, "admin", key.ApprovedBy)
		assert.Equal(t, [][]string{{testPeerID}}, f.updates)
	})

	t.Run("approved key is left as is", func(t *testing.T) {
		f := newManagerFixture(t)
		f.expectFind(db.LockingStrengthUpdate, approvedKey("k1"))

		key, err := f.manager.ApproveKey(ctx, testAccountID, "admin", testUserID, "k1")
		require.NoError(t, err)
		assert.Empty(t, key.ApprovedBy)
		assert.Empty(t, f.updates)
	})

	t.Run("unknown key", func(t *testing.T) {
		f := newManagerFixture(t)
		f.expectFind(db.LockingStrengthUpdate)
		_, err := f.manager.ApproveKey(ctx, testAccountID, "admin", testUserID, "k1")
		requireStatus(t, err, status.NotFound)
	})
}

func TestDeleteKey(t *testing.T) {
	ctx := context.Background()

	t.Run("unknown key", func(t *testing.T) {
		f := newManagerFixture(t)
		f.expectFind(db.LockingStrengthUpdate, approvedKey("k1"))
		err := f.manager.DeleteKey(ctx, testAccountID, "admin", testUserID, "k2")
		requireStatus(t, err, status.NotFound)
		assert.Empty(t, f.updates)
	})

	t.Run("pending key does not push", func(t *testing.T) {
		f := newManagerFixture(t)
		f.expectFind(db.LockingStrengthUpdate, &securitykeys.UserSecurityKey{ID: "k1", UserID: testUserID})
		f.repo.EXPECT().DeleteKey(gomock.Any(), testAccountID, testUserID, "k1").Return(nil)
		f.repo.EXPECT().DeleteProofsByKey(gomock.Any(), testAccountID, "k1").Return(nil)
		f.accounts.EXPECT().StoreEvent(gomock.Any(), testUserID, testUserID, testAccountID, activity.UserSecurityKeyRemoved, gomock.Any())

		require.NoError(t, f.manager.DeleteKey(ctx, testAccountID, testUserID, testUserID, "k1"))
		assert.Empty(t, f.updates)
	})
}

func TestListKeys(t *testing.T) {
	f := newManagerFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	older := now.Add(-5 * time.Minute)

	f.expectUser(&types.User{Id: testUserID, AccountID: testAccountID})
	f.store.EXPECT().GetUserPeers(gomock.Any(), store.LockingStrengthNone, testAccountID, testUserID).
		Return([]*nbpeer.Peer{{ID: "peer-1"}, {ID: "peer-2"}}, nil)
	f.expectFind(db.LockingStrengthNone, &securitykeys.UserSecurityKey{ID: "k1"}, &securitykeys.UserSecurityKey{ID: "k2"})
	f.repo.EXPECT().ListProofsByPeers(gomock.Any(), db.LockingStrengthNone, []string{"peer-1", "peer-2"}).Return([]*securitykeys.PeerProof{
		{PeerID: "peer-1", KeyID: "k1", ProvenAt: older},
		{PeerID: "peer-2", KeyID: "k1", ProvenAt: now},
	}, nil)

	keys, err := f.manager.ListKeys(ctx, testAccountID, testUserID)
	require.NoError(t, err)
	require.Len(t, keys, 2)
	require.NotNil(t, keys[0].LastProvenAt)
	assert.True(t, keys[0].LastProvenAt.Equal(now), "last proven is the latest proof across the user's peers")
	assert.Nil(t, keys[1].LastProvenAt)
}

func TestExpirySweep_WaitsForGraceAndPushesApprovedPeers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newManagerFixture(t)
		ttl := keyproof.ProofTTL()
		start := time.Now()

		stale := []*securitykeys.PeerProof{
			{PeerID: "peer-1", KeyID: "k7", AccountID: testAccountID},
			{PeerID: "peer-2", KeyID: "k8", AccountID: testAccountID},
			{PeerID: "peer-3", KeyID: "k7", AccountID: testAccountID},
			{PeerID: "peer-4", KeyID: "k7", AccountID: testAccountID},
			{PeerID: "peer-5", KeyID: "pending", AccountID: testAccountID},
		}
		var sweptAt []time.Time
		f.repo.EXPECT().ListStaleProofs(gomock.Any(), db.LockingStrengthNone, gomock.Any(), sweepBatchSize).DoAndReturn(
			func(_ context.Context, _ db.LockingStrength, provenBefore time.Time, _ int) ([]*securitykeys.PeerProof, error) {
				sweptAt = append(sweptAt, time.Now())
				assert.Equal(t, time.Now().Add(-ttl), provenBefore)
				if len(sweptAt) == 1 {
					return stale, nil
				}
				return nil, nil
			}).Times(2)
		f.repo.EXPECT().ClaimStaleProof(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, proof *securitykeys.PeerProof) (bool, error) {
				return proof.PeerID != "peer-4", nil
			}).Times(len(stale))
		f.store.EXPECT().GetPeersByIDs(gomock.Any(), store.LockingStrengthNone, testAccountID, []string{"peer-1", "peer-2", "peer-3", "peer-5"}).
			Return(map[string]*nbpeer.Peer{
				"peer-1": {ID: "peer-1", UserID: testUserID},
				"peer-2": {ID: "peer-2", UserID: testUserID},
				"peer-3": {ID: "peer-3"},
				"peer-5": {ID: "peer-5", UserID: testUserID},
			}, nil)
		f.repo.EXPECT().ListKeysByAccount(gomock.Any(), db.LockingStrengthNone, testAccountID).
			Return([]*securitykeys.UserSecurityKey{
				approvedKey("k7"),
				{ID: "k8", UserID: "user-2", Approved: true},
				{ID: "pending", UserID: testUserID},
			}, nil)

		f.manager.StartExpirySweep(context.Background())
		interval := min(ttl/10, time.Minute)
		time.Sleep(ttl/2 + interval + time.Second)
		f.manager.StopExpirySweep()
		synctest.Wait()

		require.Len(t, sweptAt, 2)
		assert.Equal(t, start.Add(ttl/2), sweptAt[0], "the first sweep runs after the grace period")
		assert.Equal(t, start.Add(ttl/2+interval), sweptAt[1])
		assert.Equal(t, [][]string{{"peer-1"}}, f.updates, "only peers whose claimed proof is of an approved key of their user are pushed")
	})
}

// usePush routes updates through pushNetworkMaps to a mocked network map controller.
func (f *managerFixture) usePush(t *testing.T) *network_map.MockController {
	t.Helper()
	controller := network_map.NewMockController(gomock.NewController(t))
	f.manager.networkMapController = controller
	f.manager.updatePeers = f.manager.pushNetworkMaps
	return controller
}

// expectPush expects one serial bump followed by a full account update, because the snapshot
// load fails.
func (f *managerFixture) expectPush(controller *network_map.MockController, accountID string) {
	bump := f.store.EXPECT().IncrementNetworkSerial(gomock.Any(), accountID).Return(nil)
	f.store.EXPECT().GetAccountPolicies(gomock.Any(), store.LockingStrengthNone, accountID).Return(nil, errors.New("unavailable"))
	reason := types.UpdateReason{Resource: types.UpdateResourcePeer, Operation: types.UpdateOperationUpdate}
	controller.EXPECT().BufferUpdateAccountPeers(gomock.Any(), accountID, reason).Return(nil).After(bump)
}

func TestPushNetworkMaps_RecordProofsBumpsSerialOnTransition(t *testing.T) {
	f := newManagerFixture(t)
	controller := f.usePush(t)
	f.expectPeer(testUserID)
	f.expectRecord(nil, approvedKey("k7"))
	f.expectPush(controller, testAccountID)

	require.NoError(t, f.manager.RecordProofs(context.Background(), testAccountID, testPeerID, []securitykeys.Proven{{KeyID: "k7", ProvenAt: time.Now()}}))
}

func TestPushNetworkMaps_RecordProofsExtensionKeepsSerial(t *testing.T) {
	f := newManagerFixture(t)
	f.usePush(t)
	f.expectPeer(testUserID)
	f.expectRecord([]*securitykeys.PeerProof{{PeerID: testPeerID, KeyID: "k7", ProvenAt: time.Now().Add(-time.Minute)}}, approvedKey("k7"))

	require.NoError(t, f.manager.RecordProofs(context.Background(), testAccountID, testPeerID, []securitykeys.Proven{{KeyID: "k7", ProvenAt: time.Now()}}))
}

func TestPushNetworkMaps_SweepBumpsSerialOncePerPushedAccount(t *testing.T) {
	f := newManagerFixture(t)
	controller := f.usePush(t)

	stale := []*securitykeys.PeerProof{
		{PeerID: "peer-1", KeyID: "k7", AccountID: testAccountID},
		{PeerID: "peer-2", KeyID: "k7", AccountID: testAccountID},
		{PeerID: "peer-3", KeyID: "k7", AccountID: "account-2"},
		{PeerID: "peer-4", KeyID: "k8", AccountID: "account-3"},
	}
	f.repo.EXPECT().ListStaleProofs(gomock.Any(), db.LockingStrengthNone, gomock.Any(), sweepBatchSize).Return(stale, nil)
	f.repo.EXPECT().ClaimStaleProof(gomock.Any(), gomock.Any()).Return(true, nil).Times(len(stale))
	for accountID, peerIDs := range map[string][]string{
		testAccountID: {"peer-1", "peer-2"}, "account-2": {"peer-3"}, "account-3": {"peer-4"},
	} {
		peers := make(map[string]*nbpeer.Peer, len(peerIDs))
		for _, id := range peerIDs {
			peers[id] = &nbpeer.Peer{ID: id, UserID: testUserID}
		}
		f.store.EXPECT().GetPeersByIDs(gomock.Any(), store.LockingStrengthNone, accountID, peerIDs).Return(peers, nil)
		f.repo.EXPECT().ListKeysByAccount(gomock.Any(), db.LockingStrengthNone, accountID).
			Return([]*securitykeys.UserSecurityKey{approvedKey("k7")}, nil)
	}
	f.expectPush(controller, testAccountID)
	f.expectPush(controller, "account-2")

	f.manager.sweepExpiredProofs(context.Background(), time.Now(), keyproof.ProofTTL())
}

func TestPushNetworkMaps_KeyChangeBumpsSerial(t *testing.T) {
	ctx := context.Background()
	expectUserPeer := func(f *managerFixture) {
		f.store.EXPECT().GetUserPeers(gomock.Any(), store.LockingStrengthNone, testAccountID, testUserID).
			Return([]*nbpeer.Peer{{ID: testPeerID}}, nil)
	}

	t.Run("register", func(t *testing.T) {
		f := newManagerFixture(t)
		controller := f.usePush(t)
		f.expectCreate()
		f.accounts.EXPECT().StoreEvent(gomock.Any(), "admin", testUserID, testAccountID, activity.UserSecurityKeyRegistered, gomock.Any())
		expectUserPeer(f)
		f.expectPush(controller, testAccountID)

		_, err := f.manager.RegisterKey(ctx, testAccountID, "admin", testUserID, "desk", securitykey.Registration{}, true)
		require.NoError(t, err)
	})

	t.Run("approve", func(t *testing.T) {
		f := newManagerFixture(t)
		controller := f.usePush(t)
		f.expectFind(db.LockingStrengthUpdate, &securitykeys.UserSecurityKey{ID: "k1", UserID: testUserID})
		f.repo.EXPECT().ApproveKey(gomock.Any(), testAccountID, "k1", "admin").Return(nil)
		f.accounts.EXPECT().StoreEvent(gomock.Any(), "admin", testUserID, testAccountID, activity.SecurityKeyApproved, gomock.Any())
		expectUserPeer(f)
		f.expectPush(controller, testAccountID)

		_, err := f.manager.ApproveKey(ctx, testAccountID, "admin", testUserID, "k1")
		require.NoError(t, err)
	})

	t.Run("delete", func(t *testing.T) {
		f := newManagerFixture(t)
		controller := f.usePush(t)
		f.expectFind(db.LockingStrengthUpdate, &securitykeys.UserSecurityKey{ID: "k1", UserID: testUserID, Name: "Desk key", Approved: true})
		f.repo.EXPECT().DeleteKey(gomock.Any(), testAccountID, testUserID, "k1").Return(nil)
		f.repo.EXPECT().DeleteProofsByKey(gomock.Any(), testAccountID, "k1").Return(nil)
		f.accounts.EXPECT().StoreEvent(gomock.Any(), "admin", testUserID, testAccountID, activity.UserSecurityKeyRemoved, map[string]any{"key_id": "k1", "name": "Desk key"})
		expectUserPeer(f)
		f.expectPush(controller, testAccountID)

		require.NoError(t, f.manager.DeleteKey(ctx, testAccountID, "admin", testUserID, "k1"))
	})
}

// newStoredFixture is a fixture whose manager runs on a real repository holding keys, with
// every peer ID belonging to testUserID.
func newStoredFixture(t *testing.T, keys ...*securitykeys.UserSecurityKey) *managerFixture {
	t.Helper()
	f := newManagerFixture(t)
	repo, conn := newTestRepository(t)
	f.manager.conn, f.manager.repo = conn, repo
	for _, key := range keys {
		require.NoError(t, repo.CreateKey(context.Background(), key))
	}
	f.store.EXPECT().GetPeerByID(gomock.Any(), store.LockingStrengthNone, testAccountID, gomock.Any()).DoAndReturn(
		func(_ context.Context, _ store.LockingStrength, accountID, peerID string) (*nbpeer.Peer, error) {
			return &nbpeer.Peer{ID: peerID, AccountID: accountID, UserID: testUserID}, nil
		}).AnyTimes()
	return f
}

func storedKey(id string, signCount int64) *securitykeys.UserSecurityKey {
	key := newKey(id, testAccountID, testUserID, "cred-"+id)
	key.Approved, key.SignCount = true, signCount
	return key
}

func (f *managerFixture) record(t *testing.T, peerID string, proven ...securitykeys.Proven) {
	t.Helper()
	require.NoError(t, f.manager.RecordProofs(context.Background(), testAccountID, peerID, proven))
}

func (f *managerFixture) provenKeys(t *testing.T, peerID string) []string {
	t.Helper()
	proofs, err := f.manager.repo.ListProofsByPeers(context.Background(), db.LockingStrengthNone, []string{peerID})
	require.NoError(t, err)
	var keyIDs []string
	for _, proof := range proofs {
		keyIDs = append(keyIDs, proof.KeyID)
	}
	return keyIDs
}

func (f *managerFixture) signCount(t *testing.T, keyID string) int64 {
	t.Helper()
	key, err := f.manager.repo.GetKeyByCredentialID(context.Background(), db.LockingStrengthNone, testAccountID, []byte("cred-"+keyID))
	require.NoError(t, err)
	return key.SignCount
}

func TestRecordProofs_CredentialMovesToNewestProver(t *testing.T) {
	proof := func(keyID string) securitykeys.Proven {
		return securitykeys.Proven{KeyID: keyID, ProvenAt: time.Now()}
	}

	t.Run("previous peer no longer passes", func(t *testing.T) {
		f := newStoredFixture(t, storedKey("k1", 0))
		f.record(t, "peer-a", proof("k1"))
		f.updates = nil

		f.record(t, "peer-b", proof("k1"))

		assert.Empty(t, f.provenKeys(t, "peer-a"))
		assert.Equal(t, []string{"k1"}, f.provenKeys(t, "peer-b"))
		require.Len(t, f.updates, 1)
		assert.ElementsMatch(t, []string{"peer-a", "peer-b"}, f.updates[0])
	})

	t.Run("previous peer passes through another key", func(t *testing.T) {
		f := newStoredFixture(t, storedKey("k1", 0), storedKey("k2", 0))
		f.record(t, "peer-a", proof("k1"), proof("k2"))
		f.updates = nil

		f.record(t, "peer-b", proof("k1"))

		assert.Equal(t, []string{"k2"}, f.provenKeys(t, "peer-a"))
		assert.Equal(t, [][]string{{"peer-b"}}, f.updates)
	})

	t.Run("only the previous peer changes", func(t *testing.T) {
		f := newStoredFixture(t, storedKey("k1", 0), storedKey("k2", 0))
		f.record(t, "peer-a", proof("k1"))
		f.record(t, "peer-b", proof("k2"))
		f.updates = nil

		f.record(t, "peer-b", proof("k1"), proof("k2"))

		assert.Empty(t, f.provenKeys(t, "peer-a"))
		assert.Equal(t, [][]string{{"peer-a"}}, f.updates)
	})
}

func TestRecordProofs_SignCount(t *testing.T) {
	tests := []struct {
		name         string
		stored       int64
		count        uint32
		wantAccepted bool
		wantStored   int64
	}{
		{name: "increasing", stored: 5, count: 6, wantAccepted: true, wantStored: 6},
		{name: "first counter", count: 1, wantAccepted: true, wantStored: 1},
		{name: "equal", stored: 5, count: 5, wantStored: 5},
		{name: "regressed", stored: 5, count: 4, wantStored: 5},
		{name: "reset to zero", stored: 5, wantStored: 5},
		{name: "no counter", wantAccepted: true},
		{name: "largest counter", stored: 5, count: math.MaxUint32, wantAccepted: true, wantStored: math.MaxUint32},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newStoredFixture(t, storedKey("k1", tt.stored))

			err := f.manager.RecordProofs(context.Background(), testAccountID, testPeerID, []securitykeys.Proven{{KeyID: "k1", ProvenAt: time.Now(), SignCount: tt.count}})

			if tt.wantAccepted {
				require.NoError(t, err)
				assert.Equal(t, []string{"k1"}, f.provenKeys(t, testPeerID))
				assert.Equal(t, [][]string{{testPeerID}}, f.updates)
			} else {
				requireStatus(t, err, status.InvalidArgument)
				assert.Empty(t, f.provenKeys(t, testPeerID))
				assert.Empty(t, f.updates)
			}
			assert.Equal(t, tt.wantStored, f.signCount(t, "k1"))
		})
	}
}

func TestRecordProofs_DroppedProofLeavesOtherPeers(t *testing.T) {
	f := newStoredFixture(t, storedKey("k1", 5))
	f.record(t, "peer-a", securitykeys.Proven{KeyID: "k1", ProvenAt: time.Now(), SignCount: 7})
	f.updates = nil

	err := f.manager.RecordProofs(context.Background(), testAccountID, "peer-b", []securitykeys.Proven{{KeyID: "k1", ProvenAt: time.Now(), SignCount: 6}})

	requireStatus(t, err, status.InvalidArgument)
	assert.Equal(t, []string{"k1"}, f.provenKeys(t, "peer-a"))
	assert.Empty(t, f.provenKeys(t, "peer-b"))
	assert.Empty(t, f.updates)
	assert.Equal(t, int64(7), f.signCount(t, "k1"))
}

func TestRecordProofs_ReplayKeepsExistingProof(t *testing.T) {
	f := newStoredFixture(t, storedKey("k1", 0), storedKey("k2", 0))
	proven := securitykeys.Proven{KeyID: "k1", ProvenAt: time.Now(), SignCount: 7}
	f.record(t, testPeerID, proven)
	f.updates = nil

	err := f.manager.RecordProofs(context.Background(), testAccountID, testPeerID, []securitykeys.Proven{proven})

	requireStatus(t, err, status.InvalidArgument)
	assert.Equal(t, []string{"k1"}, f.provenKeys(t, testPeerID))
	assert.Equal(t, int64(7), f.signCount(t, "k1"))
	assert.Empty(t, f.updates)

	f.record(t, testPeerID, proven, securitykeys.Proven{KeyID: "k2", ProvenAt: time.Now()})
	assert.Equal(t, []string{"k2"}, f.provenKeys(t, testPeerID), "with another proof accepted the replayed one does not count")
}

func TestDeleteKey_DeletesItsProofs(t *testing.T) {
	f := newStoredFixture(t, storedKey("k1", 0), storedKey("k2", 0))
	f.record(t, testPeerID, securitykeys.Proven{KeyID: "k1", ProvenAt: time.Now()}, securitykeys.Proven{KeyID: "k2", ProvenAt: time.Now()})
	f.accounts.EXPECT().StoreEvent(gomock.Any(), testUserID, testUserID, testAccountID, activity.UserSecurityKeyRemoved, gomock.Any())
	f.store.EXPECT().GetUserPeers(gomock.Any(), store.LockingStrengthNone, testAccountID, testUserID).Return([]*nbpeer.Peer{{ID: testPeerID}}, nil)

	require.NoError(t, f.manager.DeleteKey(context.Background(), testAccountID, testUserID, testUserID, "k1"))

	assert.Equal(t, []string{"k2"}, f.provenKeys(t, testPeerID))
}
