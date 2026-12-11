package manager

import (
	"context"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/netbirdio/netbird/management/internals/modules/exitnodes"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/management/internals/shared/db/dbtest"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/affectedpeers"
	"github.com/netbirdio/netbird/management/server/mock_server"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/status"
)

const (
	testAccountID = "test-account-id"
	testUserID    = "test-user-id"
	testGroupID   = "test-group-id"
	// testSourcePeerID is the only member of testGroupID, the source of the test policies.
	testSourcePeerID = "peer-source"
)

var testPeerIDs = []string{"peer-a", "peer-b", "peer-c", "peer-d", testSourcePeerID}

// newTestStore returns a store holding one account with the test peers.
func newTestStore(t *testing.T) store.Store {
	t.Helper()

	ctx := context.Background()
	testStore, cleanup, err := store.NewTestStoreFromSQL(ctx, "", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)

	peers := make(map[string]*nbpeer.Peer, len(testPeerIDs))
	for i, id := range testPeerIDs {
		peers[id] = &nbpeer.Peer{
			ID:        id,
			AccountID: testAccountID,
			Key:       "key-" + id,
			Name:      id,
			DNSLabel:  id,
			IP:        netip.AddrFrom4([4]byte{100, 64, 0, byte(i + 1)}),
			Status:    &nbpeer.PeerStatus{},
		}
	}

	// SaveAccount is deprecated, but the store still has no other call that creates an account.
	err = testStore.SaveAccount(ctx, &types.Account{ //nolint:staticcheck
		Id:    testAccountID,
		Peers: peers,
		Groups: map[string]*types.Group{
			testGroupID: {ID: testGroupID, AccountID: testAccountID, Name: "Users", Peers: []string{testSourcePeerID}},
		},
	})
	require.NoError(t, err)
	return testStore
}

func allowAll(t *testing.T) *permissions.MockManager {
	t.Helper()
	perms := permissions.NewMockManager(gomock.NewController(t))
	perms.EXPECT().
		ValidateUserPermissions(gomock.Any(), testAccountID, testUserID, modules.Routes, gomock.Any()).
		DoAndReturn(func(ctx context.Context, _, _ string, _ modules.Module, _ operations.Operation) (bool, context.Context, error) {
			return true, ctx, nil
		}).AnyTimes()
	return perms
}

type storedEvent struct {
	initiatorID, targetID string
	activity              activity.ActivityDescriber
	meta                  map[string]any
}

type managerEnv struct {
	manager *managerImpl
	repo    *exitnodes.MockRepository
	store   store.Store
	// deletedPolicies records the policies the account manager was asked to delete.
	deletedPolicies []string
	deletePolicyErr error
	// events records the activity events the manager stored.
	events []storedEvent
	// peerUpdates records the reasons of the peer updates the manager asked for.
	peerUpdates []types.UpdateReason
	// updatedPeers records the peers each update reached, as the resolver expands them.
	updatedPeers [][]string
	// fullUpdates counts the updates sent to every peer of the account.
	fullUpdates int
	// peerUpdateCtxErrs records the context error each peer update was asked with.
	peerUpdateCtxErrs []error
	// serialBumps counts the network serial increments the manager made.
	serialBumps int
}

func setupManager(t *testing.T) *managerEnv {
	t.Helper()

	repo := exitnodes.NewMockRepository(gomock.NewController(t))
	repo.EXPECT().WithTx(gomock.Any()).Return(repo).AnyTimes()

	env := &managerEnv{repo: repo, store: newTestStore(t)}
	repo.EXPECT().IncrementNetworkSerial(gomock.Any(), testAccountID).
		DoAndReturn(func(context.Context, string) error {
			env.serialBumps++
			return nil
		}).AnyTimes()
	accountManager := &mock_server.MockAccountManager{
		DeletePolicyFunc: func(ctx context.Context, accountID, policyID, userID string) error {
			if env.deletePolicyErr != nil {
				return env.deletePolicyErr
			}
			env.deletedPolicies = append(env.deletedPolicies, policyID)
			return env.store.DeletePolicy(ctx, accountID, policyID)
		},
		StoreEventFunc: func(_ context.Context, initiatorID, targetID, accountID string, activityID activity.ActivityDescriber, meta map[string]any) {
			if accountID == testAccountID {
				env.events = append(env.events, storedEvent{initiatorID: initiatorID, targetID: targetID, activity: activityID, meta: meta})
			}
		},
		ExpandAndUpdateAffectedFunc: func(ctx context.Context, accountID string, snap *affectedpeers.Snapshot, change affectedpeers.Change, reason types.UpdateReason) {
			if accountID == testAccountID {
				env.peerUpdates = append(env.peerUpdates, reason)
				env.peerUpdateCtxErrs = append(env.peerUpdateCtxErrs, ctx.Err())
				env.updatedPeers = append(env.updatedPeers, snap.Expand(ctx, accountID, change))
			}
		},
		UpdateAccountPeersFunc: func(context.Context, string, types.UpdateReason) {
			env.fullUpdates++
		},
	}

	conn := dbtest.NewConn(t)
	env.manager = NewManager(repo, conn, env.store, accountManager, allowAll(t)).(*managerImpl)
	return env
}

func exitNode(name string, peerIDs ...string) *exitnodes.ExitNode {
	node := &exitnodes.ExitNode{Name: name, Enabled: true, AutoApply: true}
	for i, id := range peerIDs {
		node.Peers = append(node.Peers, exitnodes.Peer{PeerID: id, Metric: (i + 1) * 100, Enabled: true})
	}
	return node
}

func storedExitNode(id exitnodes.ID, name string, peerIDs ...string) *exitnodes.ExitNode {
	node := exitNode(name, peerIDs...)
	node.ID = id
	node.AccountID = testAccountID
	node.BindPeers()
	return node
}

func assertStatus(t *testing.T, err error, want status.Type) {
	t.Helper()
	require.Error(t, err)
	s, ok := status.FromError(err)
	require.True(t, ok, "error should be a status error: %v", err)
	assert.Equal(t, want, s.Type(), "unexpected status type for %v", err)
}

func TestManager_CreateStoresBoundExitNode(t *testing.T) {
	env := setupManager(t)
	ctx := context.Background()

	env.repo.EXPECT().ListByAccount(gomock.Any(), db.LockingStrengthNone, testAccountID).
		Return([]*exitnodes.ExitNode{storedExitNode("other", "EU Egress", "peer-a")}, nil)

	var stored *exitnodes.ExitNode
	env.repo.EXPECT().Create(gomock.Any(), gomock.Any()).
		DoAndReturn(func(_ context.Context, node *exitnodes.ExitNode) error {
			stored = node
			return nil
		})

	created, err := env.manager.CreateExitNode(ctx, testAccountID, testUserID, exitNode("US Egress", "peer-c", "peer-d"))
	require.NoError(t, err)

	require.NotNil(t, stored)
	assert.NotEmpty(t, created.ID, "create should generate an ID")
	assert.Equal(t, created.ID, stored.ID)
	assert.Equal(t, testAccountID, stored.AccountID)
	assert.NotEmpty(t, stored.PublicID, "create should generate a public ID")
	assert.NotEqual(t, string(stored.ID), stored.PublicID, "the public ID should be generated separately")
	require.Len(t, stored.Peers, 2)
	for _, p := range stored.Peers {
		assert.Equal(t, created.ID, p.ExitNodeID, "peers should be bound to the new exit node")
		assert.Equal(t, testAccountID, p.AccountID, "peers should carry the account for the unique index")
		assert.NotEmpty(t, p.PublicID, "every peer should get a public ID")
	}
	assert.NotEqual(t, stored.Peers[0].PublicID, stored.Peers[1].PublicID, "peer public IDs should be unique")
	assert.Equal(t, []types.UpdateReason{{Resource: types.UpdateResourceExitNode, Operation: types.UpdateOperationCreate}},
		env.peerUpdates, "create should update peers once")
	require.Len(t, env.updatedPeers, 1)
	assert.ElementsMatch(t, []string{"peer-c", "peer-d"}, env.updatedPeers[0],
		"create should update only the new exit node's peers: no policy reaches it yet")
	assert.Zero(t, env.fullUpdates, "create should not update every peer of the account")
	assert.Equal(t, 1, env.serialBumps, "create should bump the network serial once")
}

func TestManager_UpdateKeepsPublicIDs(t *testing.T) {
	env := setupManager(t)
	ctx := context.Background()

	require.NoError(t, env.store.CreatePolicy(ctx, exitNodePolicy("policy-1", "en-1")))
	require.NoError(t, env.store.CreatePolicy(ctx, exitNodePolicy("policy-2", "en-2")))

	current := storedExitNode("en-1", "EU Egress", "peer-a", "peer-b")
	current.PublicID = "node-public"
	current.Peers[0].PublicID = "peer-a-public"
	current.Peers[1].PublicID = "peer-b-public"
	env.repo.EXPECT().Get(gomock.Any(), gomock.Any(), testAccountID, exitnodes.ID("en-1")).Return(current, nil).Times(2)
	env.repo.EXPECT().ListByAccount(gomock.Any(), db.LockingStrengthNone, testAccountID).Return([]*exitnodes.ExitNode{current}, nil)

	var stored *exitnodes.ExitNode
	env.repo.EXPECT().Update(gomock.Any(), gomock.Any()).
		DoAndReturn(func(_ context.Context, node *exitnodes.ExitNode) error {
			stored = node
			return nil
		})

	// The request drops peer-b, keeps peer-a and adds peer-c. Public IDs sent in the
	// request are ignored.
	update := storedExitNode("en-1", "EU Egress", "peer-a", "peer-c")
	update.PublicID = "from-request"
	update.Peers[1].PublicID = "from-request"
	updated, err := env.manager.UpdateExitNode(ctx, testAccountID, testUserID, update)
	require.NoError(t, err)

	require.NotNil(t, stored)
	assert.Equal(t, "node-public", stored.PublicID, "update should keep the exit node's public ID")
	assert.Equal(t, "node-public", updated.PublicID, "the returned exit node should carry the stored public ID")
	require.Len(t, stored.Peers, 2)
	assert.Equal(t, "peer-a-public", stored.Peers[0].PublicID, "a kept peer should keep its public ID")
	assert.NotEmpty(t, stored.Peers[1].PublicID, "a new peer should get a public ID")
	assert.NotEqual(t, "from-request", stored.Peers[1].PublicID, "a public ID from the request should be ignored")
	assert.NotEqual(t, "peer-b-public", stored.Peers[1].PublicID, "a removed peer's public ID should not be reused")
	assert.Equal(t, []types.UpdateReason{{Resource: types.UpdateResourceExitNode, Operation: types.UpdateOperationUpdate}},
		env.peerUpdates, "update should update peers once")
	require.Len(t, env.updatedPeers, 1)
	assert.ElementsMatch(t, []string{"peer-a", "peer-b", "peer-c", testSourcePeerID}, env.updatedPeers[0],
		"update should reach the old and new exit node peers and the sources of the policy reaching it")
	assert.Zero(t, env.fullUpdates, "update should not update every peer of the account")
	assert.Equal(t, 1, env.serialBumps, "update should bump the network serial once")
}

func TestManager_CreateRejectsInvalidInput(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name string
		node *exitnodes.ExitNode
	}{
		{name: "invalid metric", node: func() *exitnodes.ExitNode {
			n := exitNode("US Egress", "peer-c")
			n.Peers[0].Metric = 0
			return n
		}()},
		{name: "no peers", node: exitNode("US Egress")},
		{name: "unknown peer", node: exitNode("US Egress", "peer-unknown")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The mock has no ListByAccount or Create expectation: invalid input must not reach the repository.
			env := setupManager(t)
			_, err := env.manager.CreateExitNode(ctx, testAccountID, testUserID, tt.node)
			assertStatus(t, err, status.InvalidArgument)
		})
	}
}

func TestManager_CreateConflicts(t *testing.T) {
	ctx := context.Background()
	existing := []*exitnodes.ExitNode{storedExitNode("en-1", "EU Egress", "peer-a")}

	tests := []struct {
		name string
		node *exitnodes.ExitNode
	}{
		{name: "duplicate name ignoring case", node: exitNode("eu EGRESS", "peer-c")},
		{name: "peer already in another exit node", node: exitNode("US Egress", "peer-a")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// No Create expectation: a conflicting exit node must not be written.
			env := setupManager(t)
			env.repo.EXPECT().ListByAccount(gomock.Any(), db.LockingStrengthNone, testAccountID).Return(existing, nil)

			_, err := env.manager.CreateExitNode(ctx, testAccountID, testUserID, tt.node)
			assertStatus(t, err, status.AlreadyExists)
			assert.Empty(t, env.peerUpdates, "a rejected create should not update peers")
			assert.Zero(t, env.serialBumps, "a rejected create should not bump the network serial")
		})
	}
}

func TestManager_UpdateKeepsOwnNameAndPeers(t *testing.T) {
	env := setupManager(t)
	ctx := context.Background()

	current := storedExitNode("en-1", "EU Egress", "peer-a", "peer-b")
	env.repo.EXPECT().Get(gomock.Any(), gomock.Any(), testAccountID, exitnodes.ID("en-1")).Return(current, nil).Times(2)
	env.repo.EXPECT().ListByAccount(gomock.Any(), db.LockingStrengthNone, testAccountID).Return([]*exitnodes.ExitNode{current}, nil)
	env.repo.EXPECT().Update(gomock.Any(), gomock.Any()).Return(nil)

	// Toggling a single flag resends the same name and peers, which must not
	// conflict with the exit node itself.
	update := storedExitNode("en-1", "EU Egress", "peer-a", "peer-b")
	update.Enabled = false
	updated, err := env.manager.UpdateExitNode(ctx, testAccountID, testUserID, update)
	require.NoError(t, err)
	assert.False(t, updated.Enabled)
}

func TestManager_UpdateKeepsDeletedPeer(t *testing.T) {
	env := setupManager(t)
	ctx := context.Background()

	// peer-gone was deleted from the account after it was added to the exit node.
	current := storedExitNode("en-1", "EU Egress", "peer-a", "peer-gone")
	env.repo.EXPECT().Get(gomock.Any(), gomock.Any(), testAccountID, exitnodes.ID("en-1")).Return(current, nil).Times(2)
	env.repo.EXPECT().ListByAccount(gomock.Any(), db.LockingStrengthNone, testAccountID).Return([]*exitnodes.ExitNode{current}, nil)
	env.repo.EXPECT().Update(gomock.Any(), gomock.Any()).Return(nil)

	update := storedExitNode("en-1", "EU Egress", "peer-a", "peer-gone")
	update.AutoApply = false
	_, err := env.manager.UpdateExitNode(ctx, testAccountID, testUserID, update)
	assert.NoError(t, err, "an exit node that lists a deleted peer should stay editable")
}

func TestManager_UpdateRejectsNewUnknownPeer(t *testing.T) {
	env := setupManager(t)

	current := storedExitNode("en-1", "EU Egress", "peer-a")
	env.repo.EXPECT().Get(gomock.Any(), db.LockingStrengthNone, testAccountID, exitnodes.ID("en-1")).Return(current, nil)

	_, err := env.manager.UpdateExitNode(context.Background(), testAccountID, testUserID, storedExitNode("en-1", "EU Egress", "peer-a", "peer-unknown"))
	assertStatus(t, err, status.InvalidArgument)
}

func TestManager_UpdateUnknownExitNode(t *testing.T) {
	env := setupManager(t)

	env.repo.EXPECT().Get(gomock.Any(), db.LockingStrengthNone, testAccountID, exitnodes.ID("missing")).
		Return(nil, exitnodes.NewNotFoundError("missing"))

	_, err := env.manager.UpdateExitNode(context.Background(), testAccountID, testUserID, storedExitNode("missing", "EU Egress", "peer-a"))
	assertStatus(t, err, status.NotFound)
}

func exitNodePolicy(id, exitNodeID string) *types.Policy {
	return &types.Policy{
		ID:        id,
		AccountID: testAccountID,
		Name:      id,
		Enabled:   true,
		Rules: []*types.PolicyRule{{
			ID:                  id,
			PolicyID:            id,
			Enabled:             true,
			Action:              types.PolicyTrafficActionAccept,
			Protocol:            types.PolicyRuleProtocolALL,
			Sources:             []string{testGroupID},
			DestinationResource: types.Resource{ID: exitNodeID, Type: exitnodes.PolicyResourceType},
		}},
	}
}

func TestManager_DeleteRemovesPolicies(t *testing.T) {
	env := setupManager(t)
	ctx := context.Background()

	require.NoError(t, env.store.CreatePolicy(ctx, exitNodePolicy("policy-1", "en-1")))
	require.NoError(t, env.store.CreatePolicy(ctx, exitNodePolicy("policy-2", "en-2")))

	env.repo.EXPECT().Get(gomock.Any(), db.LockingStrengthNone, testAccountID, exitnodes.ID("en-1")).
		Return(storedExitNode("en-1", "EU Egress", "peer-a"), nil).Times(2)

	// A failed policy delete keeps the exit node so the delete can be retried:
	// the mock has no Delete expectation yet.
	env.deletePolicyErr = status.NewPermissionDeniedError()
	err := env.manager.DeleteExitNode(ctx, testAccountID, testUserID, "en-1")
	assertStatus(t, err, status.PermissionDenied)
	assert.Empty(t, env.peerUpdates, "a failed delete should not update peers")
	assert.Zero(t, env.serialBumps, "a failed delete should not bump the network serial")

	env.deletePolicyErr = nil
	env.repo.EXPECT().Delete(gomock.Any(), testAccountID, exitnodes.ID("en-1")).Return(nil)
	require.NoError(t, env.manager.DeleteExitNode(ctx, testAccountID, testUserID, "en-1"))
	assert.Equal(t, []types.UpdateReason{{Resource: types.UpdateResourceExitNode, Operation: types.UpdateOperationDelete}},
		env.peerUpdates, "delete should update peers once")
	require.Len(t, env.updatedPeers, 1)
	assert.ElementsMatch(t, []string{"peer-a"}, env.updatedPeers[0],
		"delete should reach the removed exit node's peers; its policies were deleted and updated their sources")
	assert.Zero(t, env.fullUpdates, "delete should not update every peer of the account")
	assert.Equal(t, 1, env.serialBumps, "delete should bump the network serial once")

	assert.Equal(t, []string{"policy-1"}, env.deletedPolicies, "only the policy targeting the exit node should be deleted")
	_, err = env.store.GetPolicyByID(ctx, store.LockingStrengthNone, testAccountID, "policy-2")
	assert.NoError(t, err, "a policy targeting another exit node must survive")
}

func TestManager_DeleteUnknownExitNode(t *testing.T) {
	env := setupManager(t)

	env.repo.EXPECT().Get(gomock.Any(), db.LockingStrengthNone, testAccountID, exitnodes.ID("missing")).
		Return(nil, exitnodes.NewNotFoundError("missing"))

	err := env.manager.DeleteExitNode(context.Background(), testAccountID, testUserID, "missing")
	assertStatus(t, err, status.NotFound)
	assert.Empty(t, env.deletedPolicies, "no policy should be deleted for an unknown exit node")
}

func TestManager_PermissionDenied(t *testing.T) {
	ctx := context.Background()
	ctrl := gomock.NewController(t)

	perms := permissions.NewMockManager(ctrl)
	perms.EXPECT().
		ValidateUserPermissions(gomock.Any(), testAccountID, testUserID, modules.Routes, operations.Create).
		Return(false, ctx, nil)

	// No repository expectations: a denied request must not touch the database.
	repo := exitnodes.NewMockRepository(ctrl)
	m := NewManager(repo, dbtest.NewConn(t), newTestStore(t), &mock_server.MockAccountManager{}, perms)

	_, err := m.CreateExitNode(ctx, testAccountID, testUserID, exitNode("US Egress", "peer-c"))
	assertStatus(t, err, status.PermissionDenied)
}

func TestManager_WritesStoreActivityEvents(t *testing.T) {
	env := setupManager(t)
	ctx := context.Background()

	env.repo.EXPECT().ListByAccount(gomock.Any(), db.LockingStrengthNone, testAccountID).Return(nil, nil).AnyTimes()
	env.repo.EXPECT().Create(gomock.Any(), gomock.Any()).Return(nil)
	created, err := env.manager.CreateExitNode(ctx, testAccountID, testUserID, exitNode("EU Egress", "peer-a"))
	require.NoError(t, err)

	env.repo.EXPECT().Get(gomock.Any(), gomock.Any(), testAccountID, created.ID).
		Return(storedExitNode(created.ID, "EU Egress", "peer-a"), nil).Times(3)
	env.repo.EXPECT().Update(gomock.Any(), gomock.Any()).Return(nil)
	_, err = env.manager.UpdateExitNode(ctx, testAccountID, testUserID, storedExitNode(created.ID, "EU Egress Renamed", "peer-a"))
	require.NoError(t, err)

	env.repo.EXPECT().Delete(gomock.Any(), testAccountID, created.ID).Return(nil)
	require.NoError(t, env.manager.DeleteExitNode(ctx, testAccountID, testUserID, created.ID))

	require.Len(t, env.events, 3, "each write should store one activity event")
	for i, want := range []struct {
		activity activity.Activity
		name     string
	}{
		{activity.ExitNodeCreated, "EU Egress"},
		{activity.ExitNodeUpdated, "EU Egress Renamed"},
		{activity.ExitNodeDeleted, "EU Egress"},
	} {
		event := env.events[i]
		assert.Equal(t, want.activity, event.activity, "event %d should have the write's activity", i)
		assert.Equal(t, testUserID, event.initiatorID, "event %d should name the user who made the write", i)
		assert.Equal(t, string(created.ID), event.targetID, "event %d should target the exit node", i)
		assert.Equal(t, want.name, event.meta["name"], "event %d should carry the exit node name", i)
	}
}

func TestManager_FailedWriteStoresNoActivityEvent(t *testing.T) {
	env := setupManager(t)

	env.repo.EXPECT().ListByAccount(gomock.Any(), db.LockingStrengthNone, testAccountID).
		Return([]*exitnodes.ExitNode{storedExitNode("other", "EU Egress", "peer-b")}, nil)
	_, err := env.manager.CreateExitNode(context.Background(), testAccountID, testUserID, exitNode("EU Egress", "peer-a"))
	require.Error(t, err)

	assert.Empty(t, env.events, "a rejected write should store no activity event")
}

func TestManager_PeerUpdateOutlivesTheRequest(t *testing.T) {
	env := setupManager(t)

	// The write has committed by the time peers are updated. A client that drops the
	// request then must not stop the peers from getting the change.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	env.manager.updatePeers(ctx, testAccountID, "en-1", types.UpdateOperationUpdate, storedExitNode("en-1", "EU Egress", "peer-a"))

	require.Len(t, env.peerUpdateCtxErrs, 1, "one peer update should be sent")
	assert.NoError(t, env.peerUpdateCtxErrs[0], "the peer update should not carry the request's cancellation")
}
