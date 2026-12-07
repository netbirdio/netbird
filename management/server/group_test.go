package server

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/exp/maps"

	nbdns "github.com/netbirdio/netbird/dns"
	agentNetworkTypes "github.com/netbirdio/netbird/management/internals/modules/agentnetwork/types"
	rpservice "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/groups"
	"github.com/netbirdio/netbird/management/server/networks"
	"github.com/netbirdio/netbird/management/server/networks/resources"
	resourceTypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
	"github.com/netbirdio/netbird/management/server/networks/routers"
	routerTypes "github.com/netbirdio/netbird/management/server/networks/routers/types"
	networkTypes "github.com/netbirdio/netbird/management/server/networks/types"
	peer2 "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/route"
	"github.com/netbirdio/netbird/shared/management/status"
)

const (
	groupAdminUserID = "testingAdminUser"
)

func TestDefaultAccountManager_CreateGroup(t *testing.T) {
	am, _ := createManagerWithNetworkMapStore(t)

	_, account, err := initTestGroupAccount(am)
	if err != nil {
		t.Fatalf("failed to init testing account: %s", err)
	}
	for _, group := range account.Groups {
		group.Issued = types.GroupIssuedIntegration
		group.ID = uuid.New().String()
		err = am.CreateGroup(context.Background(), account.Id, groupAdminUserID, group)
		if err != nil {
			t.Errorf("should allow to create %s groups", types.GroupIssuedIntegration)
		}
	}

	for _, group := range account.Groups {
		group.Issued = types.GroupIssuedJWT
		group.ID = uuid.New().String()
		err = am.CreateGroup(context.Background(), account.Id, groupAdminUserID, group)
		if err != nil {
			t.Errorf("should allow to create %s groups", types.GroupIssuedJWT)
		}
	}
	for _, group := range account.Groups {
		group.Issued = types.GroupIssuedAPI
		group.ID = ""
		err = am.CreateGroup(context.Background(), account.Id, groupAdminUserID, group)
		if err == nil {
			t.Errorf("should not create api group with the same name, %s", group.Name)
		}
	}
}

func TestDefaultAccountManager_BatchGroupChangesStoreEvents(t *testing.T) {
	t.Setenv("NB_EVENT_ACTIVITY_LOG_ENABLED", "true")

	am, _ := createManagerWithNetworkMapStore(t)

	_, account, err := initTestGroupAccount(am)
	require.NoError(t, err)

	group := &types.Group{ID: "grp-batch", Name: "Batch group", Issued: types.GroupIssuedAPI}
	err = am.CreateGroups(context.Background(), account.Id, groupAdminUserID, []*types.Group{group})
	require.NoError(t, err)

	renamed := &types.Group{ID: group.ID, Name: "Batch group renamed", Issued: types.GroupIssuedAPI}
	err = am.UpdateGroups(context.Background(), account.Id, groupAdminUserID, []*types.Group{renamed})
	require.NoError(t, err)

	hasEvent := func(code activity.Activity) bool {
		events, err := am.eventStore.Get(context.Background(), account.Id, 0, 100, true)
		if err != nil {
			return false
		}
		for _, event := range events {
			if event.Activity == code && event.TargetID == group.ID {
				return true
			}
		}
		return false
	}

	assert.Eventually(t, func() bool { return hasEvent(activity.GroupCreated) }, time.Second, 10*time.Millisecond,
		"CreateGroups should store a group created event")
	assert.Eventually(t, func() bool { return hasEvent(activity.GroupUpdated) }, time.Second, 10*time.Millisecond,
		"UpdateGroups should store a group updated event on rename")
}

func TestDefaultAccountManager_DeleteGroup(t *testing.T) {
	am, _ := createManagerWithNetworkMapStore(t)
	_, account, err := initTestGroupAccount(am)
	if err != nil {
		t.Fatalf("failed to init testing account: %s", err)
	}

	testCases := []struct {
		name           string
		groupID        string
		expectedReason string
	}{
		{
			"route",
			"grp-for-route",
			"route",
		},
		{
			"route with peer groups",
			"grp-for-route2",
			"route",
		},
		{
			"name server groups",
			"grp-for-name-server-grp",
			"name server groups",
		},
		{
			"policy",
			"grp-for-policies",
			"policy",
		},
		{
			"setup keys",
			"grp-for-keys",
			"setup key",
		},
		{
			"users",
			"grp-for-users",
			"user",
		},
		{
			"integration",
			"grp-for-integration",
			"only service users with admin power can delete integration group",
		},
		{
			"agent network policy",
			"grp-for-agent-network-policy",
			"agent network policy",
		},
		{
			"agent network budget rule",
			"grp-for-agent-network-budget-rule",
			"agent network budget rule",
		},
		{
			"reverse proxy private service access group",
			"grp-for-rp-private",
			"reverse proxy service",
		},
		{
			"reverse proxy bearer distribution group",
			"grp-for-rp-bearer",
			"reverse proxy service",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			err = am.DeleteGroup(context.Background(), account.Id, groupAdminUserID, testCase.groupID)
			if err == nil {
				t.Errorf("delete %s group successfully", testCase.groupID)
				return
			}

			group, getErr := am.GetGroup(context.Background(), account.Id, testCase.groupID, groupAdminUserID)
			if getErr != nil {
				t.Errorf("group %s should still exist after failed deletion: %s", testCase.groupID, getErr)
				return
			}
			if group == nil {
				t.Errorf("group %s was deleted despite the failed deletion", testCase.groupID)
				return
			}

			var sErr *status.Error
			if errors.As(err, &sErr) {
				if sErr.Message != testCase.expectedReason {
					t.Errorf("invalid error case: %s, expected: %s", sErr.Message, testCase.expectedReason)
				}
				return
			}

			var gErr *GroupLinkError
			ok := errors.As(err, &gErr)
			if !ok {
				t.Error("invalid error type")
				return
			}
			if gErr.Resource != testCase.expectedReason {
				t.Errorf("invalid error case: %s, expected: %s", gErr.Resource, testCase.expectedReason)
			}
		})
	}
}

func TestDefaultAccountManager_DeleteGroups(t *testing.T) {
	am, _ := createManagerWithNetworkMapStore(t)

	manager, account, err := initTestGroupAccount(am)
	assert.NoError(t, err, "Failed to init testing account")

	groups := make([]*types.Group, 10)
	for i := 0; i < 10; i++ {
		groups[i] = &types.Group{
			ID:        fmt.Sprintf("group-%d", i+1),
			AccountID: account.Id,
			Name:      fmt.Sprintf("group-%d", i+1),
			Issued:    types.GroupIssuedAPI,
		}
	}

	err = manager.CreateGroups(context.Background(), account.Id, groupAdminUserID, groups)
	assert.NoError(t, err, "Failed to save test groups")

	testCases := []struct {
		name               string
		groupIDs           []string
		expectedReasons    []string
		expectedDeleted    []string
		expectedNotDeleted []string
	}{
		{
			name:            "route",
			groupIDs:        []string{"grp-for-route"},
			expectedReasons: []string{"route"},
		},
		{
			name:            "route with peer groups",
			groupIDs:        []string{"grp-for-route2"},
			expectedReasons: []string{"route"},
		},
		{
			name:            "name server groups",
			groupIDs:        []string{"grp-for-name-server-grp"},
			expectedReasons: []string{"name server groups"},
		},
		{
			name:            "policy",
			groupIDs:        []string{"grp-for-policies"},
			expectedReasons: []string{"policy"},
		},
		{
			name:            "setup keys",
			groupIDs:        []string{"grp-for-keys"},
			expectedReasons: []string{"setup key"},
		},
		{
			name:            "users",
			groupIDs:        []string{"grp-for-users"},
			expectedReasons: []string{"user"},
		},
		{
			name:            "integration",
			groupIDs:        []string{"grp-for-integration"},
			expectedReasons: []string{"only service users with admin power can delete integration group"},
		},
		{
			name:            "agent network policy",
			groupIDs:        []string{"grp-for-agent-network-policy"},
			expectedReasons: []string{"agent network policy"},
		},
		{
			name:               "agent network budget rule",
			groupIDs:           []string{"grp-for-agent-network-budget-rule"},
			expectedReasons:    []string{"agent network budget rule"},
			expectedNotDeleted: []string{"grp-for-agent-network-budget-rule"},
		},
		{
			name:               "reverse proxy services",
			groupIDs:           []string{"grp-for-rp-private", "grp-for-rp-bearer"},
			expectedReasons:    []string{"reverse proxy service", "reverse proxy service"},
			expectedNotDeleted: []string{"grp-for-rp-private", "grp-for-rp-bearer"},
		},
		{
			name:            "successfully delete multiple groups",
			groupIDs:        []string{"group-1", "group-2"},
			expectedDeleted: []string{"group-1", "group-2"},
		},
		{
			name:            "delete non-existent group",
			groupIDs:        []string{"non-existent-group"},
			expectedReasons: []string{"group: non-existent-group not found"},
		},
		{
			name:               "delete multiple groups with mixed results",
			groupIDs:           []string{"group-3", "grp-for-policies", "group-4", "grp-for-users"},
			expectedReasons:    []string{"policy", "user"},
			expectedDeleted:    []string{"group-3", "group-4"},
			expectedNotDeleted: []string{"grp-for-policies", "grp-for-users"},
		},
		{
			name:               "delete groups with multiple errors",
			groupIDs:           []string{"grp-for-policies", "grp-for-users"},
			expectedReasons:    []string{"policy", "user"},
			expectedNotDeleted: []string{"grp-for-policies", "grp-for-users"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err = am.DeleteGroups(context.Background(), account.Id, groupAdminUserID, tc.groupIDs)
			if len(tc.expectedReasons) > 0 {
				assert.Error(t, err)
				var foundExpectedErrors int

				wrappedErr, ok := err.(interface{ Unwrap() []error })
				assert.Equal(t, ok, true)

				for _, e := range wrappedErr.Unwrap() {
					var sErr *status.Error
					if errors.As(e, &sErr) {
						assert.Contains(t, tc.expectedReasons, sErr.Message, "unexpected error message")
						foundExpectedErrors++
					}

					var gErr *GroupLinkError
					if errors.As(e, &gErr) {
						assert.Contains(t, tc.expectedReasons, gErr.Resource, "unexpected error resource")
						foundExpectedErrors++
					}
				}
				assert.Equal(t, len(tc.expectedReasons), foundExpectedErrors, "not all expected errors were found")
			} else {
				assert.NoError(t, err)
			}

			for _, groupID := range tc.expectedDeleted {
				_, err := am.GetGroup(context.Background(), account.Id, groupID, groupAdminUserID)
				assert.Error(t, err, "group should have been deleted: %s", groupID)
			}

			for _, groupID := range tc.expectedNotDeleted {
				group, err := am.GetGroup(context.Background(), account.Id, groupID, groupAdminUserID)
				assert.NoError(t, err, "group should not have been deleted: %s", groupID)
				assert.NotNil(t, group, "group should exist: %s", groupID)
			}
		})
	}
}

func TestDefaultAccountManager_DeleteGroupUnlinkedFromReverseProxyService(t *testing.T) {
	am, _ := createManagerWithNetworkMapStore(t)
	_, account, err := initTestGroupAccount(am)
	require.NoError(t, err, "Failed to init testing account")

	deletableGroups := []*types.Group{
		{
			ID:        "grp-rp-bearer-disabled",
			AccountID: account.Id,
			Name:      "Group only in a disabled bearer auth",
			Issued:    types.GroupIssuedAPI,
			Peers:     make([]string, 0),
		},
		{
			ID:        "grp-rp-nonprivate-access",
			AccountID: account.Id,
			Name:      "Group only in a non-private service's access groups",
			Issued:    types.GroupIssuedAPI,
			Peers:     make([]string, 0),
		},
	}
	for _, group := range deletableGroups {
		require.NoError(t, am.CreateGroup(context.Background(), account.Id, groupAdminUserID, group))
	}

	// Disabled bearer auth and stale access groups on a non-private service
	// are inert configuration and must not block group deletion.
	services := []*rpservice.Service{
		{
			ID:        "rp-svc-bearer-disabled",
			AccountID: account.Id,
			Domain:    "bearer-disabled.services.example.com",
			Auth: rpservice.AuthConfig{
				BearerAuth: &rpservice.BearerAuthConfig{
					Enabled:            false,
					DistributionGroups: []string{"grp-rp-bearer-disabled"},
				},
			},
		},
		{
			ID:           "rp-svc-nonprivate-access",
			AccountID:    account.Id,
			Domain:       "nonprivate.services.example.com",
			Private:      false,
			AccessGroups: []string{"grp-rp-nonprivate-access"},
		},
	}
	for _, svc := range services {
		require.NoError(t, am.Store.CreateService(context.Background(), svc))
	}

	for _, group := range deletableGroups {
		err = am.DeleteGroup(context.Background(), account.Id, groupAdminUserID, group.ID)
		assert.NoError(t, err, "group %s is not referenced by an active reverse proxy gate and should be deletable", group.ID)
	}
}

func TestDefaultAccountManager_DeleteGroupLinkedToFlowGroup(t *testing.T) {
	am, _ := createManagerWithNetworkMapStore(t)

	ctrl := gomock.NewController(t)
	settingsMock := settings.NewMockManager(ctrl)
	settingsMock.EXPECT().
		GetExtraSettings(gomock.Any(), gomock.Any()).
		Return(&types.ExtraSettings{FlowGroups: []string{"grp-for-flow"}}, nil).
		AnyTimes()
	settingsMock.EXPECT().
		UpdateExtraSettings(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		Return(false, nil).
		AnyTimes()
	am.settingsManager = settingsMock

	_, account, err := initTestGroupAccount(am)
	require.NoError(t, err)

	grp := &types.Group{
		ID:        "grp-for-flow",
		AccountID: account.Id,
		Name:      "Group for flow",
		Issued:    types.GroupIssuedAPI,
		Peers:     make([]string, 0),
	}
	require.NoError(t, am.CreateGroup(context.Background(), account.Id, groupAdminUserID, grp))

	err = am.DeleteGroup(context.Background(), account.Id, groupAdminUserID, "grp-for-flow")
	require.Error(t, err)

	var gErr *GroupLinkError
	require.ErrorAs(t, err, &gErr)
	assert.Equal(t, "settings", gErr.Resource)
	assert.Equal(t, "traffic event logging", gErr.Name)

	group, err := am.GetGroup(context.Background(), account.Id, "grp-for-flow", groupAdminUserID)
	require.NoError(t, err)
	assert.NotNil(t, group)

	regularGrp := &types.Group{
		ID:        "grp-regular",
		AccountID: account.Id,
		Name:      "Regular group",
		Issued:    types.GroupIssuedAPI,
		Peers:     make([]string, 0),
	}
	err = am.CreateGroup(context.Background(), account.Id, groupAdminUserID, regularGrp)
	require.NoError(t, err)

	err = am.DeleteGroups(context.Background(), account.Id, groupAdminUserID, []string{"grp-for-flow", "grp-regular"})
	require.Error(t, err)

	group, err = am.GetGroup(context.Background(), account.Id, "grp-for-flow", groupAdminUserID)
	require.NoError(t, err)
	assert.NotNil(t, group)

	_, err = am.GetGroup(context.Background(), account.Id, "grp-regular", groupAdminUserID)
	assert.Error(t, err)
}

func initTestGroupAccount(am *DefaultAccountManager) (*DefaultAccountManager, *types.Account, error) {
	accountID := "testingAcc"
	domain := "example.com"

	groupForRoute := &types.Group{
		ID:        "grp-for-route",
		AccountID: "account-id",
		Name:      "Group for route",
		Issued:    types.GroupIssuedAPI,
		Peers:     make([]string, 0),
	}

	groupForRoute2 := &types.Group{
		ID:        "grp-for-route2",
		AccountID: "account-id",
		Name:      "Group for route",
		Issued:    types.GroupIssuedAPI,
		Peers:     make([]string, 0),
	}

	groupForNameServerGroups := &types.Group{
		ID:        "grp-for-name-server-grp",
		AccountID: "account-id",
		Name:      "Group for name server groups",
		Issued:    types.GroupIssuedAPI,
		Peers:     make([]string, 0),
	}

	groupForPolicies := &types.Group{
		ID:        "grp-for-policies",
		AccountID: "account-id",
		Name:      "Group for policies",
		Issued:    types.GroupIssuedAPI,
		Peers:     make([]string, 0),
	}

	groupForSetupKeys := &types.Group{
		ID:        "grp-for-keys",
		AccountID: "account-id",
		Name:      "Group for setup keys",
		Issued:    types.GroupIssuedAPI,
		Peers:     make([]string, 0),
	}

	groupForUsers := &types.Group{
		ID:        "grp-for-users",
		AccountID: "account-id",
		Name:      "Group for users",
		Issued:    types.GroupIssuedAPI,
		Peers:     make([]string, 0),
	}

	groupForIntegration := &types.Group{
		ID:        "grp-for-integration",
		AccountID: "account-id",
		Name:      "Group for users integration",
		Issued:    types.GroupIssuedIntegration,
		Peers:     make([]string, 0),
	}

	groupForAgentNetworkPolicy := &types.Group{
		ID:        "grp-for-agent-network-policy",
		AccountID: "account-id",
		Name:      "Group for agent network policies",
		Issued:    types.GroupIssuedAPI,
		Peers:     make([]string, 0),
	}

	groupForAgentNetworkBudgetRule := &types.Group{
		ID:        "grp-for-agent-network-budget-rule",
		AccountID: "account-id",
		Name:      "Group for agent network budget rules",
		Issued:    types.GroupIssuedAPI,
		Peers:     make([]string, 0),
	}

	groupForRPPrivate := &types.Group{
		ID:        "grp-for-rp-private",
		AccountID: "account-id",
		Name:      "Group for private reverse proxy service",
		Issued:    types.GroupIssuedAPI,
		Peers:     make([]string, 0),
	}

	groupForRPBearer := &types.Group{
		ID:        "grp-for-rp-bearer",
		AccountID: "account-id",
		Name:      "Group for bearer reverse proxy service",
		Issued:    types.GroupIssuedAPI,
		Peers:     make([]string, 0),
	}

	routeResource := &route.Route{
		ID:     "example route",
		Groups: []string{groupForRoute.ID},
	}

	routePeerGroupResource := &route.Route{
		ID:         "example route with peer groups",
		PeerGroups: []string{groupForRoute2.ID},
	}

	nameServerGroup := &nbdns.NameServerGroup{
		ID:     "example name server group",
		Groups: []string{groupForNameServerGroups.ID},
	}

	policy := &types.Policy{
		ID: "example policy",
		Rules: []*types.PolicyRule{
			{
				ID:           "example policy rule",
				Destinations: []string{groupForPolicies.ID},
			},
		},
	}

	setupKey := &types.SetupKey{
		Id:         "example setup key",
		AutoGroups: []string{groupForSetupKeys.ID},
		UpdatedAt:  time.Now(),
	}

	user := &types.User{
		Id:         "example user",
		AutoGroups: []string{groupForUsers.ID},
	}
	account := newAccountWithId(context.Background(), accountID, groupAdminUserID, domain, "", "", false)
	account.Routes[routeResource.ID] = routeResource
	account.Routes[routePeerGroupResource.ID] = routePeerGroupResource
	account.NameServerGroups[nameServerGroup.ID] = nameServerGroup
	account.Policies = append(account.Policies, policy)
	account.SetupKeys[setupKey.Id] = setupKey
	account.Users[user.Id] = user

	err := am.Store.SaveAccount(context.Background(), account)
	if err != nil {
		return nil, nil, err
	}

	_ = am.CreateGroup(context.Background(), accountID, groupAdminUserID, groupForRoute)
	_ = am.CreateGroup(context.Background(), accountID, groupAdminUserID, groupForRoute2)
	_ = am.CreateGroup(context.Background(), accountID, groupAdminUserID, groupForNameServerGroups)
	_ = am.CreateGroup(context.Background(), accountID, groupAdminUserID, groupForPolicies)
	_ = am.CreateGroup(context.Background(), accountID, groupAdminUserID, groupForSetupKeys)
	_ = am.CreateGroup(context.Background(), accountID, groupAdminUserID, groupForUsers)
	_ = am.CreateGroup(context.Background(), accountID, groupAdminUserID, groupForIntegration)
	_ = am.CreateGroup(context.Background(), accountID, groupAdminUserID, groupForAgentNetworkPolicy)
	_ = am.CreateGroup(context.Background(), accountID, groupAdminUserID, groupForAgentNetworkBudgetRule)
	_ = am.CreateGroup(context.Background(), accountID, groupAdminUserID, groupForRPPrivate)
	_ = am.CreateGroup(context.Background(), accountID, groupAdminUserID, groupForRPBearer)

	agentNetworkPolicy := &agentNetworkTypes.Policy{
		ID:           "example agent network policy",
		AccountID:    accountID,
		Name:         "Example agent network policy",
		Enabled:      true,
		SourceGroups: []string{groupForAgentNetworkPolicy.ID},
	}
	if err := am.Store.SaveAgentNetworkPolicy(context.Background(), agentNetworkPolicy); err != nil {
		return nil, nil, err
	}

	budgetRuleDecoy := agentNetworkTypes.NewAccountBudgetRule(accountID)
	budgetRuleDecoy.Name = "Unrelated agent network budget rule"
	budgetRuleDecoy.TargetGroups = []string{"unrelated-group"}
	if err := am.Store.SaveAgentNetworkBudgetRule(context.Background(), budgetRuleDecoy); err != nil {
		return nil, nil, err
	}

	budgetRule := agentNetworkTypes.NewAccountBudgetRule(accountID)
	budgetRule.Name = "Example agent network budget rule"
	budgetRule.TargetGroups = []string{groupForAgentNetworkBudgetRule.ID}
	if err := am.Store.SaveAgentNetworkBudgetRule(context.Background(), budgetRule); err != nil {
		return nil, nil, err
	}

	// The decoy services are created first so the linkage check has to scan
	// past services that do not reference the groups under test.
	rpServices := []*rpservice.Service{
		{
			ID:           "rp-svc-private-decoy",
			AccountID:    accountID,
			Domain:       "private-decoy.services.example.com",
			Private:      true,
			AccessGroups: []string{"unrelated-group"},
		},
		{
			ID:        "rp-svc-bearer-decoy",
			AccountID: accountID,
			Domain:    "bearer-decoy.services.example.com",
			Auth: rpservice.AuthConfig{
				BearerAuth: &rpservice.BearerAuthConfig{
					Enabled:            true,
					DistributionGroups: []string{"unrelated-group"},
				},
			},
		},
		{
			ID:           "rp-svc-private",
			AccountID:    accountID,
			Domain:       "private.services.example.com",
			Private:      true,
			AccessGroups: []string{groupForRPPrivate.ID},
		},
		{
			ID:        "rp-svc-bearer",
			AccountID: accountID,
			Domain:    "bearer.services.example.com",
			Auth: rpservice.AuthConfig{
				BearerAuth: &rpservice.BearerAuthConfig{
					Enabled:            true,
					DistributionGroups: []string{groupForRPBearer.ID},
				},
			},
		},
	}
	for _, svc := range rpServices {
		if err := am.Store.CreateService(context.Background(), svc); err != nil {
			return nil, nil, err
		}
	}

	acc, err := am.Store.GetAccount(context.Background(), account.Id)
	if err != nil {
		return nil, nil, err
	}
	return am, acc, nil
}

func TestGroupAccountPeersUpdate(t *testing.T) {
	runPeerUpdateTest(t, func(t *testing.T) {
		manager, updateManager, account, peer1, peer2, peer3 := setupNetworkMapTest(t)

		g := []*types.Group{
			{
				ID:    "groupA",
				Name:  "GroupA",
				Peers: []string{peer1.ID, peer2.ID},
			},
			{
				ID:    "groupB",
				Name:  "GroupB",
				Peers: []string{},
			},
			{
				ID:    "groupC",
				Name:  "GroupC",
				Peers: []string{peer1.ID, peer3.ID},
			},
			{
				ID:    "groupD",
				Name:  "GroupD",
				Peers: []string{},
			},
			{
				ID:    "groupE",
				Name:  "GroupE",
				Peers: []string{peer2.ID},
			},
		}
		for _, group := range g {
			err := manager.CreateGroup(context.Background(), account.Id, userID, group)
			assert.NoError(t, err)
		}

		updMsg := updateManager.CreateChannel(context.Background(), peer1.ID)
		t.Cleanup(func() {
			updateManager.CloseChannel(context.Background(), peer1.ID)
		})

		// Saving a group that is not linked to any resource should not update account peers
		step(t, "saving unlinked group", func(t *testing.T) {
			settleAffectedUpdates(updMsg)

			done := make(chan struct{})
			go func() {
				peerShouldNotReceiveUpdate(t, updMsg)
				close(done)
			}()

			err := manager.UpdateGroup(context.Background(), account.Id, userID, &types.Group{
				ID:    "groupB",
				Name:  "GroupB",
				Peers: []string{peer1.ID, peer2.ID},
			})
			assert.NoError(t, err)

			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("timeout waiting for peerShouldNotReceiveUpdate")
			}
		})

		// Adding a peer to a group that is not linked to any resource should not update account peers
		// and not send peer update
		step(t, "adding peer to unlinked group", func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				peerShouldNotReceiveUpdate(t, updMsg)
				close(done)
			}()

			err := manager.GroupAddPeer(context.Background(), account.Id, "groupB", peer3.ID)
			assert.NoError(t, err)

			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("timeout waiting for peerShouldNotReceiveUpdate")
			}
		})

		// Removing a peer from a group that is not linked to any resource should not update account peers
		// and not send peer update
		step(t, "removing peer from unliked group", func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				peerShouldNotReceiveUpdate(t, updMsg)
				close(done)
			}()

			err := manager.GroupDeletePeer(context.Background(), account.Id, "groupB", peer3.ID)
			assert.NoError(t, err)

			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("timeout waiting for peerShouldNotReceiveUpdate")
			}
		})

		// Deleting group should not update account peers and not send peer update
		step(t, "deleting group", func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				peerShouldNotReceiveUpdate(t, updMsg)
				close(done)
			}()

			err := manager.DeleteGroup(context.Background(), account.Id, userID, "groupB")
			assert.NoError(t, err)

			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("timeout waiting for peerShouldNotReceiveUpdate")
			}
		})

		// adding a group to policy
		_, err := manager.SavePolicy(context.Background(), account.Id, userID, &types.Policy{
			Enabled: true,
			Rules: []*types.PolicyRule{
				{
					Enabled:       true,
					Sources:       []string{"groupA"},
					Destinations:  []string{"groupA"},
					Bidirectional: true,
					Action:        types.PolicyTrafficActionAccept,
				},
			},
		}, true)
		assert.NoError(t, err)

		// Saving a group linked to policy should update account peers and send peer update
		step(t, "saving linked group to policy", func(t *testing.T) {
			settleAffectedUpdates(updMsg)

			done := make(chan struct{})
			go func() {
				peerShouldReceiveUpdate(t, updMsg)
				close(done)
			}()

			// Renamed so the save is a real change; identical saves are skipped.
			err := manager.UpdateGroup(context.Background(), account.Id, userID, &types.Group{
				ID:    "groupA",
				Name:  "GroupA-renamed",
				Peers: []string{peer1.ID, peer2.ID},
			})
			assert.NoError(t, err)

			select {
			case <-done:
			case <-time.After(peerUpdateTimeout):
				t.Error("timeout waiting for peerShouldReceiveUpdate")
			}
		})

		// Saving a linked group unchanged, peers in a different order, must not write
		// or send peer update
		step(t, "saving unchanged linked group", func(t *testing.T) {
			settleAffectedUpdates(updMsg)
			before, err := manager.Store.GetAccountNetwork(context.Background(), store.LockingStrengthNone, account.Id)
			require.NoError(t, err)

			err = manager.UpdateGroup(context.Background(), account.Id, userID, &types.Group{
				ID:    "groupA",
				Name:  "GroupA-renamed",
				Peers: []string{peer2.ID, peer1.ID},
			})
			assert.NoError(t, err)

			time.Sleep(peerUpdateSettleTime)
			synctest.Wait()
			assert.Empty(t, updMsg, "peer must not receive an update")

			after, err := manager.Store.GetAccountNetwork(context.Background(), store.LockingStrengthNone, account.Id)
			require.NoError(t, err)
			assert.Equal(t, before.Serial, after.Serial, "network serial must not change")
		})

		// Saving a linked group unchanged through the batch update must not write
		// or send peer update
		step(t, "saving unchanged linked group in batch", func(t *testing.T) {
			settleAffectedUpdates(updMsg)
			before, err := manager.Store.GetAccountNetwork(context.Background(), store.LockingStrengthNone, account.Id)
			require.NoError(t, err)

			err = manager.UpdateGroups(context.Background(), account.Id, userID, []*types.Group{{
				ID:    "groupA",
				Name:  "GroupA-renamed",
				Peers: []string{peer1.ID, peer2.ID},
			}})
			assert.NoError(t, err)

			time.Sleep(peerUpdateSettleTime)
			synctest.Wait()
			assert.Empty(t, updMsg, "peer must not receive an update")

			after, err := manager.Store.GetAccountNetwork(context.Background(), store.LockingStrengthNone, account.Id)
			require.NoError(t, err)
			assert.Equal(t, before.Serial, after.Serial, "network serial must not change")
		})

		// adding peer to a used group should update account peers and send peer update
		step(t, "adding peer to linked group", func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				peerShouldReceiveUpdate(t, updMsg)
				close(done)
			}()

			err := manager.GroupAddPeer(context.Background(), account.Id, "groupA", peer3.ID)
			assert.NoError(t, err)

			select {
			case <-done:
			case <-time.After(peerUpdateTimeout):
				t.Error("timeout waiting for peerShouldReceiveUpdate")
			}
		})

		// removing peer from a linked group should update account peers and send peer update
		step(t, "removing peer from linked group", func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				peerShouldReceiveUpdate(t, updMsg)
				close(done)
			}()

			err := manager.GroupDeletePeer(context.Background(), account.Id, "groupA", peer3.ID)
			assert.NoError(t, err)

			select {
			case <-done:
			case <-time.After(peerUpdateTimeout):
				t.Error("timeout waiting for peerShouldReceiveUpdate")
			}
		})

		// Saving a group linked to name server group should update account peers and send peer update
		step(t, "saving group linked to name server group", func(t *testing.T) {
			_, err = manager.CreateNameServerGroup(
				context.Background(), account.Id, "nsGroup", "nsGroup", []nbdns.NameServer{{
					IP:     netip.MustParseAddr("1.1.1.1"),
					NSType: nbdns.UDPNameServerType,
					Port:   nbdns.DefaultDNSPort,
				}},
				[]string{"groupC"},
				true, nil, true, userID, false,
			)
			assert.NoError(t, err)

			settleAffectedUpdates(updMsg)

			done := make(chan struct{})
			go func() {
				peerShouldReceiveUpdate(t, updMsg)
				close(done)
			}()

			// Renamed so the save is a real change; identical saves are skipped.
			err := manager.UpdateGroup(context.Background(), account.Id, userID, &types.Group{
				ID:    "groupC",
				Name:  "GroupC-renamed",
				Peers: []string{peer1.ID, peer3.ID},
			})
			assert.NoError(t, err)

			select {
			case <-done:
			case <-time.After(peerUpdateTimeout):
				t.Error("timeout waiting for peerShouldReceiveUpdate")
			}
		})

		// Saving a group linked to route should update account peers and send peer update
		step(t, "saving group linked to route", func(t *testing.T) {
			newRoute := route.Route{
				ID:          "route",
				Network:     netip.MustParsePrefix("192.168.0.0/16"),
				NetID:       "superNet",
				NetworkType: route.IPv4Network,
				PeerGroups:  []string{"groupA"},
				Description: "super",
				Masquerade:  false,
				Metric:      9999,
				Enabled:     true,
				Groups:      []string{"groupC"},
			}
			_, err := manager.CreateRoute(
				context.Background(), account.Id, newRoute.Network, newRoute.NetworkType, newRoute.Domains, newRoute.Peer,
				newRoute.PeerGroups, newRoute.Description, newRoute.NetID, newRoute.Masquerade, newRoute.Metric,
				newRoute.Groups, []string{}, true, userID, newRoute.KeepRoute, newRoute.SkipAutoApply,
			)
			require.NoError(t, err)

			settleAffectedUpdates(updMsg)

			done := make(chan struct{})
			go func() {
				peerShouldReceiveUpdate(t, updMsg)
				close(done)
			}()

			err = manager.UpdateGroup(context.Background(), account.Id, userID, &types.Group{
				ID:    "groupA",
				Name:  "GroupA",
				Peers: []string{peer1.ID, peer2.ID, peer3.ID},
			})
			assert.NoError(t, err)

			select {
			case <-done:
			case <-time.After(peerUpdateTimeout):
				t.Error("timeout waiting for peerShouldReceiveUpdate")
			}
		})

		// Saving a group linked to dns settings should update account peers and send peer update
		step(t, "saving group linked to dns settings", func(t *testing.T) {
			err := manager.SaveDNSSettings(context.Background(), account.Id, userID, &types.DNSSettings{
				DisabledManagementGroups: []string{"groupD"},
			})
			assert.NoError(t, err)

			settleAffectedUpdates(updMsg)

			done := make(chan struct{})
			go func() {
				peerShouldReceiveUpdate(t, updMsg)
				close(done)
			}()

			err = manager.UpdateGroup(context.Background(), account.Id, userID, &types.Group{
				ID:    "groupD",
				Name:  "GroupD",
				Peers: []string{peer1.ID},
			})
			assert.NoError(t, err)

			select {
			case <-done:
			case <-time.After(peerUpdateTimeout):
				t.Error("timeout waiting for peerShouldReceiveUpdate")
			}
		})

		// Saving a group linked to network router should update account peers and send peer update
		step(t, "saving group linked to network router", func(t *testing.T) {
			permissionsManager := permissions.NewManager(manager.Store)
			groupsManager := groups.NewManager(manager.Store, permissionsManager, manager)
			resourcesManager := resources.NewManager(manager.Store, permissionsManager, groupsManager, manager, manager.serviceManager)
			routersManager := routers.NewManager(manager.Store, permissionsManager, manager)
			networksManager := networks.NewManager(manager.Store, permissionsManager, resourcesManager, routersManager, manager)

			network, err := networksManager.CreateNetwork(context.Background(), userID, &networkTypes.Network{
				ID:          "network_test",
				AccountID:   account.Id,
				Name:        "network_test",
				Description: "",
			})
			require.NoError(t, err)

			_, err = routersManager.CreateRouter(context.Background(), userID, &routerTypes.NetworkRouter{
				ID:         "router_test",
				NetworkID:  network.ID,
				AccountID:  account.Id,
				PeerGroups: []string{"groupE"},
				Masquerade: true,
				Metric:     9999,
				Enabled:    true,
			})
			require.NoError(t, err)

			resource, err := resourcesManager.CreateResource(context.Background(), userID, &resourceTypes.NetworkResource{
				AccountID: account.Id,
				NetworkID: network.ID,
				Name:      "resource_test",
				Address:   "10.20.30.0/24",
				Enabled:   true,
			})
			require.NoError(t, err)

			_, err = manager.SavePolicy(context.Background(), account.Id, userID, peerToResourcePolicyByResource("groupA", resource.ID), true)
			require.NoError(t, err)

			settleAffectedUpdates(updMsg)

			done := make(chan struct{})
			go func() {
				peerShouldReceiveUpdate(t, updMsg)
				close(done)
			}()

			err = manager.UpdateGroup(context.Background(), account.Id, userID, &types.Group{
				ID:    "groupE",
				Name:  "GroupE",
				Peers: []string{peer2.ID, peer3.ID},
			})
			assert.NoError(t, err)

			select {
			case <-done:
			case <-time.After(peerUpdateTimeout):
				t.Error("timeout waiting for peerShouldReceiveUpdate")
			}
		})
	})
}

func Test_AddPeerToGroup(t *testing.T) {
	manager, _ := createManagerWithNetworkMapStore(t)

	accountID := "testaccount"
	userID := "testuser"

	acc, err := createAccount(manager, accountID, userID, "domain.com")
	if err != nil {
		t.Fatal("error creating account")
		return
	}

	const totalPeers = 1000

	var wg sync.WaitGroup
	errs := make(chan error, totalPeers)
	start := make(chan struct{})
	for i := 0; i < totalPeers; i++ {
		wg.Add(1)

		go func(i int) {
			defer wg.Done()

			<-start

			err = manager.Store.AddPeerToGroup(context.Background(), accountID, strconv.Itoa(i), acc.GroupsG[0].ID)
			if err != nil {
				errs <- fmt.Errorf("AddPeer failed for peer %d: %w", i, err)
				return
			}
		}(i)
	}
	startTime := time.Now()

	close(start)
	wg.Wait()
	close(errs)

	t.Logf("time since start: %s", time.Since(startTime))

	for err := range errs {
		t.Fatal(err)
	}

	account, err := manager.Store.GetAccount(context.Background(), accountID)
	if err != nil {
		t.Fatalf("Failed to get account %s: %v", accountID, err)
	}

	assert.Equal(t, totalPeers, len(maps.Values(account.Groups)[0].Peers), "Expected %d peers in group %s in account %s, got %d", totalPeers, maps.Values(account.Groups)[0].Name, accountID, len(account.Peers))
}

func Test_AddPeerToAll(t *testing.T) {
	manager, _ := createManagerWithNetworkMapStore(t)

	accountID := "testaccount"
	userID := "testuser"

	_, err := createAccount(manager, accountID, userID, "domain.com")
	if err != nil {
		t.Fatal("error creating account")
		return
	}

	const totalPeers = 1000

	var wg sync.WaitGroup
	errs := make(chan error, totalPeers)
	start := make(chan struct{})
	for i := 0; i < totalPeers; i++ {
		wg.Add(1)

		go func(i int) {
			defer wg.Done()

			<-start

			err = manager.Store.AddPeerToAllGroup(context.Background(), accountID, strconv.Itoa(i))
			if err != nil {
				errs <- fmt.Errorf("AddPeer failed for peer %d: %w", i, err)
				return
			}
		}(i)
	}
	startTime := time.Now()

	close(start)
	wg.Wait()
	close(errs)

	t.Logf("time since start: %s", time.Since(startTime))

	for err := range errs {
		t.Fatal(err)
	}

	account, err := manager.Store.GetAccount(context.Background(), accountID)
	if err != nil {
		t.Fatalf("Failed to get account %s: %v", accountID, err)
	}

	assert.Equal(t, totalPeers, len(maps.Values(account.Groups)[0].Peers), "Expected %d peers in group %s account %s, got %d", totalPeers, maps.Values(account.Groups)[0].Name, accountID, len(account.Peers))
}

func Test_AddPeerAndAddToAll(t *testing.T) {
	manager, _ := createManagerWithNetworkMapStore(t)

	accountID := "testaccount"
	userID := "testuser"

	_, err := createAccount(manager, accountID, userID, "domain.com")
	if err != nil {
		t.Fatal("error creating account")
		return
	}

	const totalPeers = 1000

	var wg sync.WaitGroup
	errs := make(chan error, totalPeers)
	start := make(chan struct{})
	for i := 0; i < totalPeers; i++ {
		wg.Add(1)

		go func(i int) {
			defer wg.Done()

			<-start

			peer := &peer2.Peer{
				ID:        strconv.Itoa(i),
				AccountID: accountID,
				Key:       "key" + strconv.Itoa(i),
				DNSLabel:  "peer" + strconv.Itoa(i),
				IP:        uint32ToIP(uint32(i)),
			}

			err = manager.Store.ExecuteInTransaction(context.Background(), func(transaction store.Store) error {
				err = transaction.AddPeerToAccount(context.Background(), peer)
				if err != nil {
					return fmt.Errorf("AddPeer failed for peer %d: %w", i, err)
				}
				err = transaction.AddPeerToAllGroup(context.Background(), accountID, peer.ID)
				if err != nil {
					return fmt.Errorf("AddPeer failed for peer %d: %w", i, err)
				}
				return nil
			})
			if err != nil {
				t.Errorf("AddPeer failed for peer %d: %v", i, err)
				return
			}
		}(i)
	}
	startTime := time.Now()

	close(start)
	wg.Wait()
	close(errs)

	t.Logf("time since start: %s", time.Since(startTime))

	for err := range errs {
		t.Fatal(err)
	}

	account, err := manager.Store.GetAccount(context.Background(), accountID)
	if err != nil {
		t.Fatalf("Failed to get account %s: %v", accountID, err)
	}

	assert.Equal(t, totalPeers, len(maps.Values(account.Groups)[0].Peers), "Expected %d peers in group %s in account %s, got %d", totalPeers, maps.Values(account.Groups)[0].Name, accountID, len(account.Peers))
	assert.Equal(t, totalPeers, len(account.Peers), "Expected %d peers in account %s, got %d", totalPeers, accountID, len(account.Peers))
}

func uint32ToIP(n uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return netip.AddrFrom4(b)
}

func Test_IncrementNetworkSerial(t *testing.T) {
	manager, _ := createManagerWithNetworkMapStore(t)

	accountID := "testaccount"
	userID := "testuser"

	_, err := createAccount(manager, accountID, userID, "domain.com")
	if err != nil {
		t.Fatal("error creating account")
		return
	}

	const totalPeers = 1000

	var wg sync.WaitGroup
	errs := make(chan error, totalPeers)
	start := make(chan struct{})
	for i := 0; i < totalPeers; i++ {
		wg.Add(1)

		go func(i int) {
			defer wg.Done()

			<-start

			err = manager.Store.ExecuteInTransaction(context.Background(), func(transaction store.Store) error {
				err = transaction.IncrementNetworkSerial(context.Background(), accountID)
				if err != nil {
					return fmt.Errorf("failed to get account %s: %v", accountID, err)
				}
				return nil
			})
			if err != nil {
				t.Errorf("AddPeer failed for peer %d: %v", i, err)
				return
			}
		}(i)
	}
	startTime := time.Now()

	close(start)
	wg.Wait()
	close(errs)

	t.Logf("time since start: %s", time.Since(startTime))

	for err := range errs {
		t.Fatal(err)
	}

	account, err := manager.Store.GetAccount(context.Background(), accountID)
	if err != nil {
		t.Fatalf("Failed to get account %s: %v", accountID, err)
	}

	assert.Equal(t, totalPeers, int(account.Network.Serial), "Expected %d serial increases in account %s, got %d", totalPeers, accountID, account.Network.Serial)
}

func TestDefaultAccountManager_GroupPeersMustBelongToAccount(t *testing.T) {
	manager, _, account, peer1, _, _ := setupNetworkMapTest(t)

	otherAccount, err := createAccount(manager, "other_account", "other_user", "")
	require.NoError(t, err)

	foreignPeer := &peer2.Peer{
		ID:        "foreign-peer",
		AccountID: otherAccount.Id,
		Key:       "foreign-key",
		DNSLabel:  "foreign-peer",
		IP:        uint32ToIP(1),
	}
	require.NoError(t, manager.Store.AddPeerToAccount(context.Background(), foreignPeer))

	assertRejected := func(t *testing.T, err error) {
		t.Helper()
		require.Error(t, err)
		s, ok := status.FromError(err)
		require.True(t, ok, "expected status error, got %v", err)
		assert.Equal(t, status.InvalidArgument, s.Type(), "peer outside the account should be rejected as invalid argument")
	}

	t.Run("create rejects foreign peer", func(t *testing.T) {
		err := manager.CreateGroup(context.Background(), account.Id, userID, &types.Group{
			Name:   "foreign",
			Issued: types.GroupIssuedAPI,
			Peers:  []string{peer1.ID, foreignPeer.ID},
		})
		assertRejected(t, err)

		_, err = manager.Store.GetGroupByName(context.Background(), store.LockingStrengthNone, account.Id, "foreign")
		assert.Error(t, err, "rejected create must not persist the group")
	})

	t.Run("update rejects foreign and unknown peers", func(t *testing.T) {
		group := &types.Group{ID: "own", Name: "own", Issued: types.GroupIssuedAPI, Peers: []string{peer1.ID}}
		require.NoError(t, manager.CreateGroup(context.Background(), account.Id, userID, group))

		group.Peers = []string{peer1.ID, foreignPeer.ID}
		assertRejected(t, manager.UpdateGroup(context.Background(), account.Id, userID, group))

		group.Peers = []string{peer1.ID, "does-not-exist"}
		assertRejected(t, manager.UpdateGroup(context.Background(), account.Id, userID, group))

		stored, err := manager.Store.GetGroupByID(context.Background(), store.LockingStrengthNone, account.Id, group.ID)
		require.NoError(t, err)
		assert.Equal(t, []string{peer1.ID}, stored.Peers, "rejected updates must not change membership")
	})

	t.Run("update tolerates and drops pre-existing dangling members", func(t *testing.T) {
		group := &types.Group{ID: "polluted", Name: "polluted", Issued: types.GroupIssuedAPI, Peers: []string{peer1.ID}}
		require.NoError(t, manager.CreateGroup(context.Background(), account.Id, userID, group))
		require.NoError(t, manager.Store.AddPeerToGroup(context.Background(), account.Id, foreignPeer.ID, group.ID))

		group.Peers = []string{peer1.ID, foreignPeer.ID}
		assert.NoError(t, manager.UpdateGroup(context.Background(), account.Id, userID, group), "keeping an existing member must not be rejected")

		group.Peers = []string{peer1.ID}
		require.NoError(t, manager.UpdateGroup(context.Background(), account.Id, userID, group))

		stored, err := manager.Store.GetGroupByID(context.Background(), store.LockingStrengthNone, account.Id, group.ID)
		require.NoError(t, err)
		assert.Equal(t, []string{peer1.ID}, stored.Peers, "dangling member should be removed once omitted")
	})

	t.Run("direct add rejects foreign and unknown peers", func(t *testing.T) {
		group := &types.Group{ID: "direct", Name: "direct", Issued: types.GroupIssuedAPI, Peers: []string{peer1.ID}}
		require.NoError(t, manager.CreateGroup(context.Background(), account.Id, userID, group))

		assertRejected(t, manager.GroupAddPeer(context.Background(), account.Id, group.ID, foreignPeer.ID))
		assertRejected(t, manager.GroupAddPeer(context.Background(), account.Id, group.ID, "does-not-exist"))

		stored, err := manager.Store.GetGroupByID(context.Background(), store.LockingStrengthNone, account.Id, group.ID)
		require.NoError(t, err)
		assert.Equal(t, []string{peer1.ID}, stored.Peers, "rejected direct adds must not change membership")
	})
}

func TestDefaultAccountManager_GroupResourcesMustBelongToAccount(t *testing.T) {
	manager, _, account, _, _, _ := setupNetworkMapTest(t)
	ctx := context.Background()

	otherUserID := "other_user"
	otherAccount, err := createAccount(manager, "other_account", otherUserID, "")
	require.NoError(t, err)

	permissionsManager := permissions.NewManager(manager.Store)
	groupsManager := groups.NewManager(manager.Store, permissionsManager, manager)
	resourcesManager := resources.NewManager(manager.Store, permissionsManager, groupsManager, manager, manager.serviceManager)

	ownNetwork := &networkTypes.Network{ID: "own-net", AccountID: account.Id, Name: "own-net"}
	require.NoError(t, manager.Store.SaveNetwork(ctx, ownNetwork))
	ownResource, err := resourcesManager.CreateResource(ctx, userID, &resourceTypes.NetworkResource{
		AccountID: account.Id, NetworkID: ownNetwork.ID, Name: "own-res", Address: "10.0.0.0/24", Enabled: true,
	})
	require.NoError(t, err)

	foreignNetwork := &networkTypes.Network{ID: "foreign-net", AccountID: otherAccount.Id, Name: "foreign-net"}
	require.NoError(t, manager.Store.SaveNetwork(ctx, foreignNetwork))
	foreignResource, err := resourcesManager.CreateResource(ctx, otherUserID, &resourceTypes.NetworkResource{
		AccountID: otherAccount.Id, NetworkID: foreignNetwork.ID, Name: "foreign-res", Address: "10.1.0.0/24", Enabled: true,
	})
	require.NoError(t, err)

	ownRef := types.Resource{ID: ownResource.ID, Type: types.ResourceType(ownResource.Type)}
	foreignRef := types.Resource{ID: foreignResource.ID, Type: types.ResourceType(foreignResource.Type)}

	assertRejected := func(t *testing.T, err error) {
		t.Helper()
		require.Error(t, err)
		s, ok := status.FromError(err)
		require.True(t, ok, "expected status error, got %v", err)
		assert.Equal(t, status.InvalidArgument, s.Type(), "resource outside the account should be rejected as invalid argument")
	}

	t.Run("create rejects foreign resource", func(t *testing.T) {
		err := manager.CreateGroup(ctx, account.Id, userID, &types.Group{
			Name:      "foreign-res-group",
			Issued:    types.GroupIssuedAPI,
			Resources: []types.Resource{foreignRef},
		})
		assertRejected(t, err)

		_, err = manager.Store.GetGroupByName(ctx, store.LockingStrengthNone, account.Id, "foreign-res-group")
		assert.Error(t, err, "rejected create must not persist the group")
	})

	t.Run("update rejects foreign and unknown resources", func(t *testing.T) {
		group := &types.Group{ID: "res-own", Name: "res-own", Issued: types.GroupIssuedAPI, Resources: []types.Resource{ownRef}}
		require.NoError(t, manager.CreateGroup(ctx, account.Id, userID, group))

		group.Resources = []types.Resource{ownRef, foreignRef}
		assertRejected(t, manager.UpdateGroup(ctx, account.Id, userID, group))

		group.Resources = []types.Resource{ownRef, {ID: "does-not-exist", Type: types.ResourceTypeHost}}
		assertRejected(t, manager.UpdateGroup(ctx, account.Id, userID, group))

		assertRejected(t, manager.UpdateGroups(ctx, account.Id, userID, []*types.Group{
			{ID: group.ID, Name: group.Name, Issued: types.GroupIssuedAPI, Resources: []types.Resource{ownRef, foreignRef}},
		}))

		stored, err := manager.Store.GetGroupByID(ctx, store.LockingStrengthNone, account.Id, group.ID)
		require.NoError(t, err)
		assert.Equal(t, []types.Resource{ownRef}, stored.Resources, "rejected updates must not change resources")
	})

	t.Run("pre-existing foreign reference does not block owner delete", func(t *testing.T) {
		group := &types.Group{ID: "res-polluted", Name: "res-polluted", Issued: types.GroupIssuedAPI}
		require.NoError(t, manager.CreateGroup(ctx, account.Id, userID, group))
		require.NoError(t, manager.Store.AddResourceToGroup(ctx, account.Id, group.ID, &foreignRef))

		group.Resources = []types.Resource{foreignRef}
		group.Name = "res-polluted-renamed"
		assert.NoError(t, manager.UpdateGroup(ctx, account.Id, userID, group), "keeping an existing resource must not be rejected")

		err := resourcesManager.DeleteResource(ctx, otherAccount.Id, otherUserID, foreignNetwork.ID, foreignResource.ID)
		require.NoError(t, err, "owner must be able to delete its resource despite a foreign group referencing it")

		_, err = manager.Store.GetNetworkResourceByID(ctx, store.LockingStrengthNone, otherAccount.Id, foreignResource.ID)
		assert.Error(t, err, "resource should be deleted")
	})
}

func TestGroupsBatchAccountPeersUpdate(t *testing.T) {
	runPeerUpdateTest(t, func(t *testing.T) {
		manager, updateManager, account, peer1, peer2, peer3 := setupNetworkMapTest(t)

		for _, group := range []*types.Group{
			{ID: "groupA", Name: "GroupA", Peers: []string{peer1.ID, peer2.ID}},
			{ID: "groupB", Name: "GroupB", Peers: []string{peer3.ID}},
		} {
			require.NoError(t, manager.CreateGroup(context.Background(), account.Id, userID, group))
		}

		updMsg := updateManager.CreateChannel(context.Background(), peer1.ID)
		t.Cleanup(func() {
			updateManager.CloseChannel(context.Background(), peer1.ID)
		})

		step(t, "creating unlinked groups", func(t *testing.T) {
			settleAffectedUpdates(updMsg)

			done := make(chan struct{})
			go func() {
				peerShouldNotReceiveUpdate(t, updMsg)
				close(done)
			}()

			err := manager.CreateGroups(context.Background(), account.Id, userID, []*types.Group{
				{ID: "groupC", Name: "GroupC", Peers: []string{peer1.ID}},
				{ID: "groupD", Name: "GroupD"},
			})
			require.NoError(t, err)

			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("timeout waiting for peerShouldNotReceiveUpdate")
			}
		})

		_, err := manager.SavePolicy(context.Background(), account.Id, userID, &types.Policy{
			Enabled: true,
			Rules: []*types.PolicyRule{
				{
					Enabled:       true,
					Sources:       []string{"groupA"},
					Destinations:  []string{"groupB"},
					Bidirectional: true,
					Action:        types.PolicyTrafficActionAccept,
				},
			},
		}, true)
		require.NoError(t, err)

		step(t, "updating a batch with a linked group", func(t *testing.T) {
			settleAffectedUpdates(updMsg)

			done := make(chan struct{})
			go func() {
				peerShouldReceiveUpdate(t, updMsg)
				close(done)
			}()

			err := manager.UpdateGroups(context.Background(), account.Id, userID, []*types.Group{
				{ID: "groupD", Name: "GroupD renamed"},
				{ID: "groupB", Name: "GroupB renamed"},
			})
			require.NoError(t, err)

			select {
			case <-done:
			case <-time.After(peerUpdateTimeout):
				t.Error("timeout waiting for peerShouldReceiveUpdate")
			}
		})

		step(t, "updating a batch where one item fails", func(t *testing.T) {
			settleAffectedUpdates(updMsg)

			done := make(chan struct{})
			go func() {
				peerShouldReceiveUpdate(t, updMsg)
				close(done)
			}()

			err := manager.UpdateGroups(context.Background(), account.Id, userID, []*types.Group{
				{ID: "missing", Name: "Missing"},
				{ID: "groupB", Name: "GroupB"},
			})
			require.Error(t, err)

			select {
			case <-done:
			case <-time.After(peerUpdateTimeout):
				t.Error("timeout waiting for peerShouldReceiveUpdate")
			}
		})
	})
}

func TestUpdateGroup_RemovingLastReferencedResource_RefreshesRoutingPeer(t *testing.T) {
	updates := map[string]func(ctx context.Context, am *DefaultAccountManager, accountID string, group *types.Group) error{
		"UpdateGroup": func(ctx context.Context, am *DefaultAccountManager, accountID string, group *types.Group) error {
			return am.UpdateGroup(ctx, accountID, userID, group)
		},
		"UpdateGroups": func(ctx context.Context, am *DefaultAccountManager, accountID string, group *types.Group) error {
			return am.UpdateGroups(ctx, accountID, userID, []*types.Group{group})
		},
	}
	for name, update := range updates {
		t.Run(name, func(t *testing.T) {
			runPeerUpdateTest(t, func(t *testing.T) {
				s := setupRouterScenario(t, true)
				ctx := context.Background()

				group := &types.Group{
					ID:        "rs-resource-grp-extra",
					Name:      "rs-resource-extra",
					Resources: []types.Resource{{ID: s.resourceID, Type: types.ResourceTypeHost}},
				}
				require.NoError(t, s.manager.CreateGroup(ctx, s.accountID, userID, group))
				_, err := s.manager.SavePolicy(ctx, s.accountID, userID, peerToResourcePolicyByGroup(s.sourceGroupID, group.ID), true)
				require.NoError(t, err)

				routerCh := s.updateManager.CreateChannel(ctx, s.routerPeerID)
				t.Cleanup(func() {
					s.updateManager.CloseChannel(ctx, s.routerPeerID)
				})
				settleAffectedUpdates(routerCh)

				group.Resources = nil
				require.NoError(t, update(ctx, s.manager, s.accountID, group))

				peerShouldReceiveUpdate(t, routerCh)
			})
		})
	}
}

func TestAreGroupChangesAffectPeers_PQMLKEMGroups(t *testing.T) {
	const accountID = "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	ctx := context.Background()
	s, cleanup, err := store.NewTestStoreFromSQL(ctx, "testdata/store.sql", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)

	setPQ := func(mode types.PQMLKEMMode, groups []string) {
		settings, err := s.GetAccountSettings(ctx, store.LockingStrengthNone, accountID)
		require.NoError(t, err)
		settings.PQMLKEMMode = mode
		settings.PQMLKEMGroups = groups
		require.NoError(t, s.SaveAccountSettings(ctx, accountID, settings))
	}

	// A peer joining or leaving a scoped group changes the mode Management
	// requires of it, so connected peers need a fresh network map.
	setPQ(types.PQMLKEMModeStrict, []string{"pq-grp"})
	affected, err := areGroupChangesAffectPeers(ctx, s, accountID, []string{"pq-grp"})
	require.NoError(t, err)
	assert.True(t, affected, "a scoped group must affect peers while the mode is on")

	affected, err = areGroupChangesAffectPeers(ctx, s, accountID, []string{"other-grp"})
	require.NoError(t, err)
	assert.False(t, affected, "a group outside the scope must not affect peers")

	setPQ(types.PQMLKEMModeOff, []string{"pq-grp"})
	affected, err = areGroupChangesAffectPeers(ctx, s, accountID, []string{"pq-grp"})
	require.NoError(t, err)
	assert.False(t, affected, "a scoped group must not affect peers while the mode is off")
}
