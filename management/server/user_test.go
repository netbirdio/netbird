package server

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"go.uber.org/mock/gomock"
	"golang.org/x/exp/maps"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/roles"
	"github.com/netbirdio/netbird/management/server/users"
	"github.com/netbirdio/netbird/management/server/util"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/status"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/idp/dex"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/idp"
	"github.com/netbirdio/netbird/shared/management/integration_reference"
)

const (
	mockAccountID       = "accountID"
	mockUserID          = "userID"
	mockServiceUserID   = "serviceUserID"
	mockRole            = "user"
	mockServiceUserName = "serviceUserName"
	mockTargetUserId    = "targetUserID"
	mockTokenID1        = "tokenID1"
	mockToken1          = "SoMeHaShEdToKeN1"
	mockTokenID2        = "tokenID2"
	mockToken2          = "SoMeHaShEdToKeN2"
	mockTokenName       = "tokenName"
	mockEmptyTokenName  = ""
	mockExpiresIn       = 7
	mockWrongExpiresIn  = 4506
)

func TestUser_CreatePAT_ForSameUser(t *testing.T) {
	s, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)

	//nolint:staticcheck
	err = s.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	permissionsManager := permissions.NewManager(s)
	am := DefaultAccountManager{
		Store:              s,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissionsManager,
	}

	pat, err := am.CreatePAT(context.Background(), mockAccountID, mockUserID, mockUserID, mockTokenName, mockExpiresIn)
	if err != nil {
		t.Fatalf("Error when adding PAT to user: %s", err)
	}

	assert.Equal(t, pat.CreatedBy, mockUserID)

	tokenID, err := am.Store.GetTokenIDByHashedToken(context.Background(), pat.HashedToken)
	if err != nil {
		t.Fatalf("Error when getting token ID by hashed token: %s", err)
	}

	if tokenID == "" {
		t.Fatal("GetTokenIDByHashedToken failed after adding PAT")
	}

	assert.Equal(t, pat.ID, tokenID)

	user, err := am.Store.GetUserByPATID(context.Background(), store.LockingStrengthNone, tokenID)
	if err != nil {
		t.Fatalf("Error when getting user by token ID: %s", err)
	}

	assert.Equal(t, mockUserID, user.Id)
}

func TestUser_CreatePAT_ForDifferentUser(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)
	account.Users[mockTargetUserId] = &types.User{
		Id:            mockTargetUserId,
		IsServiceUser: false,
	}
	//nolint:staticcheck
	err = store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:              store,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissionsManager,
	}

	_, err = am.CreatePAT(context.Background(), mockAccountID, mockUserID, mockTargetUserId, mockTokenName, mockExpiresIn)
	assert.Errorf(t, err, "Creating PAT for different user should thorw error")
}

func TestUser_CreatePAT_ForServiceUser(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)
	account.Users[mockTargetUserId] = &types.User{
		Id:            mockTargetUserId,
		IsServiceUser: true,
	}
	//nolint:staticcheck
	err = store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:              store,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissionsManager,
	}

	pat, err := am.CreatePAT(context.Background(), mockAccountID, mockUserID, mockTargetUserId, mockTokenName, mockExpiresIn)
	if err != nil {
		t.Fatalf("Error when adding PAT to user: %s", err)
	}

	assert.Equal(t, pat.CreatedBy, mockUserID)
}

func TestUser_CreatePAT_WithWrongExpiration(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)

	//nolint:staticcheck
	err = store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:              store,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissionsManager,
	}

	_, err = am.CreatePAT(context.Background(), mockAccountID, mockUserID, mockUserID, mockTokenName, mockWrongExpiresIn)
	assert.Errorf(t, err, "Wrong expiration should thorw error")
}

func TestUser_CreatePAT_WithEmptyName(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)

	//nolint:staticcheck
	err = store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:              store,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissionsManager,
	}

	_, err = am.CreatePAT(context.Background(), mockAccountID, mockUserID, mockUserID, mockEmptyTokenName, mockExpiresIn)
	assert.Errorf(t, err, "Wrong expiration should thorw error")
}

func TestUser_DeletePAT(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)
	account.Users[mockUserID] = &types.User{
		Id: mockUserID,
		PATs: map[string]*types.PersonalAccessToken{
			mockTokenID1: {
				ID:          mockTokenID1,
				HashedToken: mockToken1,
			},
		},
		Role: types.UserRoleAdmin,
	}
	//nolint:staticcheck
	err = store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:              store,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissionsManager,
	}

	err = am.DeletePAT(context.Background(), mockAccountID, mockUserID, mockUserID, mockTokenID1)
	if err != nil {
		t.Fatalf("Error when adding PAT to user: %s", err)
	}

	account, err = store.GetAccount(context.Background(), mockAccountID)
	if err != nil {
		t.Fatalf("Error when getting account: %s", err)
	}

	assert.Nil(t, account.Users[mockUserID].PATs[mockTokenID1])
}

func TestUser_GetPAT(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)
	account.Users[mockUserID] = &types.User{
		Id:        mockUserID,
		AccountID: mockAccountID,
		PATs: map[string]*types.PersonalAccessToken{
			mockTokenID1: {
				ID:          mockTokenID1,
				HashedToken: mockToken1,
			},
		},
		Role: types.UserRoleAdmin,
	}
	//nolint:staticcheck
	err = store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:              store,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissionsManager,
	}

	pat, err := am.GetPAT(context.Background(), mockAccountID, mockUserID, mockUserID, mockTokenID1)
	if err != nil {
		t.Fatalf("Error when adding PAT to user: %s", err)
	}

	assert.Equal(t, mockTokenID1, pat.ID)
	assert.Equal(t, mockToken1, pat.HashedToken)
}

func TestUser_GetAllPATs(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)
	account.Users[mockUserID] = &types.User{
		Id:        mockUserID,
		AccountID: mockAccountID,
		PATs: map[string]*types.PersonalAccessToken{
			mockTokenID1: {
				ID:          mockTokenID1,
				HashedToken: mockToken1,
			},
			mockTokenID2: {
				ID:          mockTokenID2,
				HashedToken: mockToken2,
			},
		},
		Role: types.UserRoleAdmin,
	}
	//nolint:staticcheck
	err = store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:              store,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissionsManager,
	}

	pats, err := am.GetAllPATs(context.Background(), mockAccountID, mockUserID, mockUserID)
	if err != nil {
		t.Fatalf("Error when adding PAT to user: %s", err)
	}

	assert.Equal(t, 2, len(pats))
}

func TestUser_PAT_CrossAccountProtection(t *testing.T) {
	const (
		accountAID     = "accountA"
		accountBID     = "accountB"
		userAID        = "userA"
		adminBID       = "adminB"
		serviceUserBID = "serviceUserB"
		regularUserBID = "regularUserB"
		tokenBID       = "tokenB1"
		hashedTokenB   = "SoMeHaShEdToKeNB"
	)

	setupStore := func(t *testing.T) (*DefaultAccountManager, func()) {
		t.Helper()

		s, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
		require.NoError(t, err, "creating store")

		accountA := newAccountWithId(context.Background(), accountAID, userAID, "", "", "", false)
		//nolint:staticcheck
		require.NoError(t, s.SaveAccount(context.Background(), accountA))

		accountB := newAccountWithId(context.Background(), accountBID, adminBID, "", "", "", false)
		accountB.Users[serviceUserBID] = &types.User{
			Id:              serviceUserBID,
			AccountID:       accountBID,
			IsServiceUser:   true,
			ServiceUserName: "svcB",
			Role:            types.UserRoleAdmin,
			PATs: map[string]*types.PersonalAccessToken{
				tokenBID: {
					ID:          tokenBID,
					HashedToken: hashedTokenB,
				},
			},
		}
		accountB.Users[regularUserBID] = &types.User{
			Id:        regularUserBID,
			AccountID: accountBID,
			Role:      types.UserRoleUser,
		}
		//nolint:staticcheck
		require.NoError(t, s.SaveAccount(context.Background(), accountB))

		pm := permissions.NewManager(s)
		am := &DefaultAccountManager{
			Store:              s,
			eventStore:         &activity.InMemoryEventStore{},
			permissionsManager: pm,
		}
		return am, cleanup
	}

	t.Run("CreatePAT for user in different account is denied", func(t *testing.T) {
		am, cleanup := setupStore(t)
		t.Cleanup(cleanup)

		_, err := am.CreatePAT(context.Background(), accountAID, userAID, serviceUserBID, "xss-token", 7)
		require.Error(t, err, "cross-account CreatePAT must fail")

		_, err = am.CreatePAT(context.Background(), accountAID, userAID, regularUserBID, "xss-token", 7)
		require.Error(t, err, "cross-account CreatePAT for regular user must fail")

		_, err = am.CreatePAT(context.Background(), accountBID, adminBID, serviceUserBID, "legit-token", 7)
		require.NoError(t, err, "same-account CreatePAT should succeed")
	})

	t.Run("DeletePAT for user in different account is denied", func(t *testing.T) {
		am, cleanup := setupStore(t)
		t.Cleanup(cleanup)

		err := am.DeletePAT(context.Background(), accountAID, userAID, serviceUserBID, tokenBID)
		require.Error(t, err, "cross-account DeletePAT must fail")
	})

	t.Run("GetPAT for user in different account is denied", func(t *testing.T) {
		am, cleanup := setupStore(t)
		t.Cleanup(cleanup)

		_, err := am.GetPAT(context.Background(), accountAID, userAID, serviceUserBID, tokenBID)
		require.Error(t, err, "cross-account GetPAT must fail")
	})

	t.Run("GetAllPATs for user in different account is denied", func(t *testing.T) {
		am, cleanup := setupStore(t)
		t.Cleanup(cleanup)

		_, err := am.GetAllPATs(context.Background(), accountAID, userAID, serviceUserBID)
		require.Error(t, err, "cross-account GetAllPATs must fail")
	})

	t.Run("CreatePAT with forged accountID targeting foreign user is denied", func(t *testing.T) {
		am, cleanup := setupStore(t)
		t.Cleanup(cleanup)

		_, err := am.CreatePAT(context.Background(), accountAID, userAID, adminBID, "forged", 7)
		require.Error(t, err, "forged accountID CreatePAT must fail")
	})
}

func TestUser_Copy(t *testing.T) {
	// this is an imaginary case which will never be in DB this way
	user := types.User{
		Id:              "userId",
		AccountID:       "accountId",
		Role:            "role",
		IsServiceUser:   true,
		ServiceUserName: "servicename",
		AutoGroups:      []string{"group1", "group2"},
		PATs: map[string]*types.PersonalAccessToken{
			"pat1": {
				ID:             "pat1",
				Name:           "First PAT",
				HashedToken:    "SoMeHaShEdToKeN",
				ExpirationDate: util.ToPtr(time.Now().AddDate(0, 0, 7)),
				CreatedBy:      "userId",
				CreatedAt:      time.Now(),
				LastUsed:       util.ToPtr(time.Now()),
			},
		},
		Blocked:   false,
		LastLogin: util.ToPtr(time.Now().UTC()),
		CreatedAt: time.Now().UTC(),
		Issued:    "test",
		IntegrationReference: integration_reference.IntegrationReference{
			ID:              0,
			IntegrationType: "test",
		},
		Email: "whatever@gmail.com",
		Name:  "John Doe",
	}

	err := validateStruct(user)
	if err != nil {
		t.Fatalf("Test needs update: dummy struct has not all fields set : %s", err)
	}

	copiedUser := user.Copy()

	assert.True(t, cmp.Equal(user, *copiedUser))
}

// based on https://medium.com/@anajankow/fast-check-if-all-struct-fields-are-set-in-golang-bba1917213d2
func validateStruct(s interface{}) (err error) {

	structType := reflect.TypeOf(s)
	structVal := reflect.ValueOf(s)
	fieldNum := structVal.NumField()

	for i := 0; i < fieldNum; i++ {
		field := structVal.Field(i)
		fieldName := structType.Field(i).Name

		// skip gorm internal fields
		if json, ok := structType.Field(i).Tag.Lookup("json"); ok && json == "-" {
			continue
		}

		isSet := field.IsValid() && (!field.IsZero() || field.Type().String() == "bool")

		if !isSet {
			err = fmt.Errorf("%v%s in not set; ", err, fieldName)
		}

	}

	return err
}

func TestUser_CreateServiceUser(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)

	//nolint:staticcheck
	err = store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:              store,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissionsManager,
	}

	user, err := am.createServiceUser(context.Background(), mockAccountID, mockUserID, mockRole, mockServiceUserName, false, []string{"group1", "group2"})
	if err != nil {
		t.Fatalf("Error when creating service user: %s", err)
	}

	account, err = store.GetAccount(context.Background(), mockAccountID)
	assert.NoError(t, err)

	assert.Equal(t, 2, len(account.Users))
	assert.NotNil(t, account.Users[user.ID])
	assert.True(t, account.Users[user.ID].IsServiceUser)
	assert.Equal(t, mockServiceUserName, account.Users[user.ID].ServiceUserName)
	assert.Equal(t, types.UserRole(mockRole), account.Users[user.ID].Role)
	assert.Equal(t, []string{"group1", "group2"}, account.Users[user.ID].AutoGroups)
	assert.Equal(t, map[string]*types.PersonalAccessToken{}, account.Users[user.ID].PATs)

	assert.Zero(t, user.Email)
	assert.True(t, user.IsServiceUser)
	assert.Equal(t, "active", user.Status)

	_, err = am.createServiceUser(context.Background(), mockAccountID, mockUserID, types.UserRoleOwner, mockServiceUserName, false, nil)
	if err == nil {
		t.Fatal("should return error when creating service user with owner role")
	}
}

func TestUser_CreateUser_ServiceUser(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)

	//nolint:staticcheck
	err = store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:              store,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissionsManager,
	}

	user, err := am.CreateUser(context.Background(), mockAccountID, mockUserID, &types.UserInfo{
		Name:          mockServiceUserName,
		Role:          mockRole,
		IsServiceUser: true,
		AutoGroups:    []string{"group1", "group2"},
	})

	if err != nil {
		t.Fatalf("Error when creating user: %s", err)
	}

	account, err = store.GetAccount(context.Background(), mockAccountID)
	assert.NoError(t, err)

	assert.True(t, user.IsServiceUser)
	assert.Equal(t, 2, len(account.Users))
	assert.True(t, account.Users[user.ID].IsServiceUser)
	assert.Equal(t, mockServiceUserName, account.Users[user.ID].ServiceUserName)
	assert.Equal(t, types.UserRole(mockRole), account.Users[user.ID].Role)
	assert.Equal(t, []string{"group1", "group2"}, account.Users[user.ID].AutoGroups)

	assert.Equal(t, mockServiceUserName, user.Name)
	assert.Equal(t, mockRole, user.Role)
	assert.Equal(t, []string{"group1", "group2"}, user.AutoGroups)
	assert.Equal(t, "active", user.Status)
}

func TestUser_CreateUser_RegularUser(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)

	//nolint:staticcheck
	err = store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:              store,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissionsManager,
	}

	_, err = am.CreateUser(context.Background(), mockAccountID, mockUserID, &types.UserInfo{
		Name:          mockServiceUserName,
		Role:          mockRole,
		IsServiceUser: false,
		AutoGroups:    []string{"group1", "group2"},
	})

	assert.Errorf(t, err, "Not configured IDP will throw error but right path used")
}

func TestUser_InviteNewUser(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	// the inviter's email is read from the store, which differs from the IdP data below
	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "admin@test.com", "", false)

	//nolint:staticcheck
	err = store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:              store,
		eventStore:         &activity.InMemoryEventStore{},
		cacheLoading:       map[string]chan struct{}{},
		permissionsManager: permissionsManager,
	}

	cs, err := nbcache.NewStore(context.Background(), nbcache.DefaultIDPCacheExpirationMax, nbcache.DefaultIDPCacheCleanupInterval, nbcache.DefaultIDPCacheOpenConn)
	require.NoError(t, err)

	am.cacheManager = nbcache.NewAccountUserDataCache(am.loadAccount, cs)

	mockData := []*idp.UserData{
		{
			Email: "user@test.com",
			Name:  "user",
			ID:    mockUserID,
		},
	}

	var invitedBy string
	idpMock := idp.MockIDP{
		CreateUserFunc: func(_ context.Context, email, name, accountID, invitedByEmail string) (*idp.UserData, error) {
			invitedBy = invitedByEmail
			pending := true
			newData := &idp.UserData{
				Email:       email,
				Name:        name,
				ID:          "id",
				AppMetadata: idp.AppMetadata{WTPendingInvite: &pending},
			}

			mockData = append(mockData, newData)

			return newData, nil
		},
		GetAccountFunc: func(_ context.Context, accountId string) ([]*idp.UserData, error) {
			return mockData, nil
		},
	}

	am.idpManager = &idpMock

	// test if new invite with regular role works
	info, err := am.inviteNewUser(context.Background(), mockAccountID, mockUserID, &types.UserInfo{
		Name:          mockServiceUserName,
		Role:          mockRole,
		Email:         "test@teste.com",
		IsServiceUser: false,
		AutoGroups:    []string{"group1", "group2"},
	})

	assert.NoErrorf(t, err, "Invite user should not throw error")
	assert.Equal(t, string(types.UserStatusInvited), info.Status, "an invited user must show as invited")

	invited, err := am.GetUserByID(context.Background(), "id")
	require.NoError(t, err)
	assert.True(t, invited.InvitePending, "an invite the IdP reports as pending must be stored as pending")
	assert.Equal(t, "admin@test.com", invitedBy, "the inviter's stored email must be passed to the IdP")

	// an email a user of the account already has must be rejected, ignoring case
	_, err = am.inviteNewUser(context.Background(), mockAccountID, mockUserID, &types.UserInfo{
		Name:  mockServiceUserName,
		Role:  mockRole,
		Email: "TEST@teste.com",
	})
	sErr, ok := status.FromError(err)
	require.True(t, ok, "inviting an existing email must return a status error")
	assert.Equal(t, status.UserAlreadyExists, sErr.Type(), "inviting an existing email must be rejected")

	// test if new invite with owner role fails
	_, err = am.inviteNewUser(context.Background(), mockAccountID, mockUserID, &types.UserInfo{
		Name:          mockServiceUserName,
		Role:          string(types.UserRoleOwner),
		Email:         "test2@teste.com",
		IsServiceUser: false,
		AutoGroups:    []string{"group1", "group2"},
	})

	assert.Errorf(t, err, "Invite user with owner role should throw error")
}

func TestUser_InviteNewUser_ServiceUserAfterCreatorRemoved(t *testing.T) {
	s, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)

	const (
		creatorID    = "creatorID"
		newOwnerID   = "newOwnerID"
		newOwnerMail = "new-owner@test.com"
	)

	account := newAccountWithId(context.Background(), mockAccountID, creatorID, "", "", "", false)
	delete(account.Users, creatorID)
	account.Users[newOwnerID] = &types.User{
		Id:        newOwnerID,
		AccountID: mockAccountID,
		Role:      types.UserRoleOwner,
		Email:     newOwnerMail,
	}
	account.Users[mockServiceUserID] = &types.User{
		Id:              mockServiceUserID,
		AccountID:       mockAccountID,
		Role:            types.UserRoleAdmin,
		IsServiceUser:   true,
		ServiceUserName: mockServiceUserName,
	}
	//nolint:staticcheck
	require.NoError(t, s.SaveAccount(context.Background(), account))

	am := DefaultAccountManager{
		Store:              s,
		eventStore:         &activity.InMemoryEventStore{},
		cacheLoading:       map[string]chan struct{}{},
		permissionsManager: permissions.NewManager(s),
	}

	cs, err := nbcache.NewStore(context.Background(), nbcache.DefaultIDPCacheExpirationMax, nbcache.DefaultIDPCacheCleanupInterval, nbcache.DefaultIDPCacheOpenConn)
	require.NoError(t, err)
	cacheManager := nbcache.NewAccountUserDataCache(am.loadAccount, cs)
	t.Cleanup(func() { assert.NoError(t, cacheManager.Close()) })
	am.cacheManager = cacheManager

	idpUsers := []*idp.UserData{{ID: newOwnerID, Email: newOwnerMail, Name: "new owner"}}
	var invitedBy string
	am.idpManager = &idp.MockIDP{
		CreateUserFunc: func(_ context.Context, email, name, _, invitedByEmail string) (*idp.UserData, error) {
			invitedBy = invitedByEmail
			newUser := &idp.UserData{ID: "invitedID", Email: email, Name: name}
			idpUsers = append(idpUsers, newUser)
			return newUser, nil
		},
		GetAccountFunc: func(_ context.Context, _ string) ([]*idp.UserData, error) {
			return idpUsers, nil
		},
	}

	_, err = am.inviteNewUser(context.Background(), mockAccountID, mockServiceUserID, &types.UserInfo{
		Name:  "invited",
		Email: "invited@test.com",
		Role:  mockRole,
	})
	require.NoError(t, err)
	assert.Equal(t, newOwnerMail, invitedBy, "service user invites should be sent on behalf of the current owner")
}

func TestUser_DeleteUser_ServiceUser(t *testing.T) {
	tests := []struct {
		name             string
		serviceUser      *types.User
		assertErrFunc    assert.ErrorAssertionFunc
		assertErrMessage string
	}{
		{
			name: "Can delete service user",
			serviceUser: &types.User{
				Id:              mockServiceUserID,
				IsServiceUser:   true,
				ServiceUserName: mockServiceUserName,
			},
			assertErrFunc: assert.NoError,
		},
		{
			name: "Cannot delete non-deletable service user",
			serviceUser: &types.User{
				Id:              mockServiceUserID,
				IsServiceUser:   true,
				ServiceUserName: mockServiceUserName,
				NonDeletable:    true,
			},
			assertErrFunc:    assert.Error,
			assertErrMessage: "service user is marked as non-deletable",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
			if err != nil {
				t.Fatalf("Error when creating store: %s", err)
			}
			t.Cleanup(cleanup)

			account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)
			account.Users[mockServiceUserID] = tt.serviceUser

			//nolint:staticcheck
			err = store.SaveAccount(context.Background(), account)
			if err != nil {
				t.Fatalf("Error when saving account: %s", err)
			}

			permissionsManager := permissions.NewManager(store)
			am := DefaultAccountManager{
				Store:              store,
				eventStore:         &activity.InMemoryEventStore{},
				permissionsManager: permissionsManager,
			}

			err = am.DeleteUser(context.Background(), mockAccountID, mockUserID, mockServiceUserID)
			tt.assertErrFunc(t, err, tt.assertErrMessage)

			account, err2 := store.GetAccount(context.Background(), mockAccountID)
			assert.NoError(t, err2)

			if err != nil {
				assert.Equal(t, 2, len(account.Users))
				assert.NotNil(t, account.Users[mockServiceUserID])
			} else {
				assert.Equal(t, 1, len(account.Users))
				assert.Nil(t, account.Users[mockServiceUserID])
			}
		})
	}
}

func TestUser_DeleteUser_SelfDelete(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)

	//nolint:staticcheck
	err = store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:              store,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissionsManager,
	}

	err = am.DeleteUser(context.Background(), mockAccountID, mockUserID, mockUserID)
	if err == nil {
		t.Fatalf("failed to prevent self deletion")
	}
}

func TestUser_DeleteUser_OtherAccount(t *testing.T) {
	testStore, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)
	//nolint:staticcheck
	if err = testStore.SaveAccount(context.Background(), account); err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	otherAccount := newAccountWithId(context.Background(), "otherAccount", "otherOwner", "", "", "", false)
	otherAccount.Users["otherRegularUser"] = &types.User{
		Id:        "otherRegularUser",
		AccountID: "otherAccount",
		Role:      types.UserRoleUser,
	}
	otherAccount.Users["otherServiceUser"] = &types.User{
		Id:              "otherServiceUser",
		AccountID:       "otherAccount",
		Role:            types.UserRoleUser,
		IsServiceUser:   true,
		ServiceUserName: "otherServiceUser",
	}
	//nolint:staticcheck
	if err = testStore.SaveAccount(context.Background(), otherAccount); err != nil {
		t.Fatalf("Error when saving other account: %s", err)
	}

	am := DefaultAccountManager{
		Store:              testStore,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissions.NewManager(testStore),
	}

	for _, targetUserID := range []string{"otherRegularUser", "otherServiceUser"} {
		t.Run(targetUserID, func(t *testing.T) {
			err := am.DeleteUser(context.Background(), mockAccountID, mockUserID, targetUserID)
			assert.Equal(t, status.NewUserNotFoundError(targetUserID), err)

			_, err = testStore.GetUserByUserID(context.Background(), store.LockingStrengthNone, targetUserID)
			assert.NoError(t, err, "user of another account must not be deleted")
		})
	}
}

func TestUser_DeleteUser_regularUser(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)

	targetId := "user2"
	account.Users[targetId] = &types.User{
		Id:              targetId,
		IsServiceUser:   true,
		ServiceUserName: "user2username",
	}
	targetId = "user3"
	account.Users[targetId] = &types.User{
		Id:            targetId,
		IsServiceUser: false,
		Issued:        types.UserIssuedAPI,
	}
	targetId = "user4"
	account.Users[targetId] = &types.User{
		Id:            targetId,
		IsServiceUser: false,
		Issued:        types.UserIssuedIntegration,
	}

	targetId = "user5"
	account.Users[targetId] = &types.User{
		Id:            targetId,
		IsServiceUser: false,
		Issued:        types.UserIssuedAPI,
		Role:          types.UserRoleOwner,
	}

	//nolint:staticcheck
	err = store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	ctrl := gomock.NewController(t)
	networkMapControllerMock := network_map.NewMockController(ctrl)
	networkMapControllerMock.EXPECT().
		OnPeersDeleted(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		Return(nil)

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:                store,
		eventStore:           &activity.InMemoryEventStore{},
		permissionsManager:   permissionsManager,
		networkMapController: networkMapControllerMock,
	}

	testCases := []struct {
		name             string
		userID           string
		assertErrFunc    assert.ErrorAssertionFunc
		assertErrMessage string
	}{
		{
			name:          "Delete service user successfully ",
			userID:        "user2",
			assertErrFunc: assert.NoError,
		},
		{
			name:          "Delete regular user successfully ",
			userID:        "user3",
			assertErrFunc: assert.NoError,
		},
		{
			name:             "Delete integration regular user permission denied ",
			userID:           "user4",
			assertErrFunc:    assert.Error,
			assertErrMessage: "only admin service user can delete this user",
		},
		{
			name:             "Delete user with owner role should return permission denied ",
			userID:           "user5",
			assertErrFunc:    assert.Error,
			assertErrMessage: "unable to delete a user with owner role",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			err = am.DeleteUser(context.Background(), mockAccountID, mockUserID, testCase.userID)
			testCase.assertErrFunc(t, err, testCase.assertErrMessage)
		})
	}

}

func TestUser_deleteRegularUser_RejectsOwner(t *testing.T) {
	s, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)
	account.Users[mockTargetUserId] = &types.User{
		Id:     mockTargetUserId,
		Issued: types.UserIssuedAPI,
		Role:   types.UserRoleOwner,
	}
	//nolint:staticcheck
	require.NoError(t, s.SaveAccount(context.Background(), account))

	am := DefaultAccountManager{Store: s}

	_, err = am.deleteRegularUser(context.Background(), mockAccountID, mockUserID, &types.UserInfo{ID: mockTargetUserId})
	assert.EqualError(t, err, status.NewOwnerDeletePermissionError().Error())
}

func TestUser_deleteRegularUser_InitiatorOwnerDeletesThemself(t *testing.T) {
	s, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)
	//nolint:staticcheck
	require.NoError(t, s.SaveAccount(context.Background(), account))

	networkMapControllerMock := network_map.NewMockController(gomock.NewController(t))
	networkMapControllerMock.EXPECT().OnPeersDeleted(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(nil)

	am := DefaultAccountManager{
		Store:                s,
		eventStore:           &activity.InMemoryEventStore{},
		networkMapController: networkMapControllerMock,
	}

	_, err = am.deleteRegularUser(context.Background(), mockAccountID, mockUserID, &types.UserInfo{ID: mockUserID})
	require.NoError(t, err)

	_, err = s.GetUserByUserID(context.Background(), store.LockingStrengthNone, mockUserID)
	assert.Equal(t, status.NewUserNotFoundError(mockUserID), err)
}

func TestUser_DeleteUser_RegularUsers(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)

	targetId := "user2"
	account.Users[targetId] = &types.User{
		Id:              targetId,
		IsServiceUser:   true,
		ServiceUserName: "user2username",
	}
	targetId = "user3"
	account.Users[targetId] = &types.User{
		Id:            targetId,
		IsServiceUser: false,
		Issued:        types.UserIssuedAPI,
	}
	targetId = "user4"
	account.Users[targetId] = &types.User{
		Id:            targetId,
		IsServiceUser: false,
		Issued:        types.UserIssuedIntegration,
	}

	targetId = "user5"
	account.Users[targetId] = &types.User{
		Id:            targetId,
		IsServiceUser: false,
		Issued:        types.UserIssuedAPI,
		Role:          types.UserRoleOwner,
	}
	account.Users["user6"] = &types.User{
		Id:            "user6",
		IsServiceUser: false,
		Issued:        types.UserIssuedAPI,
	}
	account.Users["user7"] = &types.User{
		Id:            "user7",
		IsServiceUser: false,
		Issued:        types.UserIssuedAPI,
	}
	account.Users["user8"] = &types.User{
		Id:            "user8",
		IsServiceUser: false,
		Issued:        types.UserIssuedAPI,
		Role:          types.UserRoleAdmin,
	}
	account.Users["user9"] = &types.User{
		Id:            "user9",
		IsServiceUser: false,
		Issued:        types.UserIssuedAPI,
		Role:          types.UserRoleAdmin,
	}

	//nolint:staticcheck
	err = store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	ctrl := gomock.NewController(t)
	networkMapControllerMock := network_map.NewMockController(ctrl)
	networkMapControllerMock.EXPECT().
		OnPeersDeleted(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		Return(nil).
		AnyTimes()

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:                   store,
		eventStore:              &activity.InMemoryEventStore{},
		integratedPeerValidator: MockIntegratedValidator{},
		permissionsManager:      permissionsManager,
		networkMapController:    networkMapControllerMock,
	}

	testCases := []struct {
		name               string
		userIDs            []string
		expectedReasons    []string
		expectedDeleted    []string
		expectedNotDeleted []string
	}{
		{
			name:            "Delete service user successfully ",
			userIDs:         []string{"user2"},
			expectedDeleted: []string{"user2"},
		},
		{
			name:            "Delete regular user successfully",
			userIDs:         []string{"user3"},
			expectedDeleted: []string{"user3"},
		},
		{
			name:               "Delete integration regular user permission denied",
			userIDs:            []string{"user4"},
			expectedReasons:    []string{"only integration service user can delete this user"},
			expectedNotDeleted: []string{"user4"},
		},
		{
			name:               "Delete user with owner role should return permission denied",
			userIDs:            []string{"user5"},
			expectedReasons:    []string{"unable to delete a user: user5 with owner role"},
			expectedNotDeleted: []string{"user5"},
		},
		{
			name:               "Delete multiple users with mixed results",
			userIDs:            []string{"user5", "user5", "user6", "user7"},
			expectedReasons:    []string{"only integration service user can delete this user", "unable to delete a user: user5 with owner role"},
			expectedDeleted:    []string{"user6", "user7"},
			expectedNotDeleted: []string{"user4", "user5"},
		},
		{
			name:               "Delete non-existent user",
			userIDs:            []string{"non-existent-user"},
			expectedReasons:    []string{"user: non-existent-user not found"},
			expectedNotDeleted: []string{},
		},
		{
			name:            "Delete multiple regular users successfully",
			userIDs:         []string{"user8", "user9"},
			expectedDeleted: []string{"user8", "user9"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			userInfos, err := am.BuildUserInfosForAccount(context.Background(), mockAccountID, mockUserID, maps.Values(account.Users))
			assert.NoError(t, err)

			err = am.DeleteRegularUsers(context.Background(), mockAccountID, mockUserID, tc.userIDs, userInfos)
			if len(tc.expectedReasons) > 0 {
				assert.Error(t, err)
				var foundExpectedErrors int

				wrappedErr, ok := err.(interface{ Unwrap() []error })
				assert.Equal(t, ok, true)

				for _, e := range wrappedErr.Unwrap() {
					assert.Contains(t, tc.expectedReasons, e.Error(), "unexpected error message")
					foundExpectedErrors++
				}

				assert.Equal(t, len(tc.expectedReasons), foundExpectedErrors, "not all expected errors were found")
			} else {
				assert.NoError(t, err)
			}

			acc, err := am.Store.GetAccount(context.Background(), account.Id)
			assert.NoError(t, err)

			for _, id := range tc.expectedDeleted {
				_, exists := acc.Users[id]
				assert.False(t, exists, "user should have been deleted: %s", id)
			}

			for _, id := range tc.expectedNotDeleted {
				user, exists := acc.Users[id]
				assert.True(t, exists, "user should not have been deleted: %s", id)
				assert.NotNil(t, user, "user should exist: %s", id)
			}
		})
	}
}

func TestDefaultAccountManager_GetUser(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)

	//nolint:staticcheck
	err = store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:              store,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissionsManager,
	}

	claims := auth.UserAuth{
		UserId:    mockUserID,
		AccountId: mockAccountID,
	}

	user, err := am.GetUserFromUserAuth(context.Background(), claims)
	if err != nil {
		t.Fatalf("Error when checking user role: %s", err)
	}

	assert.Equal(t, mockUserID, user.Id)
	assert.True(t, user.HasAdminPower())
	assert.False(t, user.IsBlocked())
}

func TestDefaultAccountManager_GetUserFromUserAuthSavesLoginInfo(t *testing.T) {
	s, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)
	invited := types.NewRegularUser("invited-user", "", "")
	invited.InvitePending = true
	account.Users[invited.Id] = invited

	//nolint:staticcheck
	require.NoError(t, s.SaveAccount(context.Background(), account))

	am := DefaultAccountManager{
		Store:              s,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissions.NewManager(s),
	}

	ctx := context.Background()
	login := func(email, name string) *types.User {
		_, err := am.GetUserFromUserAuth(ctx, auth.UserAuth{UserId: invited.Id, AccountId: mockAccountID, Email: email, Name: name})
		require.NoError(t, err)
		user, err := am.GetUserByID(ctx, invited.Id)
		require.NoError(t, err)
		return user
	}

	user := login("alice@example.com", "Alice")
	assert.Equal(t, "alice@example.com", user.Email, "the first login must store the email")
	assert.Equal(t, "Alice", user.Name, "the first login must store the name")
	assert.False(t, user.InvitePending, "a login must clear the pending invite")

	user = login("alice@new.example.com", "Alice Smith")
	assert.Equal(t, "alice@example.com", user.Email, "a stored email must not be overwritten")
	assert.Equal(t, "Alice Smith", user.Name, "a changed name must be stored")

	user = login("", "")
	assert.Equal(t, "alice@example.com", user.Email, "a token without an email must keep the stored one")
	assert.Equal(t, "Alice Smith", user.Name, "a token without a name must keep the stored one")
}

func TestDefaultAccountManager_ListUsers(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)
	account.Users["normal_user1"] = types.NewRegularUser("normal_user1", "", "")
	account.Users["normal_user2"] = types.NewRegularUser("normal_user2", "", "")

	//nolint:staticcheck
	err = store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:              store,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissionsManager,
	}

	users, err := am.ListUsers(context.Background(), mockAccountID)
	if err != nil {
		t.Fatalf("Error when checking user role: %s", err)
	}

	admins := 0
	regular := 0
	for _, user := range users {
		if user.HasAdminPower() {
			admins++
			continue
		}
		regular++
	}
	assert.Equal(t, 3, len(users))
	assert.Equal(t, 1, admins)
	assert.Equal(t, 2, regular)
}

func TestDefaultAccountManager_ExternalCache(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)
	externalUser := &types.User{
		Id:     "externalUser",
		Role:   types.UserRoleUser,
		Issued: types.UserIssuedIntegration,
		IntegrationReference: integration_reference.IntegrationReference{
			ID:              1,
			IntegrationType: "external",
		},
	}
	account.Users[externalUser.Id] = externalUser

	//nolint:staticcheck
	err = store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:              store,
		eventStore:         &activity.InMemoryEventStore{},
		idpManager:         &idp.GoogleWorkspaceManager{}, // empty manager
		cacheLoading:       map[string]chan struct{}{},
		permissionsManager: permissionsManager,
	}

	cacheStore, err := nbcache.NewStore(context.Background(), nbcache.DefaultIDPCacheExpirationMax, nbcache.DefaultIDPCacheCleanupInterval, nbcache.DefaultIDPCacheOpenConn)
	assert.NoError(t, err)
	am.externalCacheManager = nbcache.NewUserDataCache(cacheStore)
	am.cacheManager = nbcache.NewAccountUserDataCache(am.loadAccount, cacheStore)
	// pretend that we receive mockUserID from IDP
	err = am.cacheManager.Set(am.ctx, mockAccountID, []*idp.UserData{{Name: mockUserID, ID: mockUserID}}, time.Minute)
	assert.NoError(t, err)

	cacheManager := am.GetExternalCacheManager()
	tud := &idp.UserData{ID: externalUser.Id, Name: "Test User", Email: "user@example.com"}
	cacheKeyUser := externalUser.IntegrationReference.CacheKey(mockAccountID, externalUser.Id)
	err = cacheManager.Set(context.Background(), cacheKeyUser, tud, time.Minute)
	assert.NoError(t, err)
	cacheKeyAccount := externalUser.IntegrationReference.CacheKey(mockAccountID)
	err = cacheManager.SetUsers(context.Background(), cacheKeyAccount, []*idp.UserData{tud}, time.Minute)
	assert.NoError(t, err)

	infos, err := am.GetUsersFromAccount(context.Background(), mockAccountID, mockUserID)
	assert.NoError(t, err)
	assert.Equal(t, 2, len(infos))
	var user *types.UserInfo
	for _, info := range infos {
		if info.ID == externalUser.Id {
			user = info
		}
	}
	assert.NotNil(t, user)
	assert.Equal(t, "user@example.com", user.Email)
}

func TestUser_IsAdmin(t *testing.T) {

	user := types.NewAdminUser(mockUserID)
	assert.True(t, user.HasAdminPower())

	user = types.NewRegularUser(mockUserID, "", "")
	assert.False(t, user.HasAdminPower())
}

func TestUser_GetUsersFromAccount_ForAdmin(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)
	account.Users[mockServiceUserID] = &types.User{
		Id:            mockServiceUserID,
		Role:          "user",
		IsServiceUser: true,
	}

	//nolint:staticcheck
	err = store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:              store,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissionsManager,
	}

	users, err := am.GetUsersFromAccount(context.Background(), mockAccountID, mockUserID)
	if err != nil {
		t.Fatalf("Error when getting users from account: %s", err)
	}

	assert.Equal(t, 2, len(users))
}

func TestUser_GetUsersFromAccount_StoredInfo(t *testing.T) {
	s, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)
	account.Users["stored"] = types.NewRegularUser("stored", "db@example.com", "DB Name")
	account.Users["empty"] = types.NewRegularUser("empty", "", "")
	// the IdP doesn't return this one, so only the stored values are known
	notInIdP := types.NewRegularUser("not-in-idp", "invited@example.com", "Invited Name")
	notInIdP.InvitePending = true
	account.Users[notInIdP.Id] = notInIdP

	//nolint:staticcheck
	require.NoError(t, s.SaveAccount(context.Background(), account))

	am := DefaultAccountManager{
		Store:              s,
		eventStore:         &activity.InMemoryEventStore{},
		cacheLoading:       map[string]chan struct{}{},
		permissionsManager: permissions.NewManager(s),
		idpManager: &idp.MockIDP{
			GetAccountFunc: func(_ context.Context, _ string) ([]*idp.UserData, error) {
				return []*idp.UserData{
					{ID: "stored", Email: "idp@example.com", Name: "IdP Name"},
					{ID: "empty", Email: "empty@example.com", Name: "Empty Name"},
				}, nil
			},
		},
	}

	cs, err := nbcache.NewStore(context.Background(), nbcache.DefaultIDPCacheExpirationMax, nbcache.DefaultIDPCacheCleanupInterval, nbcache.DefaultIDPCacheOpenConn)
	require.NoError(t, err)
	am.cacheManager = nbcache.NewAccountUserDataCache(am.loadAccount, cs)

	users, err := am.GetUsersFromAccount(context.Background(), mockAccountID, mockUserID)
	require.NoError(t, err)

	assert.Equal(t, "db@example.com", users["stored"].Email, "the stored email must take precedence")
	assert.Equal(t, "DB Name", users["stored"].Name, "the stored name must take precedence")
	assert.Equal(t, "empty@example.com", users["empty"].Email, "an empty stored email must come from the IdP")
	assert.Equal(t, "Empty Name", users["empty"].Name, "an empty stored name must come from the IdP")
	assert.Equal(t, "invited@example.com", users[notInIdP.Id].Email, "a user missing from the IdP must show its stored email")
	assert.Equal(t, "Invited Name", users[notInIdP.Id].Name, "a user missing from the IdP must show its stored name")
	assert.Equal(t, string(types.UserStatusInvited), users[notInIdP.Id].Status, "the stored pending invite must show as invited")
}

func TestUser_GetUsersFromAccount_ForUser(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)
	account.Users[mockServiceUserID] = &types.User{
		Id:            mockServiceUserID,
		Role:          "user",
		IsServiceUser: true,
	}

	//nolint:staticcheck
	err = store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatalf("Error when saving account: %s", err)
	}

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:              store,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissionsManager,
	}

	users, err := am.GetUsersFromAccount(context.Background(), mockAccountID, mockServiceUserID)
	if err != nil {
		t.Fatalf("Error when getting users from account: %s", err)
	}

	// Service users should see all users
	assert.Equal(t, 2, len(users))
}

func TestDefaultAccountManager_SaveUser(t *testing.T) {
	manager, _ := createManagerWithNetworkMapStore(t)

	regularUserID := "regularUser"
	serviceUserID := "serviceUser"
	adminUserID := "adminUser"
	ownerUserID := "ownerUser"

	tt := []struct {
		name        string
		initiatorID string
		update      *types.User
		expectedErr bool
	}{
		{
			name:        "Should_Fail_To_Update_Admin_Role",
			expectedErr: true,
			initiatorID: adminUserID,
			update: &types.User{
				Id:      adminUserID,
				Role:    types.UserRoleUser,
				Blocked: false,
			},
		}, {
			name:        "Should_Fail_When_Admin_Blocks_Themselves",
			expectedErr: true,
			initiatorID: adminUserID,
			update: &types.User{
				Id:      adminUserID,
				Role:    types.UserRoleAdmin,
				Blocked: true,
			},
		},
		{
			name:        "Should_Fail_To_Update_Non_Existing_User",
			expectedErr: true,
			initiatorID: adminUserID,
			update: &types.User{
				Id:      userID,
				Role:    types.UserRoleAdmin,
				Blocked: true,
			},
		},
		{
			name:        "Should_Fail_To_Update_When_Initiator_Is_Not_An_Admin",
			expectedErr: true,
			initiatorID: regularUserID,
			update: &types.User{
				Id:      adminUserID,
				Role:    types.UserRoleAdmin,
				Blocked: true,
			},
		},
		{
			name:        "Should_Update_User",
			expectedErr: false,
			initiatorID: adminUserID,
			update: &types.User{
				Id:      regularUserID,
				Role:    types.UserRoleAdmin,
				Blocked: true,
			},
		},
		{
			name:        "Should_Transfer_Owner_Role_To_User",
			expectedErr: false,
			initiatorID: ownerUserID,
			update: &types.User{
				Id:      adminUserID,
				Role:    types.UserRoleAdmin,
				Blocked: false,
			},
		},
		{
			name:        "Should_Fail_To_Transfer_Owner_Role_To_Service_User",
			expectedErr: true,
			initiatorID: ownerUserID,
			update: &types.User{
				Id:      serviceUserID,
				Role:    types.UserRoleOwner,
				Blocked: false,
			},
		},
		{
			name:        "Should_Fail_To_Update_Owner_User_Role_By_Admin",
			expectedErr: true,
			initiatorID: adminUserID,
			update: &types.User{
				Id:      ownerUserID,
				Role:    types.UserRoleAdmin,
				Blocked: false,
			},
		},
		{
			name:        "Should_Fail_To_Update_Owner_User_Role_By_User",
			expectedErr: true,
			initiatorID: regularUserID,
			update: &types.User{
				Id:      ownerUserID,
				Role:    types.UserRoleAdmin,
				Blocked: false,
			},
		},
		{
			name:        "Should_Fail_To_Update_Owner_User_Role_By_Service_User",
			expectedErr: true,
			initiatorID: serviceUserID,
			update: &types.User{
				Id:      ownerUserID,
				Role:    types.UserRoleAdmin,
				Blocked: false,
			},
		},
		{
			name:        "Should_Fail_To_Update_Owner_Role_By_Admin",
			expectedErr: true,
			initiatorID: adminUserID,
			update: &types.User{
				Id:      regularUserID,
				Role:    types.UserRoleOwner,
				Blocked: false,
			},
		},
		{
			name:        "Should_Fail_To_Block_Owner_Role_By_Admin",
			expectedErr: true,
			initiatorID: adminUserID,
			update: &types.User{
				Id:      ownerUserID,
				Role:    types.UserRoleOwner,
				Blocked: true,
			},
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {

			// create an account and an admin user
			account, err := manager.GetOrCreateAccountByUser(context.Background(), auth.UserAuth{UserId: ownerUserID, Domain: "netbird.io"})
			if err != nil {
				t.Fatal(err)
			}

			// create other users
			account.Users[regularUserID] = types.NewRegularUser(regularUserID, "", "")
			account.Users[adminUserID] = types.NewAdminUser(adminUserID)
			account.Users[serviceUserID] = &types.User{IsServiceUser: true, Id: serviceUserID, Role: types.UserRoleAdmin, ServiceUserName: "service"}
			err = manager.Store.SaveAccount(context.Background(), account)
			if err != nil {
				t.Fatal(err)
			}

			updated, err := manager.SaveUser(context.Background(), account.Id, tc.initiatorID, tc.update)
			if tc.expectedErr {
				require.Errorf(t, err, "expecting SaveUser to throw an error")
			} else {
				require.NoError(t, err, "expecting SaveUser not to throw an error")
				assert.NotNil(t, updated)

				assert.Equal(t, string(tc.update.Role), updated.Role)
				assert.Equal(t, tc.update.IsBlocked(), updated.IsBlocked)
			}
		})
	}
}

func TestUserAccountPeersUpdate(t *testing.T) {
	runPeerUpdateTest(t, func(t *testing.T) {
		// account groups propagation is enabled
		manager, updateManager, account, peer1, peer2, peer3 := setupNetworkMapTest(t)

		err := manager.CreateGroup(context.Background(), account.Id, userID, &types.Group{
			ID:    "groupA",
			Name:  "GroupA",
			Peers: []string{peer1.ID, peer2.ID, peer3.ID},
		})
		require.NoError(t, err)

		policy := &types.Policy{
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
		}
		_, err = manager.SavePolicy(context.Background(), account.Id, userID, policy, true)
		require.NoError(t, err)

		updMsg := updateManager.CreateChannel(context.Background(), peer1.ID)
		t.Cleanup(func() {
			updateManager.CloseChannel(context.Background(), peer1.ID)
		})

		// Creating a new regular user should send peer update (as users are not filtered yet)
		step(t, "creating new regular user with no groups", func(t *testing.T) {
			settleAffectedUpdates(updMsg)

			done := make(chan struct{})
			go func() {
				peerShouldReceiveUpdate(t, updMsg)
				close(done)
			}()

			_, err = manager.SaveOrAddUser(context.Background(), account.Id, userID, &types.User{
				Id:        "regularUser1",
				AccountID: account.Id,
				Role:      types.UserRoleUser,
				Issued:    types.UserIssuedAPI,
			}, true)
			require.NoError(t, err)

			select {
			case <-done:
			case <-time.After(peerUpdateTimeout):
				t.Error("timeout waiting for peerShouldReceiveUpdate")
			}
		})

		// saving an unchanged user with no linked peers should not update account peers and not send peer update
		step(t, "updating user with no linked peers", func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				peerShouldNotReceiveUpdate(t, updMsg)
				close(done)
			}()

			_, err = manager.SaveOrAddUser(context.Background(), account.Id, userID, &types.User{
				Id:        "regularUser1",
				AccountID: account.Id,
				Role:      types.UserRoleUser,
				Issued:    types.UserIssuedAPI,
			}, false)
			require.NoError(t, err)

			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("timeout waiting for peerShouldNotReceiveUpdate")
			}
		})

		// drain any buffered updates from previous subtests
		drainPeerUpdates(updMsg)

		// deleting a user with no linked peers changes the allowed-user set and sends peer update
		step(t, "deleting user with no linked peers", func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				peerShouldReceiveUpdate(t, updMsg)
				close(done)
			}()

			err = manager.DeleteUser(context.Background(), account.Id, userID, "regularUser1")
			require.NoError(t, err)

			select {
			case <-done:
			case <-time.After(peerUpdateTimeout):
				t.Error("timeout waiting for peerShouldReceiveUpdate")
			}
		})

		// create a user and add new peer with the user
		_, err = manager.SaveOrAddUser(context.Background(), account.Id, userID, &types.User{
			Id:        "regularUser2",
			AccountID: account.Id,
			Role:      types.UserRoleAdmin,
			Issued:    types.UserIssuedAPI,
		}, true)
		require.NoError(t, err)

		key, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)

		expectedPeerKey := key.PublicKey().String()
		peer4, _, _, _, err := manager.AddPeer(context.Background(), "", "", "regularUser2", &nbpeer.Peer{
			Key:  expectedPeerKey,
			Meta: nbpeer.PeerSystemMeta{Hostname: expectedPeerKey},
		}, false)
		require.NoError(t, err)

		// updating user with linked peers should update account peers and send peer update
		step(t, "updating user with linked peers", func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				peerShouldReceiveUpdate(t, updMsg)
				close(done)
			}()

			_, err = manager.SaveOrAddUser(context.Background(), account.Id, userID, &types.User{
				Id:        "regularUser2",
				AccountID: account.Id,
				Role:      types.UserRoleAdmin,
				Issued:    types.UserIssuedAPI,
			}, false)
			require.NoError(t, err)

			select {
			case <-done:
			case <-time.After(peerUpdateTimeout):
				t.Error("timeout waiting for peerShouldReceiveUpdate")
			}
		})

		peer4UpdMsg := updateManager.CreateChannel(context.Background(), peer4.ID)
		t.Cleanup(func() {
			updateManager.CloseChannel(context.Background(), peer4.ID)
		})

		// deleting user with linked peers should update account peers and send peer update
		step(t, "deleting user with linked peers", func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				peerShouldReceiveUpdate(t, peer4UpdMsg)
				close(done)
			}()

			err = manager.DeleteUser(context.Background(), account.Id, userID, "regularUser2")
			require.NoError(t, err)

			select {
			case <-done:
			case <-time.After(peerUpdateTimeout):
				t.Error("timeout waiting for peerShouldReceiveUpdate")
			}
		})
	})
}

// sshUserAuthorizations are the ways an SSH rule authorizes a single user: through
// a group mapping the user, or by naming the user ID directly.
var sshUserAuthorizations = map[string]func(rule *types.PolicyRule, sshUserID string){
	"authorized group": func(rule *types.PolicyRule, _ string) {
		rule.AuthorizedGroups = map[string][]string{"sshUsers": {"root"}}
	},
	"authorized user": func(rule *types.PolicyRule, sshUserID string) {
		rule.AuthorizedUser = sshUserID
	},
}

func setupSSHAuthorizedUserTest(t *testing.T, sshUser *types.User, authorize func(rule *types.PolicyRule, sshUserID string)) (*DefaultAccountManager, *types.Account, <-chan *network_map.UpdateMessage) {
	t.Helper()
	ctx := context.Background()

	manager, updateManager, account, _, peer2, peer3 := setupNetworkMapTest(t)

	policies, err := manager.Store.GetAccountPolicies(ctx, store.LockingStrengthNone, account.Id)
	require.NoError(t, err)
	for _, p := range policies {
		require.NoError(t, manager.Store.DeletePolicy(ctx, account.Id, p.ID))
	}

	require.NoError(t, manager.CreateGroup(ctx, account.Id, userID, &types.Group{ID: "sshSources", Name: "sshSources", Peers: []string{peer3.ID}}))
	require.NoError(t, manager.CreateGroup(ctx, account.Id, userID, &types.Group{ID: "sshDestinations", Name: "sshDestinations", Peers: []string{peer2.ID}}))
	require.NoError(t, manager.CreateGroup(ctx, account.Id, userID, &types.Group{ID: "sshUsers", Name: "sshUsers"}))

	rule := &types.PolicyRule{
		Enabled:      true,
		Sources:      []string{"sshSources"},
		Destinations: []string{"sshDestinations"},
		Protocol:     types.PolicyRuleProtocolNetbirdSSH,
		Action:       types.PolicyTrafficActionAccept,
	}
	authorize(rule, sshUser.Id)
	_, err = manager.SavePolicy(ctx, account.Id, userID, &types.Policy{Enabled: true, Rules: []*types.PolicyRule{rule}}, true)
	require.NoError(t, err)

	sshUser.AccountID = account.Id
	sshUser.Role = types.UserRoleUser
	sshUser.Issued = types.UserIssuedAPI
	sshUser.AutoGroups = []string{"sshUsers"}
	_, err = manager.SaveOrAddUser(ctx, account.Id, userID, sshUser, true)
	require.NoError(t, err)

	updMsg := updateManager.CreateChannel(ctx, peer2.ID)
	t.Cleanup(func() {
		updateManager.CloseChannel(ctx, peer2.ID)
	})
	settleAffectedUpdates(updMsg)

	return manager, account, updMsg
}

func TestUser_Block_RefreshesSSHDestinationsAuthorizingUser(t *testing.T) {
	for name, authorize := range sshUserAuthorizations {
		t.Run(name, func(t *testing.T) {
			runPeerUpdateTest(t, func(t *testing.T) {
				sshUser := &types.User{Id: "sshUser"}
				manager, account, destUpdates := setupSSHAuthorizedUserTest(t, sshUser, authorize)
				ctx := context.Background()

				key, err := wgtypes.GeneratePrivateKey()
				require.NoError(t, err)
				_, _, _, _, err = manager.AddPeer(ctx, "", "", sshUser.Id, &nbpeer.Peer{
					Key:  key.PublicKey().String(),
					Meta: nbpeer.PeerSystemMeta{Hostname: "ssh-user-peer"},
				}, false)
				require.NoError(t, err)
				settleAffectedUpdates(destUpdates)

				blocked := sshUser.Copy()
				blocked.Blocked = true
				_, err = manager.SaveOrAddUser(ctx, account.Id, userID, blocked, false)
				require.NoError(t, err)

				peerShouldReceiveUpdate(t, destUpdates)
			})
		})
	}
}

func TestUser_Delete_WithoutPeers_RefreshesSSHDestinationsAuthorizingUser(t *testing.T) {
	for name, authorize := range sshUserAuthorizations {
		t.Run(name, func(t *testing.T) {
			runPeerUpdateTest(t, func(t *testing.T) {
				manager, account, destUpdates := setupSSHAuthorizedUserTest(t, &types.User{Id: "sshUser"}, authorize)

				require.NoError(t, manager.DeleteUser(context.Background(), account.Id, userID, "sshUser"))

				peerShouldReceiveUpdate(t, destUpdates)
			})
		})
	}
}

func TestSaveOrAddUser_PreventAccountSwitch(t *testing.T) {
	s, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account1 := newAccountWithId(context.Background(), "account1", "ownerAccount1", "", "", "", false)
	targetId := "user2"
	account1.Users[targetId] = &types.User{
		Id:              targetId,
		AccountID:       account1.Id,
		ServiceUserName: "user2username",
	}
	//nolint:staticcheck
	require.NoError(t, s.SaveAccount(context.Background(), account1))

	account2 := newAccountWithId(context.Background(), "account2", "ownerAccount2", "", "", "", false)
	//nolint:staticcheck
	require.NoError(t, s.SaveAccount(context.Background(), account2))

	permissionsManager := permissions.NewManager(s)
	am := DefaultAccountManager{
		Store:              s,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissionsManager,
	}

	_, err = am.SaveOrAddUser(context.Background(), "account2", "ownerAccount2", account1.Users[targetId], true)
	assert.Error(t, err, "update user to another account should fail")

	user, err := s.GetUserByUserID(context.Background(), store.LockingStrengthNone, targetId)
	require.NoError(t, err)
	assert.Equal(t, account1.Users[targetId].Id, user.Id)
	assert.Equal(t, account1.Users[targetId].AccountID, user.AccountID)
	assert.Equal(t, account1.Users[targetId].AutoGroups, user.AutoGroups)
}

func TestDefaultAccountManager_GetCurrentUserInfo(t *testing.T) {
	store, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	if err != nil {
		t.Fatalf("Error when creating store: %s", err)
	}
	t.Cleanup(cleanup)

	account1 := newAccountWithId(context.Background(), "account1", "account1Owner", "", "", "", false)
	account1.Settings.RegularUsersViewBlocked = false
	account1.Users["blocked-user"] = &types.User{
		Id:        "blocked-user",
		AccountID: account1.Id,
		Blocked:   true,
	}
	account1.Users["service-user"] = &types.User{
		Id:              "service-user",
		IsServiceUser:   true,
		ServiceUserName: "service-user",
	}
	account1.Users["regular-user"] = &types.User{
		Id:   "regular-user",
		Role: types.UserRoleUser,
	}
	account1.Users["admin-user"] = &types.User{
		Id:   "admin-user",
		Role: types.UserRoleAdmin,
	}
	//nolint:staticcheck
	require.NoError(t, store.SaveAccount(context.Background(), account1))

	account2 := newAccountWithId(context.Background(), "account2", "account2Owner", "", "", "", false)
	account2.Users["settings-blocked-user"] = &types.User{
		Id:   "settings-blocked-user",
		Role: types.UserRoleUser,
	}
	//nolint:staticcheck
	require.NoError(t, store.SaveAccount(context.Background(), account2))

	account3 := newAccountWithId(context.Background(), "account3", "account3Owner", "", "owner@example.com", "", false)
	account3.Users["pending-user"] = &types.User{
		Id:              "pending-user",
		AccountID:       account3.Id,
		Role:            types.UserRoleUser,
		Blocked:         true,
		PendingApproval: true,
	}
	//nolint:staticcheck
	require.NoError(t, store.SaveAccount(context.Background(), account3))

	// The owner has no address to name, so the refusal falls back to the generic one.
	account4 := newAccountWithId(context.Background(), "account4", "account4Owner", "", "", "", false)
	account4.Users["pending-user-without-owner-email"] = &types.User{
		Id:              "pending-user-without-owner-email",
		AccountID:       account4.Id,
		Role:            types.UserRoleUser,
		Blocked:         true,
		PendingApproval: true,
	}
	//nolint:staticcheck
	require.NoError(t, store.SaveAccount(context.Background(), account4))

	// No user holds the owner role, so the owner lookup itself fails.
	account5 := newAccountWithId(context.Background(), "account5", "account5Admin", "", "", "", false)
	account5.Users["account5Admin"].Role = types.UserRoleAdmin
	account5.Users["pending-user-without-owner"] = &types.User{
		Id:              "pending-user-without-owner",
		AccountID:       account5.Id,
		Role:            types.UserRoleUser,
		Blocked:         true,
		PendingApproval: true,
	}
	//nolint:staticcheck
	require.NoError(t, store.SaveAccount(context.Background(), account5))

	account6 := newAccountWithId(context.Background(), "account6", "account6Owner", "", "stranger@example.com", "", false)
	//nolint:staticcheck
	require.NoError(t, store.SaveAccount(context.Background(), account6))

	permissionsManager := permissions.NewManager(store)
	am := DefaultAccountManager{
		Store:              store,
		eventStore:         &activity.InMemoryEventStore{},
		permissionsManager: permissionsManager,
	}

	tt := []struct {
		name           string
		userAuth       auth.UserAuth
		expectedErr    error
		expectedResult *users.UserInfoWithPermissions
	}{
		{
			name:        "not found",
			userAuth:    auth.UserAuth{AccountId: account1.Id, UserId: "not-found"},
			expectedErr: status.NewUserNotFoundError("not-found"),
		},
		{
			name:        "not part of account",
			userAuth:    auth.UserAuth{AccountId: account1.Id, UserId: "account2Owner"},
			expectedErr: status.NewUserNotPartOfAccountError(),
		},
		{
			name:        "blocked",
			userAuth:    auth.UserAuth{AccountId: account1.Id, UserId: "blocked-user"},
			expectedErr: status.NewUserBlockedError(),
		},
		{
			name:        "service user",
			userAuth:    auth.UserAuth{AccountId: account1.Id, UserId: "service-user"},
			expectedErr: status.NewPermissionDeniedError(),
		},
		{
			name:        "pending approval names the owner",
			userAuth:    auth.UserAuth{AccountId: account3.Id, UserId: "pending-user"},
			expectedErr: status.NewUserPendingApprovalByOwnerError("ow****r@example.com"),
		},
		{
			name:        "pending approval without an owner address",
			userAuth:    auth.UserAuth{AccountId: account4.Id, UserId: "pending-user-without-owner-email"},
			expectedErr: status.NewUserPendingApprovalError(),
		},
		{
			name:        "pending approval without an owner",
			userAuth:    auth.UserAuth{AccountId: account5.Id, UserId: "pending-user-without-owner"},
			expectedErr: status.NewUserPendingApprovalError(),
		},
		{
			// The account claim points at an account the caller is not in. The
			// owner named has to be the one of the account holding the caller's
			// own record, never the one the claim asks for.
			name:        "pending approval ignores a mismatched account claim",
			userAuth:    auth.UserAuth{AccountId: account6.Id, UserId: "pending-user"},
			expectedErr: status.NewUserPendingApprovalByOwnerError("ow****r@example.com"),
		},
		{
			name:        "blocked user answers before the account claim is validated",
			userAuth:    auth.UserAuth{AccountId: account6.Id, UserId: "blocked-user"},
			expectedErr: status.NewUserBlockedError(),
		},
		{
			name:     "owner user",
			userAuth: auth.UserAuth{AccountId: account1.Id, UserId: "account1Owner"},
			expectedResult: &users.UserInfoWithPermissions{
				UserInfo: &types.UserInfo{
					ID:                   "account1Owner",
					Name:                 "",
					Role:                 "owner",
					AutoGroups:           []string{},
					Status:               "active",
					IsServiceUser:        false,
					IsBlocked:            false,
					NonDeletable:         false,
					LastLogin:            time.Time{},
					Issued:               "api",
					IntegrationReference: integration_reference.IntegrationReference{},
				},
				Permissions: mergeRolePermissions(roles.Owner),
			},
		},
		{
			name:     "regular user",
			userAuth: auth.UserAuth{AccountId: account1.Id, UserId: "regular-user"},
			expectedResult: &users.UserInfoWithPermissions{
				UserInfo: &types.UserInfo{
					ID:                   "regular-user",
					Name:                 "",
					Role:                 "user",
					Status:               "active",
					IsServiceUser:        false,
					IsBlocked:            false,
					NonDeletable:         false,
					LastLogin:            time.Time{},
					Issued:               "api",
					IntegrationReference: integration_reference.IntegrationReference{},
				},
				Permissions: mergeRolePermissions(roles.User),
			},
		},
		{
			name:     "admin user",
			userAuth: auth.UserAuth{AccountId: account1.Id, UserId: "admin-user"},
			expectedResult: &users.UserInfoWithPermissions{
				UserInfo: &types.UserInfo{
					ID:                   "admin-user",
					Name:                 "",
					Role:                 "admin",
					Status:               "active",
					IsServiceUser:        false,
					IsBlocked:            false,
					NonDeletable:         false,
					LastLogin:            time.Time{},
					Issued:               "api",
					IntegrationReference: integration_reference.IntegrationReference{},
				},
				Permissions: mergeRolePermissions(roles.Admin),
			},
		},
		{
			name:     "settings blocked regular user",
			userAuth: auth.UserAuth{AccountId: account2.Id, UserId: "settings-blocked-user"},
			expectedResult: &users.UserInfoWithPermissions{
				UserInfo: &types.UserInfo{
					ID:                   "settings-blocked-user",
					Name:                 "",
					Role:                 "user",
					Status:               "active",
					IsServiceUser:        false,
					IsBlocked:            false,
					NonDeletable:         false,
					LastLogin:            time.Time{},
					Issued:               "api",
					IntegrationReference: integration_reference.IntegrationReference{},
				},
				Permissions: mergeRolePermissions(roles.User),
				Restricted:  true,
			},
		},

		{
			name:     "settings blocked regular user child account",
			userAuth: auth.UserAuth{AccountId: account2.Id, UserId: "settings-blocked-user", IsChild: true},
			expectedResult: &users.UserInfoWithPermissions{
				UserInfo: &types.UserInfo{
					ID:                   "settings-blocked-user",
					Name:                 "",
					Role:                 "user",
					Status:               "active",
					IsServiceUser:        false,
					IsBlocked:            false,
					NonDeletable:         false,
					LastLogin:            time.Time{},
					Issued:               "api",
					IntegrationReference: integration_reference.IntegrationReference{},
				},
				Permissions: mergeRolePermissions(roles.User),
				Restricted:  false,
			},
		},
		{
			name:     "settings blocked owner user",
			userAuth: auth.UserAuth{AccountId: account2.Id, UserId: "account2Owner"},
			expectedResult: &users.UserInfoWithPermissions{
				UserInfo: &types.UserInfo{
					ID:                   "account2Owner",
					Name:                 "",
					Role:                 "owner",
					AutoGroups:           []string{},
					Status:               "active",
					IsServiceUser:        false,
					IsBlocked:            false,
					NonDeletable:         false,
					LastLogin:            time.Time{},
					Issued:               "api",
					IntegrationReference: integration_reference.IntegrationReference{},
				},
				Permissions: mergeRolePermissions(roles.Owner),
			},
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			result, err := am.GetCurrentUserInfo(context.Background(), tc.userAuth)

			if tc.expectedErr != nil {
				assert.Equal(t, err, tc.expectedErr)
				return
			}

			require.NoError(t, err)
			assert.EqualValues(t, tc.expectedResult, result)
		})
	}
}

func mergeRolePermissions(role roles.RolePermissions) roles.Permissions {
	permissions := roles.Permissions{}

	for k := range modules.All {
		if rolePermissions, ok := role.Permissions[k]; ok {
			permissions[k] = rolePermissions
			continue
		}
		permissions[k] = role.AutoAllowNew
	}

	return permissions
}

func TestApproveUser(t *testing.T) {
	manager, _ := createManagerWithNetworkMapStore(t)

	// Create account with admin and pending approval user
	account := newAccountWithId(context.Background(), "account-1", "admin-user", "example.com", "", "", false)
	err := manager.Store.SaveAccount(context.Background(), account)
	require.NoError(t, err)

	// Create admin user
	adminUser := types.NewAdminUser("admin-user")
	adminUser.AccountID = account.Id
	err = manager.Store.SaveUser(context.Background(), adminUser)
	require.NoError(t, err)

	// Create user pending approval
	pendingUser := types.NewRegularUser("pending-user", "", "")
	pendingUser.AccountID = account.Id
	pendingUser.Blocked = true
	pendingUser.PendingApproval = true
	err = manager.Store.SaveUser(context.Background(), pendingUser)
	require.NoError(t, err)

	// Test successful approval
	approvedUser, err := manager.ApproveUser(context.Background(), account.Id, adminUser.Id, pendingUser.Id)
	require.NoError(t, err)
	assert.False(t, approvedUser.IsBlocked)
	assert.False(t, approvedUser.PendingApproval)

	// Verify user is updated in store
	updatedUser, err := manager.Store.GetUserByUserID(context.Background(), store.LockingStrengthNone, pendingUser.Id)
	require.NoError(t, err)
	assert.False(t, updatedUser.Blocked)
	assert.False(t, updatedUser.PendingApproval)

	// Test approval of non-pending user should fail
	_, err = manager.ApproveUser(context.Background(), account.Id, adminUser.Id, pendingUser.Id)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not pending approval")

	// Test approval by non-admin should fail
	regularUser := types.NewRegularUser("regular-user", "", "")
	regularUser.AccountID = account.Id
	err = manager.Store.SaveUser(context.Background(), regularUser)
	require.NoError(t, err)

	pendingUser2 := types.NewRegularUser("pending-user-2", "", "")
	pendingUser2.AccountID = account.Id
	pendingUser2.Blocked = true
	pendingUser2.PendingApproval = true
	err = manager.Store.SaveUser(context.Background(), pendingUser2)
	require.NoError(t, err)

	_, err = manager.ApproveUser(context.Background(), account.Id, regularUser.Id, pendingUser2.Id)
	require.Error(t, err)
}

func TestRejectUser(t *testing.T) {
	manager, _ := createManagerWithNetworkMapStore(t)

	// Create account with admin and pending approval user
	account := newAccountWithId(context.Background(), "account-1", "admin-user", "example.com", "", "", false)
	err := manager.Store.SaveAccount(context.Background(), account)
	require.NoError(t, err)

	// Create admin user
	adminUser := types.NewAdminUser("admin-user")
	adminUser.AccountID = account.Id
	err = manager.Store.SaveUser(context.Background(), adminUser)
	require.NoError(t, err)

	// Create user pending approval
	pendingUser := types.NewRegularUser("pending-user", "", "")
	pendingUser.AccountID = account.Id
	pendingUser.Blocked = true
	pendingUser.PendingApproval = true
	err = manager.Store.SaveUser(context.Background(), pendingUser)
	require.NoError(t, err)

	// Test successful rejection
	err = manager.RejectUser(context.Background(), account.Id, adminUser.Id, pendingUser.Id)
	require.NoError(t, err)

	// Verify user is deleted from store
	_, err = manager.Store.GetUserByUserID(context.Background(), store.LockingStrengthNone, pendingUser.Id)
	require.Error(t, err)

	// Test rejection of non-pending user should fail
	regularUser := types.NewRegularUser("regular-user", "", "")
	regularUser.AccountID = account.Id
	err = manager.Store.SaveUser(context.Background(), regularUser)
	require.NoError(t, err)

	err = manager.RejectUser(context.Background(), account.Id, adminUser.Id, regularUser.Id)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not pending approval")

	// Test rejection by non-admin should fail
	pendingUser2 := types.NewRegularUser("pending-user-2", "", "")
	pendingUser2.AccountID = account.Id
	pendingUser2.Blocked = true
	pendingUser2.PendingApproval = true
	err = manager.Store.SaveUser(context.Background(), pendingUser2)
	require.NoError(t, err)

	err = manager.RejectUser(context.Background(), account.Id, regularUser.Id, pendingUser2.Id)
	require.Error(t, err)
}

func TestUser_Operations_WithEmbeddedIDP(t *testing.T) {
	ctx := context.Background()

	// Create temporary directory for Dex
	tmpDir := t.TempDir()
	dexDataDir := tmpDir + "/dex"
	require.NoError(t, os.MkdirAll(dexDataDir, 0700))

	// Create embedded IDP config
	embeddedIdPConfig := &idp.EmbeddedIdPConfig{
		Enabled: true,
		Issuer:  "http://localhost:5556/dex",
		Storage: idp.EmbeddedStorageConfig{
			Type: "sqlite3",
			Config: idp.EmbeddedStorageTypeConfig{
				File: dexDataDir + "/dex.db",
			},
		},
	}

	// Create embedded IDP manager
	embeddedIdp, err := idp.NewEmbeddedIdPManager(ctx, embeddedIdPConfig, nil)
	require.NoError(t, err)
	defer func() { _ = embeddedIdp.Stop(ctx) }()

	// Create test store
	testStore, cleanup, err := store.NewTestStoreFromSQL(ctx, "", tmpDir)
	require.NoError(t, err)
	defer cleanup()

	// Create account with owner user
	account := newAccountWithId(ctx, mockAccountID, mockUserID, "", "owner@test.com", "Owner User", false)
	//nolint:staticcheck
	require.NoError(t, testStore.SaveAccount(ctx, account))

	// Create mock network map controller
	ctrl := gomock.NewController(t)
	networkMapControllerMock := network_map.NewMockController(ctrl)
	networkMapControllerMock.EXPECT().
		OnPeersDeleted(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		Return(nil).
		AnyTimes()

	// Create account manager with embedded IDP
	permissionsManager := permissions.NewManager(testStore)
	am := DefaultAccountManager{
		Store:                testStore,
		eventStore:           &activity.InMemoryEventStore{},
		permissionsManager:   permissionsManager,
		idpManager:           embeddedIdp,
		cacheLoading:         map[string]chan struct{}{},
		networkMapController: networkMapControllerMock,
	}

	// Initialize cache manager
	cacheStore, err := nbcache.NewStore(ctx, nbcache.DefaultIDPCacheExpirationMax, nbcache.DefaultIDPCacheCleanupInterval, nbcache.DefaultIDPCacheOpenConn)
	require.NoError(t, err)
	am.cacheManager = nbcache.NewAccountUserDataCache(am.loadAccount, cacheStore)
	am.externalCacheManager = nbcache.NewUserDataCache(cacheStore)

	t.Run("create regular user returns password", func(t *testing.T) {
		userInfo, err := am.CreateUser(ctx, mockAccountID, mockUserID, &types.UserInfo{
			Email:         "newuser@test.com",
			Name:          "New User",
			Role:          "user",
			AutoGroups:    []string{},
			IsServiceUser: false,
		})
		require.NoError(t, err)
		require.NotNil(t, userInfo)

		// Verify user data
		assert.Equal(t, "newuser@test.com", userInfo.Email)
		assert.Equal(t, "New User", userInfo.Name)
		assert.Equal(t, "user", userInfo.Role)
		assert.NotEmpty(t, userInfo.ID)

		// IMPORTANT: Password should be returned for embedded IDP
		assert.NotEmpty(t, userInfo.Password, "Password should be returned for embedded IDP user")
		t.Logf("Created user: ID=%s, Email=%s, Password=%s", userInfo.ID, userInfo.Email, userInfo.Password)

		// Verify user ID is in Dex encoded format
		rawUserID, connectorID, err := dex.DecodeDexUserID(userInfo.ID)
		require.NoError(t, err)
		assert.NotEmpty(t, rawUserID)
		assert.Equal(t, "local", connectorID)
		t.Logf("Decoded user ID: rawUserID=%s, connectorID=%s", rawUserID, connectorID)

		// Verify user exists in database with correct data
		dbUser, err := testStore.GetUserByUserID(ctx, store.LockingStrengthNone, userInfo.ID)
		require.NoError(t, err)
		assert.Equal(t, "newuser@test.com", dbUser.Email)
		assert.Equal(t, "New User", dbUser.Name)

		// Store user ID for delete test
		createdUserID := userInfo.ID

		t.Run("delete user works", func(t *testing.T) {
			err := am.DeleteUser(ctx, mockAccountID, mockUserID, createdUserID)
			require.NoError(t, err)

			// Verify user is deleted from database
			_, err = testStore.GetUserByUserID(ctx, store.LockingStrengthNone, createdUserID)
			assert.Error(t, err, "User should be deleted from database")
		})
	})

	t.Run("create service user does not return password", func(t *testing.T) {
		userInfo, err := am.CreateUser(ctx, mockAccountID, mockUserID, &types.UserInfo{
			Name:          "Service User",
			Role:          "user",
			AutoGroups:    []string{},
			IsServiceUser: true,
		})
		require.NoError(t, err)
		require.NotNil(t, userInfo)

		assert.True(t, userInfo.IsServiceUser)
		assert.Equal(t, "Service User", userInfo.Name)
		// Service users don't have passwords
		assert.Empty(t, userInfo.Password, "Service users should not have passwords")
	})

	t.Run("duplicate email fails", func(t *testing.T) {
		// Create first user
		_, err := am.CreateUser(ctx, mockAccountID, mockUserID, &types.UserInfo{
			Email:         "duplicate@test.com",
			Name:          "First User",
			Role:          "user",
			AutoGroups:    []string{},
			IsServiceUser: false,
		})
		require.NoError(t, err)

		// Try to create second user with same email
		_, err = am.CreateUser(ctx, mockAccountID, mockUserID, &types.UserInfo{
			Email:         "duplicate@test.com",
			Name:          "Second User",
			Role:          "user",
			AutoGroups:    []string{},
			IsServiceUser: false,
		})
		assert.Error(t, err, "Creating user with duplicate email should fail")
		t.Logf("Duplicate email error: %v", err)
	})
}

func TestDefaultAccountManager_UserMutations_BumpNetworkSerial(t *testing.T) {
	manager, _, account, _, _, _ := setupNetworkMapTest(t)

	account, err := manager.Store.GetAccount(context.Background(), account.Id)
	require.NoError(t, err)
	account.Users["regular-user"] = types.NewRegularUser("regular-user", "", "")
	require.NoError(t, manager.Store.SaveAccount(context.Background(), account))

	ctx := nbcontext.WithRole(context.Background(), string(types.UserRoleOwner))

	before := networkSerial(t, manager, account.Id)
	_, err = manager.SaveUser(ctx, account.Id, userID, &types.User{Id: "regular-user", Role: types.UserRoleUser, Blocked: true})
	require.NoError(t, err)
	afterSave := networkSerial(t, manager, account.Id)
	assert.Greater(t, afterSave, before, "SaveUser must bump the serial")

	_, err = manager.deleteRegularUser(ctx, account.Id, userID, &types.UserInfo{ID: "regular-user"})
	require.NoError(t, err)
	assert.Greater(t, networkSerial(t, manager, account.Id), afterSave, "deleteRegularUser must bump the serial")
}
