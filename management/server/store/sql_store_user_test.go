package store

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/management/server/util"
	"github.com/netbirdio/netbird/shared/management/status"
	"github.com/netbirdio/netbird/util/crypt"
)

func TestSqlStore_GetAccountUsers(t *testing.T) {
	store, cleanup, err := NewTestStoreFromSQL(context.Background(), "../testdata/extended-store.sql", t.TempDir())
	t.Cleanup(cleanup)
	if err != nil {
		t.Fatal(err)
	}
	accountID := "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	account, err := store.GetAccount(context.Background(), accountID)
	require.NoError(t, err)
	users, err := store.GetAccountUsers(context.Background(), LockingStrengthNone, accountID)
	require.NoError(t, err)
	require.Len(t, users, len(account.Users))
}

func TestSqlStore_GetUserByUserID(t *testing.T) {
	store, cleanup, err := NewTestStoreFromSQL(context.Background(), "../testdata/extended-store.sql", t.TempDir())
	t.Cleanup(cleanup)
	require.NoError(t, err)

	tests := []struct {
		name        string
		userID      string
		expectError bool
	}{
		{
			name:        "retrieve existing user",
			userID:      "edafee4e-63fb-11ec-90d6-0242ac120003",
			expectError: false,
		},
		{
			name:        "retrieve non-existing user",
			userID:      "non-existing",
			expectError: true,
		},
		{
			name:        "retrieve with empty user ID",
			userID:      "",
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user, err := store.GetUserByUserID(context.Background(), LockingStrengthNone, tt.userID)
			if tt.expectError {
				require.Error(t, err)
				sErr, ok := status.FromError(err)
				require.True(t, ok)
				require.Equal(t, sErr.Type(), status.NotFound)
				require.Nil(t, user)
			} else {
				require.NoError(t, err)
				require.NotNil(t, user)
				require.Equal(t, tt.userID, user.Id)
			}
		})
	}
}

func TestSqlStore_GetUserByPATID(t *testing.T) {
	store, cleanUp, err := NewTestStoreFromSQL(context.Background(), "../testdata/store.sql", t.TempDir())
	t.Cleanup(cleanUp)
	assert.NoError(t, err)

	id := "9dj38s35-63fb-11ec-90d6-0242ac120003"

	user, err := store.GetUserByPATID(context.Background(), LockingStrengthNone, id)
	require.NoError(t, err)
	require.Equal(t, "f4f6d672-63fb-11ec-90d6-0242ac120003", user.Id)
}

func TestSqlStore_SaveUser(t *testing.T) {
	store, cleanup, err := NewTestStoreFromSQL(context.Background(), "../testdata/extended-store.sql", t.TempDir())
	t.Cleanup(cleanup)
	require.NoError(t, err)

	accountID := "bf1c8084-ba50-4ce7-9439-34653001fc3b"

	user := &types.User{
		Id:            "user-id",
		AccountID:     accountID,
		Role:          types.UserRoleAdmin,
		IsServiceUser: false,
		AutoGroups:    []string{"groupA", "groupB"},
		Blocked:       false,
		LastLogin:     util.ToPtr(time.Now().UTC()),
		CreatedAt:     time.Now().UTC().Add(-time.Hour),
		Issued:        types.UserIssuedIntegration,
	}
	err = store.SaveUser(context.Background(), user)
	require.NoError(t, err)

	saveUser, err := store.GetUserByUserID(context.Background(), LockingStrengthNone, user.Id)
	require.NoError(t, err)
	require.Equal(t, user.Id, saveUser.Id)
	require.Equal(t, user.AccountID, saveUser.AccountID)
	require.Equal(t, user.Role, saveUser.Role)
	require.Equal(t, user.AutoGroups, saveUser.AutoGroups)
	require.WithinDurationf(t, user.GetLastLogin(), saveUser.LastLogin.UTC(), time.Millisecond, "LastLogin should be equal")
	require.WithinDurationf(t, user.CreatedAt, saveUser.CreatedAt.UTC(), time.Millisecond, "CreatedAt should be equal")
	require.Equal(t, user.Issued, saveUser.Issued)
	require.Equal(t, user.Blocked, saveUser.Blocked)
	require.Equal(t, user.IsServiceUser, saveUser.IsServiceUser)
}

func TestSqlStore_SaveUsers(t *testing.T) {
	store, cleanup, err := NewTestStoreFromSQL(context.Background(), "../testdata/extended-store.sql", t.TempDir())
	t.Cleanup(cleanup)
	require.NoError(t, err)

	accountID := "bf1c8084-ba50-4ce7-9439-34653001fc3b"

	accountUsers, err := store.GetAccountUsers(context.Background(), LockingStrengthNone, accountID)
	require.NoError(t, err)
	require.Len(t, accountUsers, 2)

	users := []*types.User{
		{
			Id:         "user-1",
			AccountID:  accountID,
			Issued:     "api",
			AutoGroups: []string{"groupA", "groupB"},
		},
		{
			Id:         "user-2",
			AccountID:  accountID,
			Issued:     "integration",
			AutoGroups: []string{"groupA"},
		},
	}
	err = store.SaveUsers(context.Background(), users)
	require.NoError(t, err)

	accountUsers, err = store.GetAccountUsers(context.Background(), LockingStrengthNone, accountID)
	require.NoError(t, err)
	require.Len(t, accountUsers, 4)

	users[1].AutoGroups = []string{"groupA", "groupC"}
	err = store.SaveUsers(context.Background(), users)
	require.NoError(t, err)

	user, err := store.GetUserByUserID(context.Background(), LockingStrengthNone, users[1].Id)
	require.NoError(t, err)
	require.Equal(t, users[1].AutoGroups, user.AutoGroups)
}

func TestSqlStore_SaveUserWithEncryption(t *testing.T) {
	store, cleanup, err := NewTestStoreFromSQL(context.Background(), "../testdata/extended-store.sql", t.TempDir())
	t.Cleanup(cleanup)
	require.NoError(t, err)

	// Enable encryption
	key, err := crypt.GenerateKey()
	require.NoError(t, err)
	fieldEncrypt, err := crypt.NewFieldEncrypt(key)
	require.NoError(t, err)
	store.SetFieldEncrypt(fieldEncrypt)

	accountID := "bf1c8084-ba50-4ce7-9439-34653001fc3b"

	// rawUser is used to read raw (potentially encrypted) data from the database
	// without any gorm hooks or automatic decryption
	type rawUser struct {
		Id    string
		Email string
		Name  string
	}

	t.Run("save user with empty email and name", func(t *testing.T) {
		user := &types.User{
			Id:         "user-empty-fields",
			AccountID:  accountID,
			Role:       types.UserRoleUser,
			Email:      "",
			Name:       "",
			AutoGroups: []string{"groupA"},
		}
		err = store.SaveUser(context.Background(), user)
		require.NoError(t, err)

		// Verify using direct database query that empty strings remain empty (not encrypted)
		var raw rawUser
		err = store.db.Table("users").Select("id, email, name").Where("id = ?", user.Id).First(&raw).Error
		require.NoError(t, err)
		require.Equal(t, "", raw.Email, "empty email should remain empty in database")
		require.Equal(t, "", raw.Name, "empty name should remain empty in database")

		// Verify manual decryption returns empty strings
		decryptedEmail, err := fieldEncrypt.Decrypt(raw.Email)
		require.NoError(t, err)
		require.Equal(t, "", decryptedEmail)

		decryptedName, err := fieldEncrypt.Decrypt(raw.Name)
		require.NoError(t, err)
		require.Equal(t, "", decryptedName)
	})

	t.Run("save user with email and name", func(t *testing.T) {
		user := &types.User{
			Id:         "user-with-fields",
			AccountID:  accountID,
			Role:       types.UserRoleAdmin,
			Email:      "test@example.com",
			Name:       "Test User",
			AutoGroups: []string{"groupB"},
		}
		err = store.SaveUser(context.Background(), user)
		require.NoError(t, err)

		// Verify using direct database query that the data is encrypted (not plaintext)
		var raw rawUser
		err = store.db.Table("users").Select("id, email, name").Where("id = ?", user.Id).First(&raw).Error
		require.NoError(t, err)
		require.NotEqual(t, "test@example.com", raw.Email, "email should be encrypted in database")
		require.NotEqual(t, "Test User", raw.Name, "name should be encrypted in database")

		// Verify manual decryption returns correct values
		decryptedEmail, err := fieldEncrypt.Decrypt(raw.Email)
		require.NoError(t, err)
		require.Equal(t, "test@example.com", decryptedEmail)

		decryptedName, err := fieldEncrypt.Decrypt(raw.Name)
		require.NoError(t, err)
		require.Equal(t, "Test User", decryptedName)
	})

	t.Run("save multiple users with mixed fields", func(t *testing.T) {
		users := []*types.User{
			{
				Id:        "batch-user-1",
				AccountID: accountID,
				Email:     "",
				Name:      "",
			},
			{
				Id:        "batch-user-2",
				AccountID: accountID,
				Email:     "batch@example.com",
				Name:      "Batch User",
			},
		}
		err = store.SaveUsers(context.Background(), users)
		require.NoError(t, err)

		// Verify first user (empty fields) using direct database query
		var raw1 rawUser
		err = store.db.Table("users").Select("id, email, name").Where("id = ?", "batch-user-1").First(&raw1).Error
		require.NoError(t, err)
		require.Equal(t, "", raw1.Email, "empty email should remain empty in database")
		require.Equal(t, "", raw1.Name, "empty name should remain empty in database")

		// Verify second user (with fields) using direct database query
		var raw2 rawUser
		err = store.db.Table("users").Select("id, email, name").Where("id = ?", "batch-user-2").First(&raw2).Error
		require.NoError(t, err)
		require.NotEqual(t, "batch@example.com", raw2.Email, "email should be encrypted in database")
		require.NotEqual(t, "Batch User", raw2.Name, "name should be encrypted in database")

		// Verify manual decryption returns empty strings for first user
		decryptedEmail1, err := fieldEncrypt.Decrypt(raw1.Email)
		require.NoError(t, err)
		require.Equal(t, "", decryptedEmail1)

		decryptedName1, err := fieldEncrypt.Decrypt(raw1.Name)
		require.NoError(t, err)
		require.Equal(t, "", decryptedName1)

		// Verify manual decryption returns correct values for second user
		decryptedEmail2, err := fieldEncrypt.Decrypt(raw2.Email)
		require.NoError(t, err)
		require.Equal(t, "batch@example.com", decryptedEmail2)

		decryptedName2, err := fieldEncrypt.Decrypt(raw2.Name)
		require.NoError(t, err)
		require.Equal(t, "Batch User", decryptedName2)
	})
}

func TestSqlStore_DeleteUser(t *testing.T) {
	store, cleanup, err := NewTestStoreFromSQL(context.Background(), "../testdata/extended-store.sql", t.TempDir())
	t.Cleanup(cleanup)
	require.NoError(t, err)

	accountID := "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	userID := "f4f6d672-63fb-11ec-90d6-0242ac120003"

	err = store.DeleteUser(context.Background(), accountID, userID)
	require.NoError(t, err)

	user, err := store.GetUserByUserID(context.Background(), LockingStrengthNone, userID)
	require.Error(t, err)
	require.Nil(t, user)

	userPATs, err := store.GetUserPATs(context.Background(), LockingStrengthNone, userID)
	require.NoError(t, err)
	require.Len(t, userPATs, 0)
}

func TestSqlStore_SaveUsers_LargeBatch(t *testing.T) {
	store, cleanup, err := NewTestStoreFromSQL(context.Background(), "../testdata/extended-store.sql", t.TempDir())
	t.Cleanup(cleanup)
	require.NoError(t, err)

	accountID := "bf1c8084-ba50-4ce7-9439-34653001fc3b"

	accountUsers, err := store.GetAccountUsers(context.Background(), LockingStrengthNone, accountID)
	require.NoError(t, err)
	require.Len(t, accountUsers, 2)

	usersToSave := make([]*types.User, 0)

	for i := 1; i <= 8000; i++ {
		usersToSave = append(usersToSave, &types.User{
			Id:        fmt.Sprintf("user-%d", i),
			AccountID: accountID,
			Role:      types.UserRoleUser,
		})
	}

	err = store.SaveUsers(context.Background(), usersToSave)
	require.NoError(t, err)

	accountUsers, err = store.GetAccountUsers(context.Background(), LockingStrengthNone, accountID)
	require.NoError(t, err)
	require.Equal(t, 8002, len(accountUsers))
}

func TestSqlStore_SaveUserLastLogin(t *testing.T) {
	store, cleanup, err := NewTestStoreFromSQL(context.Background(), "../testdata/extended-store.sql", t.TempDir())
	t.Cleanup(cleanup)
	require.NoError(t, err)

	ctx := context.Background()
	accountID := "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	userID := "f4f6d672-63fb-11ec-90d6-0242ac120003"

	before, err := store.GetUserByUserID(ctx, LockingStrengthNone, userID)
	require.NoError(t, err)

	lastLoginOf := func() time.Time {
		user, err := store.GetUserByUserID(ctx, LockingStrengthNone, userID)
		require.NoError(t, err)
		return user.GetLastLogin().UTC()
	}

	first := time.Now().UTC().Truncate(time.Second)
	require.NoError(t, store.SaveUserLastLogin(ctx, accountID, userID, first))
	assert.True(t, first.Equal(lastLoginOf()), "first login must be stored")

	require.NoError(t, store.SaveUserLastLogin(ctx, accountID, userID, first))
	assert.True(t, first.Equal(lastLoginOf()), "repeating the same login must keep the stored value")

	later := first.Add(30 * time.Second)
	require.NoError(t, store.SaveUserLastLogin(ctx, accountID, userID, later))
	assert.True(t, later.Equal(lastLoginOf()), "a newer login must be written")

	require.NoError(t, store.SaveUserLastLogin(ctx, accountID, userID, first))
	assert.True(t, later.Equal(lastLoginOf()), "an older login must not overwrite a newer one")

	require.NoError(t, store.SaveUserLastLogin(ctx, accountID, userID, time.Time{}))
	assert.True(t, later.Equal(lastLoginOf()), "zero login must be ignored")

	err = store.SaveUserLastLogin(ctx, accountID, "unknown-user", later.Add(time.Hour))
	sErr, ok := status.FromError(err)
	require.True(t, ok, "unknown user must return a status error")
	assert.Equal(t, status.NotFound, sErr.Type())

	after, err := store.GetUserByUserID(ctx, LockingStrengthNone, userID)
	require.NoError(t, err)
	assert.Equal(t, before.Role, after.Role)
	assert.Equal(t, before.AutoGroups, after.AutoGroups)
	assert.Equal(t, before.Blocked, after.Blocked)
}

func TestSqlStore_FillUserEmailAndName(t *testing.T) {
	store, cleanup, err := NewTestStoreFromSQL(context.Background(), "../testdata/extended-store.sql", t.TempDir())
	t.Cleanup(cleanup)
	require.NoError(t, err)

	key, err := crypt.GenerateKey()
	require.NoError(t, err)
	fieldEncrypt, err := crypt.NewFieldEncrypt(key)
	require.NoError(t, err)
	store.SetFieldEncrypt(fieldEncrypt)

	ctx := context.Background()
	accountID := "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	userID := "f4f6d672-63fb-11ec-90d6-0242ac120003"

	userInfo := func() (string, string) {
		user, err := store.GetUserByUserID(ctx, LockingStrengthNone, userID)
		require.NoError(t, err)
		return user.Email, user.Name
	}

	require.NoError(t, store.FillUserEmailAndName(ctx, "other-account", userID, "alice@example.com", "Alice"))
	email, name := userInfo()
	assert.Empty(t, email+name, "a fill scoped to another account must not touch the user")

	require.NoError(t, store.FillUserEmailAndName(ctx, accountID, userID, "", "Alice"))
	email, name = userInfo()
	assert.Empty(t, email, "an empty email must leave the email empty")
	assert.Equal(t, "Alice", name, "an empty name must be filled")

	require.NoError(t, store.FillUserEmailAndName(ctx, accountID, userID, "alice@example.com", "Bob"))
	email, name = userInfo()
	assert.Equal(t, "alice@example.com", email, "an empty email must be filled")
	assert.Equal(t, "Alice", name, "a stored name must not be overwritten")

	var raw struct{ Email, Name string }
	require.NoError(t, store.db.Table("users").Select("email, name").Where("id = ?", userID).First(&raw).Error)
	assert.NotEqual(t, "alice@example.com", raw.Email, "email must be stored encrypted")
	assert.NotEqual(t, "Alice", raw.Name, "name must be stored encrypted")
}

func TestSqlStore_SaveUserLoginInfo(t *testing.T) {
	store, cleanup, err := NewTestStoreFromSQL(context.Background(), "../testdata/extended-store.sql", t.TempDir())
	t.Cleanup(cleanup)
	require.NoError(t, err)

	key, err := crypt.GenerateKey()
	require.NoError(t, err)
	fieldEncrypt, err := crypt.NewFieldEncrypt(key)
	require.NoError(t, err)
	store.SetFieldEncrypt(fieldEncrypt)

	ctx := context.Background()
	accountID := "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	userID := "f4f6d672-63fb-11ec-90d6-0242ac120003"

	getUser := func() *types.User {
		user, err := store.GetUserByUserID(ctx, LockingStrengthNone, userID)
		require.NoError(t, err)
		return user
	}

	user := getUser()
	user.InvitePending = true
	require.NoError(t, store.SaveUser(ctx, user))
	require.True(t, getUser().InvitePending, "the pending invite must be stored")

	// GetAccount reads users with the pgx loader on Postgres
	account, err := store.GetAccount(ctx, accountID)
	require.NoError(t, err)
	assert.True(t, account.Users[userID].InvitePending, "the account loader must read the pending invite")

	require.NoError(t, store.SaveUserLoginInfo(ctx, accountID, userID, "alice@example.com", "Alice"))
	user = getUser()
	assert.Equal(t, "alice@example.com", user.Email, "an empty email must be filled")
	assert.Equal(t, "Alice", user.Name, "the name must be stored")
	assert.True(t, user.InvitePending, "saving the login info must leave the invite to RedeemUserInvite")

	redeemed, err := store.RedeemUserInvite(ctx, "other-account", userID)
	require.NoError(t, err)
	assert.False(t, redeemed, "an invite must not be redeemed through another account")
	redeemed, err = store.RedeemUserInvite(ctx, accountID, userID)
	require.NoError(t, err)
	assert.True(t, redeemed, "a pending invite must be redeemed")
	assert.False(t, getUser().InvitePending, "a redeemed invite must no longer be pending")
	redeemed, err = store.RedeemUserInvite(ctx, accountID, userID)
	require.NoError(t, err)
	assert.False(t, redeemed, "an invite must only be redeemed once")

	require.NoError(t, store.SaveUserLoginInfo(ctx, accountID, userID, "bob@example.com", "Bob"))
	user = getUser()
	assert.Equal(t, "alice@example.com", user.Email, "a stored email must not be overwritten")
	assert.Equal(t, "Bob", user.Name, "a changed name must replace the stored one")

	require.NoError(t, store.SaveUserLoginInfo(ctx, accountID, userID, "", ""))
	user = getUser()
	assert.Equal(t, "alice@example.com", user.Email, "an empty email must keep the stored one")
	assert.Equal(t, "Bob", user.Name, "an empty name must keep the stored one")

	err = store.SaveUserLoginInfo(ctx, "other-account", userID, "", "Carol")
	require.Error(t, err, "a user of another account must not be updated")
	sErr, ok := status.FromError(err)
	require.True(t, ok, "a user of another account must return a status error")
	assert.Equal(t, status.NotFound, sErr.Type())
	assert.Equal(t, "Bob", getUser().Name, "a write scoped to another account must not touch the user")

	var raw struct{ Email, Name string }
	require.NoError(t, store.db.Table("users").Select("email, name").Where("id = ?", userID).First(&raw).Error)
	assert.NotEqual(t, "alice@example.com", raw.Email, "email must be stored encrypted")
	assert.NotEqual(t, "Bob", raw.Name, "name must be stored encrypted")
}

func TestSqlStore_GetUsersMissingEmailOrName(t *testing.T) {
	store, cleanup, err := NewTestStoreFromSQL(context.Background(), "../testdata/extended-store.sql", t.TempDir())
	t.Cleanup(cleanup)
	require.NoError(t, err)

	key, err := crypt.GenerateKey()
	require.NoError(t, err)
	fieldEncrypt, err := crypt.NewFieldEncrypt(key)
	require.NoError(t, err)
	store.SetFieldEncrypt(fieldEncrypt)

	ctx := context.Background()
	accountID := "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	require.NoError(t, store.SaveUsers(ctx, []*types.User{
		{Id: "complete", AccountID: accountID, Role: types.UserRoleUser, Email: "complete@example.com", Name: "Complete"},
		{Id: "no-name", AccountID: accountID, Role: types.UserRoleUser, Email: "no-name@example.com"},
		{Id: "service", AccountID: accountID, Role: types.UserRoleUser, IsServiceUser: true},
	}))

	users, err := store.GetUsersMissingEmailOrName(ctx)
	require.NoError(t, err)

	byID := make(map[string]*types.User, len(users))
	for _, user := range users {
		byID[user.Id] = user
	}
	// The two fixture users have neither email nor name.
	assert.ElementsMatch(t, []string{"edafee4e-63fb-11ec-90d6-0242ac120003", "f4f6d672-63fb-11ec-90d6-0242ac120003", "no-name"},
		slices.Collect(maps.Keys(byID)), "only non-service users with an empty email or name must be returned")

	require.Contains(t, byID, "no-name")
	assert.Equal(t, accountID, byID["no-name"].AccountID, "account ID must be returned")
	assert.Equal(t, "no-name@example.com", byID["no-name"].Email, "stored email must be decrypted")
}
