package proxytoken

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/modules"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/operations"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/status"
)

func authContext(accountID, userID string) context.Context {
	return nbcontext.SetUserAuthInContext(context.Background(), auth.UserAuth{
		AccountId: accountID,
		UserId:    userID,
	})
}

// serveRoutes serves req through the registered routes of a handler with the store and
// revocation guard of h, gated by the real permission wrapper over perms.
func serveRoutes(perms *permissions.MockManager, h *handler, w http.ResponseWriter, req *http.Request) {
	perms.EXPECT().
		WithPermission(gomock.Any(), gomock.Any(), gomock.Any()).
		DoAndReturn(func(module modules.Module, operation operations.Operation, handlerFunc func(http.ResponseWriter, *http.Request, *auth.UserAuth), onDenied ...permissions.PermissionDeniedHandler) http.HandlerFunc {
			return permissions.WithPermission(perms, module, operation, handlerFunc, onDenied...)
		}).AnyTimes()

	router := mux.NewRouter()
	RegisterEndpoints(h.store, perms, h.revocationGuard, router)
	router.ServeHTTP(w, req)
}

func permissionResult(allowed bool) func(context.Context, string, string, modules.Module, operations.Operation) (bool, context.Context, error) {
	return func(ctx context.Context, _, _ string, _ modules.Module, _ operations.Operation) (bool, context.Context, error) {
		return allowed, ctx, nil
	}
}

func TestCreateToken_AccountScoped(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	accountID := "acc-123"
	var savedToken *types.ProxyAccessToken

	mockStore := store.NewMockStore(ctrl)
	mockStore.EXPECT().SaveProxyAccessToken(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, token *types.ProxyAccessToken) error {
			savedToken = token
			return nil
		},
	)

	permsMgr := permissions.NewMockManager(ctrl)
	permsMgr.EXPECT().ValidateUserPermissions(gomock.Any(), accountID, "user-1", modules.Services, operations.Create).DoAndReturn(permissionResult(true))

	h := &handler{
		store: mockStore,
	}

	body := `{"name": "my-token"}`
	req := httptest.NewRequest("POST", "/reverse-proxies/proxy-tokens", bytes.NewBufferString(body))
	req = req.WithContext(authContext(accountID, "user-1"))
	w := httptest.NewRecorder()

	serveRoutes(permsMgr, h, w, req)
	assert.Equal(t, http.StatusOK, w.Code)

	var resp api.ProxyTokenCreated
	require.NoError(t, json.NewDecoder(w.Body).Decode(&resp))

	assert.NotEmpty(t, resp.PlainToken)
	assert.Equal(t, "my-token", resp.Name)
	assert.False(t, resp.Revoked)

	require.NotNil(t, savedToken)
	require.NotNil(t, savedToken.AccountID)
	assert.Equal(t, accountID, *savedToken.AccountID)
	assert.Equal(t, "user-1", savedToken.CreatedBy)
}

func TestCreateToken_WithExpiration(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	var savedToken *types.ProxyAccessToken

	mockStore := store.NewMockStore(ctrl)
	mockStore.EXPECT().SaveProxyAccessToken(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, token *types.ProxyAccessToken) error {
			savedToken = token
			return nil
		},
	)

	permsMgr := permissions.NewMockManager(ctrl)
	permsMgr.EXPECT().ValidateUserPermissions(gomock.Any(), "acc-123", "user-1", modules.Services, operations.Create).DoAndReturn(permissionResult(true))

	h := &handler{
		store: mockStore,
	}

	body := `{"name": "expiring-token", "expires_in": 3600}`
	req := httptest.NewRequest("POST", "/reverse-proxies/proxy-tokens", bytes.NewBufferString(body))
	req = req.WithContext(authContext("acc-123", "user-1"))
	w := httptest.NewRecorder()

	serveRoutes(permsMgr, h, w, req)
	assert.Equal(t, http.StatusOK, w.Code)

	require.NotNil(t, savedToken)
	require.NotNil(t, savedToken.ExpiresAt)
	assert.True(t, savedToken.ExpiresAt.After(time.Now()))
}

func TestCreateToken_EmptyName(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	permsMgr := permissions.NewMockManager(ctrl)
	permsMgr.EXPECT().ValidateUserPermissions(gomock.Any(), "acc-123", "user-1", modules.Services, operations.Create).DoAndReturn(permissionResult(true))

	h := &handler{}

	body := `{"name": ""}`
	req := httptest.NewRequest("POST", "/reverse-proxies/proxy-tokens", bytes.NewBufferString(body))
	req = req.WithContext(authContext("acc-123", "user-1"))
	w := httptest.NewRecorder()

	serveRoutes(permsMgr, h, w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestCreateToken_PermissionDenied(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	permsMgr := permissions.NewMockManager(ctrl)
	permsMgr.EXPECT().ValidateUserPermissions(gomock.Any(), "acc-123", "user-1", modules.Services, operations.Create).DoAndReturn(permissionResult(false))

	h := &handler{}

	body := `{"name": "test"}`
	req := httptest.NewRequest("POST", "/reverse-proxies/proxy-tokens", bytes.NewBufferString(body))
	req = req.WithContext(authContext("acc-123", "user-1"))
	w := httptest.NewRecorder()

	serveRoutes(permsMgr, h, w, req)
	assert.Equal(t, http.StatusForbidden, w.Code)
}

func TestListTokens(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	accountID := "acc-123"
	now := time.Now()

	mockStore := store.NewMockStore(ctrl)
	mockStore.EXPECT().GetProxyAccessTokensByAccountID(gomock.Any(), store.LockingStrengthNone, accountID).Return([]*types.ProxyAccessToken{
		{ID: "tok-1", Name: "token-1", AccountID: &accountID, CreatedAt: now, Revoked: false},
		{ID: "tok-2", Name: "token-2", AccountID: &accountID, CreatedAt: now, Revoked: true},
	}, nil)

	permsMgr := permissions.NewMockManager(ctrl)
	permsMgr.EXPECT().ValidateUserPermissions(gomock.Any(), accountID, "user-1", modules.Services, operations.Read).DoAndReturn(permissionResult(true))

	h := &handler{
		store: mockStore,
	}

	req := httptest.NewRequest("GET", "/reverse-proxies/proxy-tokens", nil)
	req = req.WithContext(authContext(accountID, "user-1"))
	w := httptest.NewRecorder()

	serveRoutes(permsMgr, h, w, req)
	assert.Equal(t, http.StatusOK, w.Code)

	var resp []api.ProxyToken
	require.NoError(t, json.NewDecoder(w.Body).Decode(&resp))
	require.Len(t, resp, 2)
	assert.Equal(t, "tok-1", resp[0].Id)
	assert.False(t, resp[0].Revoked)
	assert.Equal(t, "tok-2", resp[1].Id)
	assert.True(t, resp[1].Revoked)
}

func TestRevokeToken_Success(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	accountID := "acc-123"

	mockStore := store.NewMockStore(ctrl)
	mockStore.EXPECT().GetProxyAccessTokenByID(gomock.Any(), store.LockingStrengthNone, "tok-1").Return(&types.ProxyAccessToken{
		ID:        "tok-1",
		Name:      "test-token",
		AccountID: &accountID,
	}, nil)
	mockStore.EXPECT().RevokeProxyAccessToken(gomock.Any(), "tok-1").Return(nil)

	permsMgr := permissions.NewMockManager(ctrl)
	permsMgr.EXPECT().ValidateUserPermissions(gomock.Any(), accountID, "user-1", modules.Services, operations.Delete).DoAndReturn(permissionResult(true))

	h := &handler{
		store: mockStore,
	}

	req := httptest.NewRequest("DELETE", "/reverse-proxies/proxy-tokens/tok-1", nil)
	req = req.WithContext(authContext(accountID, "user-1"))
	w := httptest.NewRecorder()

	serveRoutes(permsMgr, h, w, req)
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestRevokeToken_WrongAccount(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	otherAccount := "acc-other"

	mockStore := store.NewMockStore(ctrl)
	mockStore.EXPECT().GetProxyAccessTokenByID(gomock.Any(), store.LockingStrengthNone, "tok-1").Return(&types.ProxyAccessToken{
		ID:        "tok-1",
		AccountID: &otherAccount,
	}, nil)

	permsMgr := permissions.NewMockManager(ctrl)
	permsMgr.EXPECT().ValidateUserPermissions(gomock.Any(), "acc-123", "user-1", modules.Services, operations.Delete).DoAndReturn(permissionResult(true))

	h := &handler{
		store: mockStore,
	}

	req := httptest.NewRequest("DELETE", "/reverse-proxies/proxy-tokens/tok-1", nil)
	req = req.WithContext(authContext("acc-123", "user-1"))
	w := httptest.NewRecorder()

	serveRoutes(permsMgr, h, w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestRevokeToken_ManagementWideToken(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockStore := store.NewMockStore(ctrl)
	mockStore.EXPECT().GetProxyAccessTokenByID(gomock.Any(), store.LockingStrengthNone, "tok-1").Return(&types.ProxyAccessToken{
		ID:        "tok-1",
		AccountID: nil,
	}, nil)

	permsMgr := permissions.NewMockManager(ctrl)
	permsMgr.EXPECT().ValidateUserPermissions(gomock.Any(), "acc-123", "user-1", modules.Services, operations.Delete).DoAndReturn(permissionResult(true))

	h := &handler{
		store: mockStore,
	}

	req := httptest.NewRequest("DELETE", "/reverse-proxies/proxy-tokens/tok-1", nil)
	req = req.WithContext(authContext("acc-123", "user-1"))
	w := httptest.NewRecorder()

	serveRoutes(permsMgr, h, w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

type revocationGuardFunc func(ctx context.Context, token *types.ProxyAccessToken) error

func (f revocationGuardFunc) CheckProxyAccessTokenRevocation(ctx context.Context, token *types.ProxyAccessToken) error {
	return f(ctx, token)
}

func TestRevokeToken_GuardRefuses(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	accountID := "acc-123"

	// No RevokeProxyAccessToken expectation: a refused revocation must not
	// reach the store.
	mockStore := store.NewMockStore(ctrl)
	mockStore.EXPECT().GetProxyAccessTokenByID(gomock.Any(), store.LockingStrengthNone, "tok-1").Return(&types.ProxyAccessToken{
		ID:        "tok-1",
		AccountID: &accountID,
	}, nil)

	permsMgr := permissions.NewMockManager(ctrl)
	permsMgr.EXPECT().ValidateUserPermissions(gomock.Any(), accountID, "user-1", modules.Services, operations.Delete).DoAndReturn(permissionResult(true))

	var checked *types.ProxyAccessToken
	h := &handler{
		store: mockStore,
		revocationGuard: revocationGuardFunc(func(_ context.Context, token *types.ProxyAccessToken) error {
			checked = token
			return status.Errorf(status.PreconditionFailed, "token is in use")
		}),
	}

	req := httptest.NewRequest("DELETE", "/reverse-proxies/proxy-tokens/tok-1", nil)
	req = req.WithContext(authContext(accountID, "user-1"))
	w := httptest.NewRecorder()

	serveRoutes(permsMgr, h, w, req)
	assert.Equal(t, http.StatusPreconditionFailed, w.Code)
	assert.Contains(t, w.Body.String(), "token is in use")
	require.NotNil(t, checked)
	assert.Equal(t, "tok-1", checked.ID)
}

func TestRevokeToken_GuardAllows(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	accountID := "acc-123"

	mockStore := store.NewMockStore(ctrl)
	mockStore.EXPECT().GetProxyAccessTokenByID(gomock.Any(), store.LockingStrengthNone, "tok-1").Return(&types.ProxyAccessToken{
		ID:        "tok-1",
		AccountID: &accountID,
	}, nil)
	mockStore.EXPECT().RevokeProxyAccessToken(gomock.Any(), "tok-1").Return(nil)

	permsMgr := permissions.NewMockManager(ctrl)
	permsMgr.EXPECT().ValidateUserPermissions(gomock.Any(), accountID, "user-1", modules.Services, operations.Delete).DoAndReturn(permissionResult(true))

	h := &handler{
		store: mockStore,
		revocationGuard: revocationGuardFunc(func(context.Context, *types.ProxyAccessToken) error {
			return nil
		}),
	}

	req := httptest.NewRequest("DELETE", "/reverse-proxies/proxy-tokens/tok-1", nil)
	req = req.WithContext(authContext(accountID, "user-1"))
	w := httptest.NewRecorder()

	serveRoutes(permsMgr, h, w, req)
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestRevokeToken_GuardFailure(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	accountID := "acc-123"

	// No RevokeProxyAccessToken expectation: a guard that cannot decide must
	// not let the revocation through.
	mockStore := store.NewMockStore(ctrl)
	mockStore.EXPECT().GetProxyAccessTokenByID(gomock.Any(), store.LockingStrengthNone, "tok-1").Return(&types.ProxyAccessToken{
		ID:        "tok-1",
		AccountID: &accountID,
	}, nil)

	permsMgr := permissions.NewMockManager(ctrl)
	permsMgr.EXPECT().ValidateUserPermissions(gomock.Any(), accountID, "user-1", modules.Services, operations.Delete).DoAndReturn(permissionResult(true))

	h := &handler{
		store: mockStore,
		revocationGuard: revocationGuardFunc(func(context.Context, *types.ProxyAccessToken) error {
			return errors.New("connection refused")
		}),
	}

	req := httptest.NewRequest("DELETE", "/reverse-proxies/proxy-tokens/tok-1", nil)
	req = req.WithContext(authContext(accountID, "user-1"))
	w := httptest.NewRecorder()

	serveRoutes(permsMgr, h, w, req)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Contains(t, w.Body.String(), "internal server error")
	assert.NotContains(t, w.Body.String(), "connection refused")
}

func TestRevokeToken_GuardNotConsultedForForeignToken(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	otherAccount := "acc-other"

	mockStore := store.NewMockStore(ctrl)
	mockStore.EXPECT().GetProxyAccessTokenByID(gomock.Any(), store.LockingStrengthNone, "tok-1").Return(&types.ProxyAccessToken{
		ID:        "tok-1",
		AccountID: &otherAccount,
	}, nil)

	permsMgr := permissions.NewMockManager(ctrl)
	permsMgr.EXPECT().ValidateUserPermissions(gomock.Any(), "acc-123", "user-1", modules.Services, operations.Delete).DoAndReturn(permissionResult(true))

	// A foreign token must read as not found, not reveal through the guard's
	// answer that it belongs to some account's managed proxy.
	h := &handler{
		store: mockStore,
		revocationGuard: revocationGuardFunc(func(context.Context, *types.ProxyAccessToken) error {
			t.Fatal("guard consulted for a token the caller does not own")
			return nil
		}),
	}

	req := httptest.NewRequest("DELETE", "/reverse-proxies/proxy-tokens/tok-1", nil)
	req = req.WithContext(authContext("acc-123", "user-1"))
	w := httptest.NewRecorder()

	serveRoutes(permsMgr, h, w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}
