package manager

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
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
	"github.com/netbirdio/netbird/management/internals/modules/securitykeys"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/securitykey"
)

const otherUserID = "user-2"

// newAPIRouter serves the endpoints on a mocked manager behind the real permission check,
// with the caller holding the security keys permission or not.
func newAPIRouter(t *testing.T, allowed bool) (*mux.Router, *securitykeys.MockManager) {
	t.Helper()
	ctrl := gomock.NewController(t)
	perms := permissions.NewMockManager(ctrl)
	perms.EXPECT().
		ValidateUserPermissions(gomock.Any(), testAccountID, testUserID, modules.SecurityKeys, gomock.Any()).
		DoAndReturn(func(ctx context.Context, _, _ string, _ modules.Module, _ operations.Operation) (bool, context.Context, error) {
			return allowed, ctx, nil
		}).AnyTimes()
	perms.EXPECT().
		WithPermission(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		DoAndReturn(func(module modules.Module, operation operations.Operation, h func(http.ResponseWriter, *http.Request, *auth.UserAuth), onDenied ...permissions.PermissionDeniedHandler) http.HandlerFunc {
			return permissions.WithPermission(perms, module, operation, h, onDenied...)
		}).AnyTimes()

	manager := securitykeys.NewMockManager(ctrl)
	router := mux.NewRouter()
	RegisterEndpoints(router, manager, perms)
	return router, manager
}

func doRequest(t *testing.T, router *mux.Router, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
	}
	req := httptest.NewRequest(method, path, &buf)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: testAccountID, UserId: testUserID})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func registrationRequest(name string) api.SecurityKeyRequest {
	encode := base64.RawURLEncoding.EncodeToString
	return api.SecurityKeyRequest{
		Name: name,
		RpId: "app.example.com",
		Credential: api.SecurityKeyCredential{
			Id:                encode([]byte("cred")),
			ClientDataJson:    encode([]byte("client-data")),
			AttestationObject: encode([]byte("attestation")),
		},
	}
}

var wantRegistration = securitykey.Registration{RPID: "app.example.com", ClientDataJSON: []byte("client-data"), AttestationObject: []byte("attestation")}

func TestAPI_PermissionGrantsAccessToOtherUsers(t *testing.T) {
	router, manager := newAPIRouter(t, true)
	manager.EXPECT().ListKeys(gomock.Any(), testAccountID, otherUserID).Return([]*securitykeys.UserSecurityKey{{ID: "k1", Name: "desk", Approved: true, ApprovedBy: "admin"}}, nil)
	manager.EXPECT().RegistrationOptions(gomock.Any(), testAccountID, otherUserID, "app.example.com").Return(&securitykeys.RegistrationOptions{
		Challenge: []byte{0xfb, 0xff}, RPID: "app.example.com", RPName: "NetBird", UserHandle: []byte("u"), UserName: "n", UserDisplayName: "d",
		Algorithms: []int{-7}, ExcludeCredentials: [][]byte{{0xff}}, Timeout: 2 * time.Minute,
	}, nil)
	manager.EXPECT().RegisterKey(gomock.Any(), testAccountID, testUserID, otherUserID, "spare", wantRegistration, true).Return(&securitykeys.UserSecurityKey{ID: "k2", Approved: true}, nil)
	manager.EXPECT().ApproveKey(gomock.Any(), testAccountID, testUserID, otherUserID, "k3").Return(&securitykeys.UserSecurityKey{ID: "k3", Approved: true, ApprovedBy: testUserID}, nil)
	manager.EXPECT().DeleteKey(gomock.Any(), testAccountID, testUserID, otherUserID, "k1").Return(nil)

	base := "/users/" + otherUserID + "/security-keys"
	rec := doRequest(t, router, http.MethodGet, base, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var keys []api.SecurityKey
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &keys))
	require.Len(t, keys, 1)
	approver := "admin"
	assert.Equal(t, api.SecurityKey{Id: "k1", Name: "desk", Approved: true, ApprovedBy: &approver}, keys[0])

	rec = doRequest(t, router, http.MethodPost, base+"/registration-options", api.SecurityKeyRegistrationOptionsRequest{RpId: "app.example.com"})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var options api.SecurityKeyRegistrationOptions
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &options))
	assert.Equal(t, api.SecurityKeyRegistrationOptions{
		Challenge: "-_8", RpId: "app.example.com", RpName: "NetBird", UserId: "dQ", UserName: "n", UserDisplayName: "d",
		Algorithms: []int{-7}, ExcludeCredentials: []string{"_w"}, Timeout: 120000,
	}, options)

	rec = doRequest(t, router, http.MethodPost, base, registrationRequest("spare"))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	invalid := registrationRequest("spare")
	invalid.Credential.AttestationObject = "not base64url!"
	rec = doRequest(t, router, http.MethodPost, base, invalid)
	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code, rec.Body.String())

	rec = doRequest(t, router, http.MethodPost, base+"/k3/approve", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	rec = doRequest(t, router, http.MethodDelete, base+"/k1", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func TestAPI_WithoutPermission(t *testing.T) {
	for _, selfManagement := range []bool{false, true} {
		t.Run(map[bool]string{false: "self-management off", true: "self-management on"}[selfManagement], func(t *testing.T) {
			router, manager := newAPIRouter(t, false)
			manager.EXPECT().SelfManagementEnabled(gomock.Any(), testAccountID).Return(selfManagement, nil).AnyTimes()
			manager.EXPECT().ListKeys(gomock.Any(), testAccountID, testUserID).Return([]*securitykeys.UserSecurityKey{
				{ID: "approved", Approved: true},
				{ID: "pending"},
			}, nil).AnyTimes()

			own, other := "/users/"+testUserID+"/security-keys", "/users/"+otherUserID+"/security-keys"
			optionsRequest := api.SecurityKeyRegistrationOptionsRequest{RpId: "app.example.com"}

			assert.Equal(t, http.StatusForbidden, doRequest(t, router, http.MethodGet, other, nil).Code, "list another user's keys")
			assert.Equal(t, http.StatusForbidden, doRequest(t, router, http.MethodPost, other+"/registration-options", optionsRequest).Code, "options for another user")
			assert.Equal(t, http.StatusForbidden, doRequest(t, router, http.MethodPost, other, registrationRequest("k")).Code, "register for another user")
			assert.Equal(t, http.StatusForbidden, doRequest(t, router, http.MethodDelete, other+"/pending", nil).Code, "delete from another user")
			assert.Equal(t, http.StatusForbidden, doRequest(t, router, http.MethodPost, other+"/pending/approve", nil).Code, "approve another user's key")
			assert.Equal(t, http.StatusForbidden, doRequest(t, router, http.MethodPost, own+"/pending/approve", nil).Code, "approve own key")

			assert.Equal(t, http.StatusOK, doRequest(t, router, http.MethodGet, own, nil).Code, "a user always reads their own keys")

			manager.EXPECT().RegistrationOptions(gomock.Any(), testAccountID, testUserID, "app.example.com").Return(&securitykeys.RegistrationOptions{}, nil)
			assert.Equal(t, http.StatusOK, doRequest(t, router, http.MethodPost, own+"/registration-options", optionsRequest).Code, "options for own key")

			manager.EXPECT().RegisterKey(gomock.Any(), testAccountID, testUserID, testUserID, "k", wantRegistration, selfManagement).
				Return(&securitykeys.UserSecurityKey{ID: "new", Approved: selfManagement}, nil)
			rec := doRequest(t, router, http.MethodPost, own, registrationRequest("k"))
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			var created api.SecurityKey
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
			assert.Equal(t, selfManagement, created.Approved, "a key is approved only with self-management")

			manager.EXPECT().DeleteKey(gomock.Any(), testAccountID, testUserID, testUserID, "pending").Return(nil)
			assert.Equal(t, http.StatusOK, doRequest(t, router, http.MethodDelete, own+"/pending", nil).Code, "delete own pending key")

			wantApproved := http.StatusForbidden
			if selfManagement {
				wantApproved = http.StatusOK
				manager.EXPECT().DeleteKey(gomock.Any(), testAccountID, testUserID, testUserID, "approved").Return(nil)
			}
			assert.Equal(t, wantApproved, doRequest(t, router, http.MethodDelete, own+"/approved", nil).Code, "delete own approved key")
		})
	}
}
