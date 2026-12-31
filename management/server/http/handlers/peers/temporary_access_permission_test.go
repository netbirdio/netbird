package peers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"go.uber.org/mock/gomock"

	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/modules"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/operations"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// TestCreateTemporaryAccess_RejectsCallerWithoutPeersCreate verifies that the
// Peers.Create route gate turns a caller away with 403 before any
// AccountManager call runs.
func TestCreateTemporaryAccess_RejectsCallerWithoutPeersCreate(t *testing.T) {
	ctrl := gomock.NewController(t)
	permMgr := permissions.NewMockManager(ctrl)

	permMgr.EXPECT().
		ValidateUserPermissions(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Eq(modules.Peers), gomock.Eq(operations.Create)).
		Return(false, context.Background(), nil).
		Times(1)

	h := &Handler{
		permissionsManager: permMgr,
	}

	pubKey := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	body, _ := json.Marshal(api.PeerTemporaryAccessRequest{
		Name:     "temp",
		Rules:    []string{"netbird-vnc"},
		WgPubKey: pubKey,
	})

	req := httptest.NewRequest(http.MethodPost, "/peers/peer-id/temporary-access", bytes.NewReader(body))
	req = mux.SetURLVars(req, map[string]string{"peerId": "peer-id"})
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{
		UserId:    "regular_user",
		Domain:    "example.com",
		AccountId: "acct1",
	})

	rec := httptest.NewRecorder()
	permissions.WithPermission(permMgr, modules.Peers, operations.Create, h.CreateTemporaryAccess)(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden, got %d (body=%s)", rec.Code, rec.Body.String())
	}
}

// TestCreateTemporaryAccess_RejectsCallerWithoutPoliciesCreate verifies that a
// caller passing the Peers.Create route gate without Policies.Create is refused.
func TestCreateTemporaryAccess_RejectsCallerWithoutPoliciesCreate(t *testing.T) {
	ctrl := gomock.NewController(t)
	permMgr := permissions.NewMockManager(ctrl)

	permMgr.EXPECT().
		ValidateUserPermissions(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Eq(modules.Peers), gomock.Eq(operations.Create)).
		DoAndReturn(func(ctx context.Context, _, _ string, _ modules.Module, _ operations.Operation) (bool, context.Context, error) {
			return true, ctx, nil
		}).
		Times(1)
	permMgr.EXPECT().
		ValidateUserPermissions(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Eq(modules.Policies), gomock.Eq(operations.Create)).
		Return(false, context.Background(), nil).
		Times(1)

	h := &Handler{
		permissionsManager: permMgr,
	}

	body, _ := json.Marshal(api.PeerTemporaryAccessRequest{
		Name:  "temp",
		Rules: []string{"netbird-vnc"},
	})
	req := httptest.NewRequest(http.MethodPost, "/peers/peer-id/temporary-access", bytes.NewReader(body))
	req = mux.SetURLVars(req, map[string]string{"peerId": "peer-id"})
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{
		UserId:    "regular_user",
		Domain:    "example.com",
		AccountId: "acct1",
	})

	rec := httptest.NewRecorder()
	permissions.WithPermission(permMgr, modules.Peers, operations.Create, h.CreateTemporaryAccess)(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden, got %d (body=%s)", rec.Code, rec.Body.String())
	}
}
