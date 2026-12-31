package manager

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"

	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/modules"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/operations"
	"github.com/netbirdio/netbird/management/internals/modules/securitykeys"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/securitykey"
	"github.com/netbirdio/netbird/shared/management/status"
)

type handler struct {
	manager securitykeys.Manager
}

// RegisterEndpoints registers the security key endpoints. Users with the security keys
// permission manage the keys of every user. Others may read and register their own keys,
// which are approved while the account allows self-management, and remove their own keys
// that are pending approval, or any of their own while the account allows self-management.
func RegisterEndpoints(router *mux.Router, manager securitykeys.Manager, permissionsManager permissions.Manager) {
	h := &handler{manager: manager}

	router.HandleFunc("/users/{userId}/security-keys", permissionsManager.WithPermission(modules.SecurityKeys, operations.Read, h.listKeys, ownKeys(served(h.listKeys)))).Methods("GET", "OPTIONS")
	router.HandleFunc("/users/{userId}/security-keys/registration-options", permissionsManager.WithPermission(modules.SecurityKeys, operations.Create, h.registrationOptions, ownKeys(served(h.registrationOptions)))).Methods("POST", "OPTIONS")
	router.HandleFunc("/users/{userId}/security-keys", permissionsManager.WithPermission(modules.SecurityKeys, operations.Create, h.createKey, ownKeys(served(h.createOwnKey)))).Methods("POST", "OPTIONS")
	router.HandleFunc("/users/{userId}/security-keys/{keyId}/approve", permissionsManager.WithPermission(modules.SecurityKeys, operations.Update, h.approveKey)).Methods("POST", "OPTIONS")
	router.HandleFunc("/users/{userId}/security-keys/{keyId}", permissionsManager.WithPermission(modules.SecurityKeys, operations.Delete, h.deleteKey, ownKeys(h.deleteOwnKey))).Methods("DELETE", "OPTIONS")
}

// ownKeys lets next serve a caller without the permission when the request targets the
// caller's own keys. next returns false to deny the request.
func ownKeys(next func(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) bool) permissions.PermissionDeniedHandler {
	return func(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) bool {
		return mux.Vars(r)["userId"] == userAuth.UserId && next(w, r, userAuth)
	}
}

func served(next func(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth)) func(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) bool {
	return func(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) bool {
		next(w, r, userAuth)
		return true
	}
}

func (h *handler) listKeys(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) {
	keys, err := h.manager.ListKeys(r.Context(), userAuth.AccountId, mux.Vars(r)["userId"])
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	resp := make([]api.SecurityKey, 0, len(keys))
	for _, key := range keys {
		resp = append(resp, toAPISecurityKey(key))
	}
	util.WriteJSONObject(r.Context(), w, resp)
}

func (h *handler) registrationOptions(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) {
	var req api.PostApiUsersUserIdSecurityKeysRegistrationOptionsJSONRequestBody
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return
	}

	options, err := h.manager.RegistrationOptions(r.Context(), userAuth.AccountId, mux.Vars(r)["userId"], req.RpId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, toAPIRegistrationOptions(options))
}

func (h *handler) createKey(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) {
	h.register(w, r, userAuth, true)
}

func (h *handler) createOwnKey(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) {
	selfManaged, err := h.manager.SelfManagementEnabled(r.Context(), userAuth.AccountId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	h.register(w, r, userAuth, selfManaged)
}

func (h *handler) register(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth, approved bool) {
	var req api.PostApiUsersUserIdSecurityKeysJSONRequestBody
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return
	}
	clientData, err := base64.RawURLEncoding.DecodeString(req.Credential.ClientDataJson)
	if err != nil {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "client_data_json is not base64url"), w)
		return
	}
	attestation, err := base64.RawURLEncoding.DecodeString(req.Credential.AttestationObject)
	if err != nil {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "attestation_object is not base64url"), w)
		return
	}

	reg := securitykey.Registration{RPID: req.RpId, ClientDataJSON: clientData, AttestationObject: attestation}
	key, err := h.manager.RegisterKey(r.Context(), userAuth.AccountId, userAuth.UserId, mux.Vars(r)["userId"], req.Name, reg, approved)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, toAPISecurityKey(key))
}

func (h *handler) approveKey(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) {
	key, err := h.manager.ApproveKey(r.Context(), userAuth.AccountId, userAuth.UserId, mux.Vars(r)["userId"], mux.Vars(r)["keyId"])
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, toAPISecurityKey(key))
}

// deleteOwnKey denies removing an approved key while the account disallows self-management.
func (h *handler) deleteOwnKey(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) bool {
	selfManaged, err := h.manager.SelfManagementEnabled(r.Context(), userAuth.AccountId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return true
	}
	if !selfManaged {
		keys, err := h.manager.ListKeys(r.Context(), userAuth.AccountId, userAuth.UserId)
		if err != nil {
			util.WriteError(r.Context(), err, w)
			return true
		}
		keyID := mux.Vars(r)["keyId"]
		if slices.ContainsFunc(keys, func(key *securitykeys.UserSecurityKey) bool { return key.ID == keyID && key.Approved }) {
			return false
		}
	}
	h.deleteKey(w, r, userAuth)
	return true
}

func (h *handler) deleteKey(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) {
	keyID := mux.Vars(r)["keyId"]
	if keyID == "" {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "invalid security key ID"), w)
		return
	}

	if err := h.manager.DeleteKey(r.Context(), userAuth.AccountId, userAuth.UserId, mux.Vars(r)["userId"], keyID); err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, util.EmptyObject{})
}

func toAPISecurityKey(key *securitykeys.UserSecurityKey) api.SecurityKey {
	resp := api.SecurityKey{
		Id:           key.ID,
		Name:         key.Name,
		Approved:     key.Approved,
		CreatedBy:    key.CreatedBy,
		CreatedAt:    key.CreatedAt,
		LastProvenAt: key.LastProvenAt,
	}
	if key.ApprovedBy != "" {
		resp.ApprovedBy = &key.ApprovedBy
	}
	return resp
}

func toAPIRegistrationOptions(options *securitykeys.RegistrationOptions) api.SecurityKeyRegistrationOptions {
	excluded := make([]string, 0, len(options.ExcludeCredentials))
	for _, id := range options.ExcludeCredentials {
		excluded = append(excluded, base64.RawURLEncoding.EncodeToString(id))
	}
	return api.SecurityKeyRegistrationOptions{
		Challenge:          base64.RawURLEncoding.EncodeToString(options.Challenge),
		RpId:               options.RPID,
		RpName:             options.RPName,
		UserId:             base64.RawURLEncoding.EncodeToString(options.UserHandle),
		UserName:           options.UserName,
		UserDisplayName:    options.UserDisplayName,
		Algorithms:         options.Algorithms,
		ExcludeCredentials: excluded,
		Timeout:            int(options.Timeout.Milliseconds()),
	}
}
