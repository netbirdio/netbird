package accounts

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	"github.com/netbirdio/netbird/management/server/mock_server"
	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/status"
)

func initAccountsTestData(t *testing.T, account *types.Account) *handler {
	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	settingsMockManager := settings.NewMockManager(ctrl)
	settingsMockManager.EXPECT().
		GetSettings(gomock.Any(), account.Id, "test_user").
		Return(account.Settings, nil).
		AnyTimes()
	settingsMockManager.EXPECT().
		GetEffectiveNetworkRanges(gomock.Any(), account.Id).
		Return(netip.Prefix{}, netip.Prefix{}, nil).
		AnyTimes()

	return &handler{
		accountManager: &mock_server.MockAccountManager{
			GetAccountSettingsFunc: func(ctx context.Context, accountID string, userID string) (*types.Settings, error) {
				return account.Settings, nil
			},
			UpdateAccountSettingsFunc: func(ctx context.Context, accountID, userID string, newSettings *types.Settings) (*types.Settings, error) {
				halfYearLimit := 180 * 24 * time.Hour
				if newSettings.PeerLoginExpiration > halfYearLimit {
					return nil, status.Errorf(status.InvalidArgument, "peer login expiration can't be larger than 180 days")
				}

				if newSettings.PeerLoginExpiration < time.Hour {
					return nil, status.Errorf(status.InvalidArgument, "peer login expiration can't be smaller than one hour")
				}

				return newSettings, nil
			},
			GetAccountByIDFunc: func(ctx context.Context, accountID string, userID string) (*types.Account, error) {
				return account.Copy(), nil
			},
			GetAccountMetaFunc: func(ctx context.Context, accountID string, userID string) (*types.AccountMeta, error) {
				return account.GetMeta(), nil
			},
			GetAccountOnboardingFunc: func(ctx context.Context, accountID string, userID string) (*types.AccountOnboarding, error) {
				return &types.AccountOnboarding{
					OnboardingFlowPending: true,
					SignupFormPending:     true,
				}, nil
			},
			UpdateAccountOnboardingFunc: func(ctx context.Context, accountID, userID string, onboarding *types.AccountOnboarding) (*types.AccountOnboarding, error) {
				return &types.AccountOnboarding{
					OnboardingFlowPending: true,
					SignupFormPending:     true,
				}, nil
			},
		},
		settingsManager:    settingsMockManager,
		permissionsManager: allowAllPermissions(ctrl),
	}
}

func allowAllPermissions(ctrl *gomock.Controller) permissions.Manager {
	permissionsManager := permissions.NewMockManager(ctrl)
	permissionsManager.EXPECT().
		ValidateUserPermissions(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		DoAndReturn(func(ctx context.Context, _, _ string, _ modules.Module, _ operations.Operation) (bool, context.Context, error) {
			return true, ctx, nil
		}).
		AnyTimes()
	return permissionsManager
}

func TestAccounts_AccountsHandler(t *testing.T) {
	accountID := "test_account"
	adminUser := types.NewAdminUser("test_user")

	sr := func(v string) *string { return &v }
	pqm := func(v api.AccountSettingsPqMlkemMode) *api.AccountSettingsPqMlkemMode { return &v }
	br := func(v bool) *bool { return &v }

	handler := initAccountsTestData(t, &types.Account{
		Id:      accountID,
		Domain:  "hotmail.com",
		Network: types.NewNetwork(),
		Users: map[string]*types.User{
			adminUser.Id: adminUser,
		},
		Settings: &types.Settings{
			PeerLoginExpirationEnabled: false,
			PeerLoginExpiration:        time.Hour,
			RegularUsersViewBlocked:    true,
		},
	})

	tt := []struct {
		name             string
		expectedStatus   int
		expectedBody     bool
		expectedID       string
		expectedArray    bool
		expectedSettings api.AccountSettings
		requestType      string
		requestPath      string
		requestBody      io.Reader
	}{
		{
			name:           "getAllAccounts OK",
			expectedBody:   true,
			requestType:    http.MethodGet,
			requestPath:    "/api/accounts",
			expectedStatus: http.StatusOK,
			expectedSettings: api.AccountSettings{
				PeerLoginExpiration:              int(time.Hour.Seconds()),
				PeerLoginExpirationEnabled:       false,
				GroupsPropagationEnabled:         br(false),
				JwtGroupsClaimName:               sr(""),
				JwtGroupsEnabled:                 br(false),
				JwtAllowGroups:                   &[]string{},
				RegularUsersViewBlocked:          true,
				RoutingPeerDnsResolutionEnabled:  br(false),
				LazyConnectionEnabled:            br(false),
				DnsDomain:                        sr(""),
				AutoUpdateAlways:                 br(false),
				AutoUpdateVersion:                sr(""),
				MetricsPushEnabled:               br(false),
				PeerHostnameCollisionRejected:    br(false),
				PeerLoginSelectAccountEnabled:    br(false),
				SecurityKeySelfManagementEnabled: br(false),
				AgentNetworkOnly:                 br(false),
				EmbeddedIdpEnabled:               br(false),
				LocalAuthDisabled:                br(false),
				LocalMfaEnabled:                  br(false),
				PqMlkemMode:                      pqm(api.AccountSettingsPqMlkemModeOff),
			},
			expectedArray: true,
			expectedID:    accountID,
		},
		{
			name:           "PutAccount OK",
			expectedBody:   true,
			requestType:    http.MethodPut,
			requestPath:    "/api/accounts/" + accountID,
			requestBody:    bytes.NewBufferString("{\"settings\": {\"peer_login_expiration\": 15552000,\"peer_login_expiration_enabled\": true},\"onboarding\": {\"onboarding_flow_pending\": true,\"signup_form_pending\": true}}"),
			expectedStatus: http.StatusOK,
			expectedSettings: api.AccountSettings{
				PeerLoginExpiration:              15552000,
				PeerLoginExpirationEnabled:       true,
				GroupsPropagationEnabled:         br(false),
				JwtGroupsClaimName:               sr(""),
				JwtGroupsEnabled:                 br(false),
				JwtAllowGroups:                   &[]string{},
				RegularUsersViewBlocked:          false,
				RoutingPeerDnsResolutionEnabled:  br(false),
				LazyConnectionEnabled:            br(false),
				DnsDomain:                        sr(""),
				AutoUpdateAlways:                 br(false),
				AutoUpdateVersion:                sr(""),
				MetricsPushEnabled:               br(false),
				PeerHostnameCollisionRejected:    br(false),
				PeerLoginSelectAccountEnabled:    br(false),
				SecurityKeySelfManagementEnabled: br(false),
				AgentNetworkOnly:                 br(false),
				EmbeddedIdpEnabled:               br(false),
				LocalAuthDisabled:                br(false),
				LocalMfaEnabled:                  br(false),
				PqMlkemMode:                      pqm(api.AccountSettingsPqMlkemModeOff),
			},
			expectedArray: false,
			expectedID:    accountID,
		},
		{
			name:           "PutAccount OK with autoUpdateVersion",
			expectedBody:   true,
			requestType:    http.MethodPut,
			requestPath:    "/api/accounts/" + accountID,
			requestBody:    bytes.NewBufferString("{\"settings\": {\"auto_update_version\": \"latest\", \"peer_login_expiration\": 15552000,\"peer_login_expiration_enabled\": true},\"onboarding\": {\"onboarding_flow_pending\": true,\"signup_form_pending\": true}}"),
			expectedStatus: http.StatusOK,
			expectedSettings: api.AccountSettings{
				PeerLoginExpiration:              15552000,
				PeerLoginExpirationEnabled:       true,
				GroupsPropagationEnabled:         br(false),
				JwtGroupsClaimName:               sr(""),
				JwtGroupsEnabled:                 br(false),
				JwtAllowGroups:                   &[]string{},
				RegularUsersViewBlocked:          false,
				RoutingPeerDnsResolutionEnabled:  br(false),
				LazyConnectionEnabled:            br(false),
				DnsDomain:                        sr(""),
				AutoUpdateAlways:                 br(false),
				AutoUpdateVersion:                sr("latest"),
				MetricsPushEnabled:               br(false),
				PeerHostnameCollisionRejected:    br(false),
				PeerLoginSelectAccountEnabled:    br(false),
				SecurityKeySelfManagementEnabled: br(false),
				AgentNetworkOnly:                 br(false),
				EmbeddedIdpEnabled:               br(false),
				LocalAuthDisabled:                br(false),
				LocalMfaEnabled:                  br(false),
				PqMlkemMode:                      pqm(api.AccountSettingsPqMlkemModeOff),
			},
			expectedArray: false,
			expectedID:    accountID,
		},
		{
			name:           "PutAccount OK with JWT",
			expectedBody:   true,
			requestType:    http.MethodPut,
			requestPath:    "/api/accounts/" + accountID,
			requestBody:    bytes.NewBufferString("{\"settings\": {\"peer_login_expiration\": 15552000,\"peer_login_expiration_enabled\": false,\"jwt_groups_enabled\":true,\"jwt_groups_claim_name\":\"roles\",\"jwt_allow_groups\":[\"test\"],\"regular_users_view_blocked\":true},\"onboarding\": {\"onboarding_flow_pending\": true,\"signup_form_pending\": true}}"),
			expectedStatus: http.StatusOK,
			expectedSettings: api.AccountSettings{
				PeerLoginExpiration:              15552000,
				PeerLoginExpirationEnabled:       false,
				GroupsPropagationEnabled:         br(false),
				JwtGroupsClaimName:               sr("roles"),
				JwtGroupsEnabled:                 br(true),
				JwtAllowGroups:                   &[]string{"test"},
				RegularUsersViewBlocked:          true,
				RoutingPeerDnsResolutionEnabled:  br(false),
				LazyConnectionEnabled:            br(false),
				DnsDomain:                        sr(""),
				AutoUpdateAlways:                 br(false),
				AutoUpdateVersion:                sr(""),
				MetricsPushEnabled:               br(false),
				PeerHostnameCollisionRejected:    br(false),
				PeerLoginSelectAccountEnabled:    br(false),
				SecurityKeySelfManagementEnabled: br(false),
				AgentNetworkOnly:                 br(false),
				EmbeddedIdpEnabled:               br(false),
				LocalAuthDisabled:                br(false),
				LocalMfaEnabled:                  br(false),
				PqMlkemMode:                      pqm(api.AccountSettingsPqMlkemModeOff),
			},
			expectedArray: false,
			expectedID:    accountID,
		},
		{
			name:           "PutAccount OK with JWT Propagation",
			expectedBody:   true,
			requestType:    http.MethodPut,
			requestPath:    "/api/accounts/" + accountID,
			requestBody:    bytes.NewBufferString("{\"settings\": {\"peer_login_expiration\": 554400,\"peer_login_expiration_enabled\": true,\"jwt_groups_enabled\":true,\"jwt_groups_claim_name\":\"groups\",\"groups_propagation_enabled\":true,\"regular_users_view_blocked\":true},\"onboarding\": {\"onboarding_flow_pending\": true,\"signup_form_pending\": true}}"),
			expectedStatus: http.StatusOK,
			expectedSettings: api.AccountSettings{
				PeerLoginExpiration:              554400,
				PeerLoginExpirationEnabled:       true,
				GroupsPropagationEnabled:         br(true),
				JwtGroupsClaimName:               sr("groups"),
				JwtGroupsEnabled:                 br(true),
				JwtAllowGroups:                   &[]string{},
				RegularUsersViewBlocked:          true,
				RoutingPeerDnsResolutionEnabled:  br(false),
				LazyConnectionEnabled:            br(false),
				DnsDomain:                        sr(""),
				AutoUpdateAlways:                 br(false),
				AutoUpdateVersion:                sr(""),
				MetricsPushEnabled:               br(false),
				PeerHostnameCollisionRejected:    br(false),
				PeerLoginSelectAccountEnabled:    br(false),
				SecurityKeySelfManagementEnabled: br(false),
				AgentNetworkOnly:                 br(false),
				EmbeddedIdpEnabled:               br(false),
				LocalAuthDisabled:                br(false),
				LocalMfaEnabled:                  br(false),
				PqMlkemMode:                      pqm(api.AccountSettingsPqMlkemModeOff),
			},
			expectedArray: false,
			expectedID:    accountID,
		},
		{
			name:           "PutAccount OK without onboarding",
			expectedBody:   true,
			requestType:    http.MethodPut,
			requestPath:    "/api/accounts/" + accountID,
			requestBody:    bytes.NewBufferString("{\"settings\": {\"peer_login_expiration\": 15552000,\"peer_login_expiration_enabled\": false,\"jwt_groups_enabled\":true,\"jwt_groups_claim_name\":\"roles\",\"jwt_allow_groups\":[\"test\"],\"regular_users_view_blocked\":true}}"),
			expectedStatus: http.StatusOK,
			expectedSettings: api.AccountSettings{
				PeerLoginExpiration:              15552000,
				PeerLoginExpirationEnabled:       false,
				GroupsPropagationEnabled:         br(false),
				JwtGroupsClaimName:               sr("roles"),
				JwtGroupsEnabled:                 br(true),
				JwtAllowGroups:                   &[]string{"test"},
				RegularUsersViewBlocked:          true,
				RoutingPeerDnsResolutionEnabled:  br(false),
				LazyConnectionEnabled:            br(false),
				DnsDomain:                        sr(""),
				AutoUpdateAlways:                 br(false),
				AutoUpdateVersion:                sr(""),
				MetricsPushEnabled:               br(false),
				PeerHostnameCollisionRejected:    br(false),
				PeerLoginSelectAccountEnabled:    br(false),
				SecurityKeySelfManagementEnabled: br(false),
				AgentNetworkOnly:                 br(false),
				EmbeddedIdpEnabled:               br(false),
				LocalAuthDisabled:                br(false),
				LocalMfaEnabled:                  br(false),
				PqMlkemMode:                      pqm(api.AccountSettingsPqMlkemModeOff),
			},
			expectedArray: false,
			expectedID:    accountID,
		},
		{
			name:           "PutAccount OK enabling agent_network_only",
			expectedBody:   true,
			requestType:    http.MethodPut,
			requestPath:    "/api/accounts/" + accountID,
			requestBody:    bytes.NewBufferString("{\"settings\": {\"peer_login_expiration\": 15552000,\"peer_login_expiration_enabled\": true,\"agent_network_only\": true,\"dashboard_features\": {\"agent_network\": true}},\"onboarding\": {\"onboarding_flow_pending\": true,\"signup_form_pending\": true}}"),
			expectedStatus: http.StatusOK,
			expectedSettings: api.AccountSettings{
				PeerLoginExpiration:              15552000,
				PeerLoginExpirationEnabled:       true,
				GroupsPropagationEnabled:         br(false),
				JwtGroupsClaimName:               sr(""),
				JwtGroupsEnabled:                 br(false),
				JwtAllowGroups:                   &[]string{},
				RegularUsersViewBlocked:          false,
				RoutingPeerDnsResolutionEnabled:  br(false),
				LazyConnectionEnabled:            br(false),
				DnsDomain:                        sr(""),
				AutoUpdateAlways:                 br(false),
				AutoUpdateVersion:                sr(""),
				MetricsPushEnabled:               br(false),
				PeerHostnameCollisionRejected:    br(false),
				PeerLoginSelectAccountEnabled:    br(false),
				SecurityKeySelfManagementEnabled: br(false),
				AgentNetworkOnly:                 br(true),
				DashboardFeatures: &api.AccountDashboardFeatures{
					AgentNetwork: br(true),
				},
				EmbeddedIdpEnabled: br(false),
				LocalAuthDisabled:  br(false),
				LocalMfaEnabled:    br(false),
				PqMlkemMode:        pqm(api.AccountSettingsPqMlkemModeOff),
			},
			expectedArray: false,
			expectedID:    accountID,
		},
		{
			name:           "PutAccount fails enabling agent_network_only without dashboard_features",
			expectedBody:   true,
			requestType:    http.MethodPut,
			requestPath:    "/api/accounts/" + accountID,
			requestBody:    bytes.NewBufferString("{\"settings\": {\"peer_login_expiration\": 15552000,\"peer_login_expiration_enabled\": true,\"agent_network_only\": true},\"onboarding\": {\"onboarding_flow_pending\": true,\"signup_form_pending\": true}}"),
			expectedStatus: http.StatusUnprocessableEntity,
			expectedArray:  false,
		},
		{
			name:           "PutAccount OK setting dashboard_features agent_network",
			expectedBody:   true,
			requestType:    http.MethodPut,
			requestPath:    "/api/accounts/" + accountID,
			requestBody:    bytes.NewBufferString("{\"settings\": {\"peer_login_expiration\": 15552000,\"peer_login_expiration_enabled\": true,\"dashboard_features\": {\"agent_network\": true}},\"onboarding\": {\"onboarding_flow_pending\": true,\"signup_form_pending\": true}}"),
			expectedStatus: http.StatusOK,
			expectedSettings: api.AccountSettings{
				PeerLoginExpiration:              15552000,
				PeerLoginExpirationEnabled:       true,
				GroupsPropagationEnabled:         br(false),
				JwtGroupsClaimName:               sr(""),
				JwtGroupsEnabled:                 br(false),
				JwtAllowGroups:                   &[]string{},
				RegularUsersViewBlocked:          false,
				RoutingPeerDnsResolutionEnabled:  br(false),
				LazyConnectionEnabled:            br(false),
				DnsDomain:                        sr(""),
				AutoUpdateAlways:                 br(false),
				AutoUpdateVersion:                sr(""),
				MetricsPushEnabled:               br(false),
				PeerHostnameCollisionRejected:    br(false),
				PeerLoginSelectAccountEnabled:    br(false),
				SecurityKeySelfManagementEnabled: br(false),
				AgentNetworkOnly:                 br(false),
				DashboardFeatures: &api.AccountDashboardFeatures{
					AgentNetwork: br(true),
				},
				EmbeddedIdpEnabled: br(false),
				LocalAuthDisabled:  br(false),
				LocalMfaEnabled:    br(false),
				PqMlkemMode:        pqm(api.AccountSettingsPqMlkemModeOff),
			},
			expectedArray: false,
			expectedID:    accountID,
		},
		{
			name:           "PutAccount OK disabling agent_network_only again",
			expectedBody:   true,
			requestType:    http.MethodPut,
			requestPath:    "/api/accounts/" + accountID,
			requestBody:    bytes.NewBufferString("{\"settings\": {\"peer_login_expiration\": 15552000,\"peer_login_expiration_enabled\": true,\"agent_network_only\": false},\"onboarding\": {\"onboarding_flow_pending\": true,\"signup_form_pending\": true}}"),
			expectedStatus: http.StatusOK,
			expectedSettings: api.AccountSettings{
				PeerLoginExpiration:              15552000,
				PeerLoginExpirationEnabled:       true,
				GroupsPropagationEnabled:         br(false),
				JwtGroupsClaimName:               sr(""),
				JwtGroupsEnabled:                 br(false),
				JwtAllowGroups:                   &[]string{},
				RegularUsersViewBlocked:          false,
				RoutingPeerDnsResolutionEnabled:  br(false),
				LazyConnectionEnabled:            br(false),
				DnsDomain:                        sr(""),
				AutoUpdateAlways:                 br(false),
				AutoUpdateVersion:                sr(""),
				MetricsPushEnabled:               br(false),
				PeerHostnameCollisionRejected:    br(false),
				PeerLoginSelectAccountEnabled:    br(false),
				SecurityKeySelfManagementEnabled: br(false),
				AgentNetworkOnly:                 br(false),
				EmbeddedIdpEnabled:               br(false),
				LocalAuthDisabled:                br(false),
				LocalMfaEnabled:                  br(false),
				PqMlkemMode:                      pqm(api.AccountSettingsPqMlkemModeOff),
			},
			expectedArray: false,
			expectedID:    accountID,
		},
		{
			name:           "Update account failure with high peer_login_expiration more than 180 days",
			expectedBody:   true,
			requestType:    http.MethodPut,
			requestPath:    "/api/accounts/" + accountID,
			requestBody:    bytes.NewBufferString("{\"settings\": {\"peer_login_expiration\": 15552001,\"peer_login_expiration_enabled\": true},\"onboarding\": {\"onboarding_flow_pending\": true,\"signup_form_pending\": true}}"),
			expectedStatus: http.StatusUnprocessableEntity,
			expectedArray:  false,
		},
		{
			name:           "PutAccount OK setting pq_mlkem_mode",
			expectedBody:   true,
			requestType:    http.MethodPut,
			requestPath:    "/api/accounts/" + accountID,
			requestBody:    bytes.NewBufferString("{\"settings\": {\"peer_login_expiration\": 15552000,\"peer_login_expiration_enabled\": true,\"pq_mlkem_mode\": \"strict\"}}"),
			expectedStatus: http.StatusOK,
			expectedSettings: api.AccountSettings{
				PeerLoginExpiration:              15552000,
				PeerLoginExpirationEnabled:       true,
				GroupsPropagationEnabled:         br(false),
				JwtGroupsClaimName:               sr(""),
				JwtGroupsEnabled:                 br(false),
				JwtAllowGroups:                   &[]string{},
				RoutingPeerDnsResolutionEnabled:  br(false),
				LazyConnectionEnabled:            br(false),
				DnsDomain:                        sr(""),
				AutoUpdateAlways:                 br(false),
				AutoUpdateVersion:                sr(""),
				MetricsPushEnabled:               br(false),
				PeerHostnameCollisionRejected:    br(false),
				PeerLoginSelectAccountEnabled:    br(false),
				SecurityKeySelfManagementEnabled: br(false),
				AgentNetworkOnly:                 br(false),
				EmbeddedIdpEnabled:               br(false),
				LocalAuthDisabled:                br(false),
				LocalMfaEnabled:                  br(false),
				PqMlkemMode:                      pqm(api.AccountSettingsPqMlkemModeStrict),
			},
			expectedArray: false,
			expectedID:    accountID,
		},
		{
			name:           "PutAccount OK enabling peer_login_select_account_enabled",
			expectedBody:   true,
			requestType:    http.MethodPut,
			requestPath:    "/api/accounts/" + accountID,
			requestBody:    bytes.NewBufferString("{\"settings\": {\"peer_login_expiration\": 15552000,\"peer_login_expiration_enabled\": true,\"peer_login_select_account_enabled\": true}}"),
			expectedStatus: http.StatusOK,
			expectedSettings: api.AccountSettings{
				PeerLoginExpiration:              15552000,
				PeerLoginExpirationEnabled:       true,
				GroupsPropagationEnabled:         br(false),
				JwtGroupsClaimName:               sr(""),
				JwtGroupsEnabled:                 br(false),
				JwtAllowGroups:                   &[]string{},
				RoutingPeerDnsResolutionEnabled:  br(false),
				LazyConnectionEnabled:            br(false),
				DnsDomain:                        sr(""),
				AutoUpdateAlways:                 br(false),
				AutoUpdateVersion:                sr(""),
				MetricsPushEnabled:               br(false),
				PeerHostnameCollisionRejected:    br(false),
				PeerLoginSelectAccountEnabled:    br(true),
				SecurityKeySelfManagementEnabled: br(false),
				AgentNetworkOnly:                 br(false),
				EmbeddedIdpEnabled:               br(false),
				LocalAuthDisabled:                br(false),
				LocalMfaEnabled:                  br(false),
				PqMlkemMode:                      pqm(api.AccountSettingsPqMlkemModeOff),
			},
			expectedArray: false,
			expectedID:    accountID,
		},
		{
			name:           "PutAccount fails with an unknown pq_mlkem_mode",
			expectedBody:   true,
			requestType:    http.MethodPut,
			requestPath:    "/api/accounts/" + accountID,
			requestBody:    bytes.NewBufferString("{\"settings\": {\"peer_login_expiration\": 15552000,\"peer_login_expiration_enabled\": true,\"pq_mlkem_mode\": \"maximum\"}}"),
			expectedStatus: http.StatusUnprocessableEntity,
			expectedArray:  false,
		},
		{
			name:           "Update account failure with peer_login_expiration less than an hour",
			expectedBody:   true,
			requestType:    http.MethodPut,
			requestPath:    "/api/accounts/" + accountID,
			requestBody:    bytes.NewBufferString("{\"settings\": {\"peer_login_expiration\": 3599,\"peer_login_expiration_enabled\": true},\"onboarding\": {\"onboarding_flow_pending\": true,\"signup_form_pending\": true}}"),
			expectedStatus: http.StatusUnprocessableEntity,
			expectedArray:  false,
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest(tc.requestType, tc.requestPath, tc.requestBody)
			req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{
				UserId:    adminUser.Id,
				AccountId: accountID,
				Domain:    "hotmail.com",
			})

			router := mux.NewRouter()
			router.HandleFunc("/api/accounts", permissions.WrapHandler(handler.getAllAccounts)).Methods("GET")
			router.HandleFunc("/api/accounts/{accountId}", permissions.WrapHandler(handler.updateAccount)).Methods("PUT")
			router.ServeHTTP(recorder, req)

			res := recorder.Result()
			defer res.Body.Close()

			if status := recorder.Code; status != tc.expectedStatus {
				t.Errorf("handler returned wrong status code: got %v want %v",
					status, tc.expectedStatus)
				return
			}

			if tc.expectedStatus != http.StatusOK {
				return
			}

			if !tc.expectedBody {
				return
			}

			content, err := io.ReadAll(res.Body)
			if err != nil {
				t.Fatalf("I don't know what I expected; %v", err)
			}

			var actual *api.Account
			if tc.expectedArray {
				var got []*api.Account
				if err = json.Unmarshal(content, &got); err != nil {
					t.Fatalf("Sent content is not in correct json format; %v", err)
				}

				assert.Len(t, got, 1)
				actual = got[0]
			} else {
				if err = json.Unmarshal(content, &actual); err != nil {
					t.Fatalf("Sent content is not in correct json format; %v", err)
				}
			}

			assert.Equal(t, tc.expectedID, actual.Id)
			assert.Equal(t, tc.expectedSettings, actual.Settings)
		})
	}
}

func TestAccounts_UserEmailMapping(t *testing.T) {
	accountID := "test_account"
	adminUser := types.NewAdminUser("test_user")

	newHandler := func(t *testing.T, enabled bool) *handler {
		t.Helper()
		return initAccountsTestData(t, &types.Account{
			Id:      accountID,
			Domain:  "hotmail.com",
			Network: types.NewNetwork(),
			Users:   map[string]*types.User{adminUser.Id: adminUser},
			Settings: &types.Settings{
				PeerLoginExpiration: time.Hour,
				Extra:               &types.ExtraSettings{UserEmailMappingEnabled: enabled},
			},
		})
	}

	do := func(t *testing.T, h *handler, method, body string) *api.Account {
		t.Helper()
		var reader io.Reader
		if body != "" {
			reader = bytes.NewBufferString(body)
		}
		req := httptest.NewRequest(method, "/api/accounts/"+accountID, reader)
		req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{
			UserId:    adminUser.Id,
			AccountId: accountID,
			Domain:    "hotmail.com",
		})

		router := mux.NewRouter()
		router.HandleFunc("/api/accounts/{accountId}", permissions.WrapHandler(h.updateAccount)).Methods("PUT")
		router.HandleFunc("/api/accounts", permissions.WrapHandler(h.getAllAccounts)).Methods("GET")
		if method == http.MethodGet {
			req.URL.Path = "/api/accounts"
		}
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, req)
		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

		if method == http.MethodGet {
			var got []*api.Account
			require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &got))
			require.Len(t, got, 1)
			return got[0]
		}
		var got api.Account
		require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &got))
		return &got
	}

	const base = `"peer_login_expiration": 15552000,"peer_login_expiration_enabled": true`
	extra := func(fields string) string {
		return `{"settings": {` + base + `,"extra": {"peer_approval_enabled": false,"user_approval_required": false,` +
			`"network_traffic_logs_enabled": false,"network_traffic_logs_groups": [],` +
			`"network_traffic_packet_counter_enabled": false` + fields + `}}}`
	}

	t.Run("get returns the stored value", func(t *testing.T) {
		acc := do(t, newHandler(t, true), http.MethodGet, "")
		require.NotNil(t, acc.Settings.Extra)
		require.NotNil(t, acc.Settings.Extra.UserEmailMappingEnabled)
		assert.True(t, *acc.Settings.Extra.UserEmailMappingEnabled, "enabled value should round-trip in the response")
	})

	t.Run("update omitting the field with extra present disables it", func(t *testing.T) {
		acc := do(t, newHandler(t, true), http.MethodPut, extra(""))
		require.NotNil(t, acc.Settings.Extra.UserEmailMappingEnabled)
		assert.False(t, *acc.Settings.Extra.UserEmailMappingEnabled, "omitted field with extra present should result in false")
	})

	t.Run("update enabling the field applies it", func(t *testing.T) {
		acc := do(t, newHandler(t, false), http.MethodPut, extra(`,"user_email_mapping_enabled": true`))
		require.NotNil(t, acc.Settings.Extra.UserEmailMappingEnabled)
		assert.True(t, *acc.Settings.Extra.UserEmailMappingEnabled, "explicit true should be applied")
	})

	t.Run("update disabling the field applies it", func(t *testing.T) {
		acc := do(t, newHandler(t, true), http.MethodPut, extra(`,"user_email_mapping_enabled": false`))
		require.NotNil(t, acc.Settings.Extra.UserEmailMappingEnabled)
		assert.False(t, *acc.Settings.Extra.UserEmailMappingEnabled, "explicit false should be applied")
	})
}

func TestAccounts_SettingsPermissionRequired(t *testing.T) {
	const accountID = "test_account"
	const updateBody = `{"settings": {"peer_login_expiration": 3600,"peer_login_expiration_enabled": true}}`

	tests := []struct {
		name         string
		method       string
		path         string
		body         string
		deniedModule modules.Module
	}{
		{name: "get requires settings read", method: http.MethodGet, path: "/accounts", deniedModule: modules.Settings},
		{name: "update requires settings update", method: http.MethodPut, path: "/accounts/" + accountID, body: updateBody, deniedModule: modules.Settings},
		{name: "update requires accounts read", method: http.MethodPut, path: "/accounts/" + accountID, body: updateBody, deniedModule: modules.Accounts},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			permissionsManager := permissions.NewMockManager(ctrl)
			permissionsManager.EXPECT().
				ValidateUserPermissions(gomock.Any(), accountID, "test_user", gomock.Any(), gomock.Any()).
				DoAndReturn(func(ctx context.Context, _, _ string, module modules.Module, _ operations.Operation) (bool, context.Context, error) {
					return module != tc.deniedModule, ctx, nil
				}).
				AnyTimes()
			permissionsManager.EXPECT().
				WithPermission(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
				DoAndReturn(func(module modules.Module, operation operations.Operation, h func(http.ResponseWriter, *http.Request, *auth.UserAuth), onDenied ...permissions.PermissionDeniedHandler) http.HandlerFunc {
					return permissions.WithPermission(permissionsManager, module, operation, h, onDenied...)
				}).
				AnyTimes()

			h := initAccountsTestData(t, &types.Account{
				Id:       accountID,
				Network:  types.NewNetwork(),
				Settings: &types.Settings{PeerLoginExpiration: time.Hour},
			})
			accountManager := h.accountManager.(*mock_server.MockAccountManager)
			accountManager.UpdateAccountSettingsFunc = func(context.Context, string, string, *types.Settings) (*types.Settings, error) {
				t.Fatal("account settings must not be updated without the required permissions")
				return nil, status.Errorf(status.Internal, "unexpected update")
			}
			accountManager.UpdateAccountOnboardingFunc = func(context.Context, string, string, *types.AccountOnboarding) (*types.AccountOnboarding, error) {
				t.Fatal("account onboarding must not be updated without the required permissions")
				return nil, status.Errorf(status.Internal, "unexpected update")
			}

			router := mux.NewRouter()
			AddEndpoints(accountManager, h.settingsManager, router, permissionsManager)

			req := httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body))
			req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{UserId: "test_user", AccountId: accountID})
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, req)
			assert.Equal(t, http.StatusForbidden, recorder.Code, recorder.Body.String())
		})
	}
}

func TestCalculateMaxHosts(t *testing.T) {
	tests := []struct {
		name   string
		prefix string
		min    int64
	}{
		{"v4 /24", "100.64.0.0/24", 253},
		{"v4 /16", "100.64.0.0/16", 65533},
		{"v4 /28", "100.64.0.0/28", 13},
		{"v6 /64", "fd00::/64", math.MaxInt64},
		{"v6 /120", "fd00::/120", 256},
		{"v6 /112", "fd00::/112", 65536},
		{"v6 /48", "fd00::/48", math.MaxInt64},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prefix := netip.MustParsePrefix(tt.prefix)
			got := calculateMaxHosts(prefix)
			assert.Equal(t, tt.min, got)
		})
	}
}
