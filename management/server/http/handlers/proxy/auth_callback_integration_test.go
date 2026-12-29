//go:build integration

package proxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/accesslogs"
	activitymanager "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/activity/manager"
	nbproxy "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/proxy"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	"github.com/netbirdio/netbird/management/server/account"
	serverauth "github.com/netbirdio/netbird/management/server/auth"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/management/server/users"
	nbauth "github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// fakeOIDCServer creates a minimal OIDC provider for testing.
type fakeOIDCServer struct {
	server       *httptest.Server
	issuer       string
	signingKey   ed25519.PrivateKey
	publicKey    ed25519.PublicKey
	keyID        string
	tokenSubject string
	tokenGroups  []string
	tokenExpiry  time.Duration
	failExchange bool
}

func newFakeOIDCServer() *fakeOIDCServer {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	f := &fakeOIDCServer{
		signingKey:  priv,
		publicKey:   pub,
		keyID:       "test-key-1",
		tokenExpiry: time.Hour,
	}
	f.server = httptest.NewServer(f)
	f.issuer = f.server.URL
	return f
}

func (f *fakeOIDCServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		f.handleDiscovery(w, r)
	case "/token":
		f.handleToken(w, r)
	case "/keys":
		f.handleJWKS(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeOIDCServer) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	discovery := map[string]interface{}{
		"issuer":                 f.issuer,
		"authorization_endpoint": f.issuer + "/auth",
		"token_endpoint":         f.issuer + "/token",
		"jwks_uri":               f.issuer + "/keys",
		"response_types_supported": []string{
			"code",
			"id_token",
			"token id_token",
		},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"EdDSA"},
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(discovery)
}

func (f *fakeOIDCServer) handleToken(w http.ResponseWriter, r *http.Request) {
	if f.failExchange {
		http.Error(w, "invalid_grant", http.StatusBadRequest)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	idToken := f.createIDToken()

	response := map[string]interface{}{
		"access_token":  "test-access-token",
		"token_type":    "Bearer",
		"expires_in":    3600,
		"id_token":      idToken,
		"refresh_token": "test-refresh-token",
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

func (f *fakeOIDCServer) createIDToken() string {
	now := time.Now()
	claims := jwt.MapClaims{
		"iss": f.issuer,
		"sub": f.tokenSubject,
		"aud": "test-client-id",
		"exp": now.Add(f.tokenExpiry).Unix(),
		"iat": now.Unix(),
		"nbf": now.Unix(),
	}
	if f.tokenGroups != nil {
		claims["groups"] = f.tokenGroups
	}

	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	token.Header["kid"] = f.keyID
	signed, _ := token.SignedString(f.signingKey)
	return signed
}

func (f *fakeOIDCServer) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	jwks := map[string]interface{}{
		"keys": []map[string]interface{}{
			{
				"kty": "OKP",
				"crv": "Ed25519",
				"kid": f.keyID,
				"x":   base64.RawURLEncoding.EncodeToString(f.publicKey),
				"use": "sig",
			},
		},
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(jwks)
}

func (f *fakeOIDCServer) Close() {
	f.server.Close()
}

// testSetup contains all test dependencies.
type testSetup struct {
	store        store.Store
	oidcServer   *fakeOIDCServer
	proxyService *nbgrpc.ProxyServiceServer
	accountMgr   *testAccountManager
	handler      *AuthCallbackHandler
	router       *mux.Router
	cleanup      func()
}

// testAccessLogManager is a minimal mock for accesslogs.Manager.
type testAccessLogManager struct{}

func (m *testAccessLogManager) CleanupOldAccessLogs(ctx context.Context, retentionDays int) (int64, error) {
	return 0, nil
}

func (m *testAccessLogManager) StartPeriodicCleanup(ctx context.Context, retentionDays, cleanupIntervalHours int) {
	return
}

func (m *testAccessLogManager) StopPeriodicCleanup() {
	return
}

func (m *testAccessLogManager) SaveAccessLog(_ context.Context, _ *accesslogs.AccessLogEntry) error {
	return nil
}

func (m *testAccessLogManager) GetAllAccessLogs(_ context.Context, _, _ string, _ *accesslogs.AccessLogFilter) ([]*accesslogs.AccessLogEntry, int64, error) {
	return nil, 0, nil
}

func setupAuthCallbackTest(t *testing.T) *testSetup {
	return setupAuthCallbackTestWithProxyManager(t, testSessionCodeManager{})
}

func setupAuthCallbackTestWithProxyManager(t *testing.T, proxyManager nbproxy.Manager) *testSetup {
	t.Helper()

	ctx := context.Background()

	testStore, cleanup, err := store.NewTestStoreFromSQL(ctx, "", t.TempDir())
	require.NoError(t, err)

	createTestAccountsAndUsers(t, ctx, testStore)
	createTestReverseProxies(t, ctx, testStore)

	oidcServer := newFakeOIDCServer()

	cacheStore, err := nbcache.NewStore(ctx, 30*time.Minute, 10*time.Minute, 100)
	require.NoError(t, err)

	tokenStore := nbgrpc.NewOneTimeTokenStore(ctx, cacheStore)
	singleUseStore := nbgrpc.NewSingleUseStore(ctx, cacheStore)

	usersManager := users.NewManager(testStore)

	oidcConfig := nbgrpc.ProxyOIDCConfig{
		Issuer:      oidcServer.issuer,
		ClientID:    "test-client-id",
		Scopes:      []string{"openid", "profile", "email"},
		CallbackURL: "https://management.example.com/reverse-proxy/callback",
		HMACKey:     []byte("test-hmac-key-for-state-signing"),
	}

	proxyService := nbgrpc.NewProxyServiceServer(
		&testAccessLogManager{},
		tokenStore,
		singleUseStore,
		oidcConfig,
		nil,
		usersManager,
		nil,
		proxyManager,
		nil,
	)

	proxyService.SetServiceManager(&testServiceManager{store: testStore})
	proxyService.SetActivityManager(activitymanager.NewManager(testStore))

	authManager := serverauth.NewManager(testStore, "", "", "", "", []string{}, false, nil)
	accountManager := &testAccountManager{store: testStore}

	handler := NewAuthCallbackHandler(proxyService, authManager, accountManager, nil)

	router := mux.NewRouter()
	handler.RegisterEndpoints(router)

	return &testSetup{
		store:        testStore,
		oidcServer:   oidcServer,
		proxyService: proxyService,
		accountMgr:   accountManager,
		handler:      handler,
		router:       router,
		cleanup: func() {
			cleanup()
			oidcServer.Close()
		},
	}
}

// testAccountManager serves users from the store and records the JWT group
// syncs the callback asks for.
type testAccountManager struct {
	account.Manager
	store   store.Store
	synced  []nbauth.UserAuth
	syncErr error
}

func (m *testAccountManager) GetUserByID(ctx context.Context, id string) (*types.User, error) {
	return m.store.GetUserByUserID(ctx, store.LockingStrengthNone, id)
}

func (m *testAccountManager) SyncUserJWTGroups(_ context.Context, userAuth nbauth.UserAuth) error {
	m.synced = append(m.synced, userAuth)
	return m.syncErr
}

type testSessionCodeManager struct {
	nbproxy.Manager
	supported bool
}

func (m testSessionCodeManager) ClusterSupportsSessionCode(_ context.Context, _ string) bool {
	return m.supported
}

func createTestReverseProxies(t *testing.T, ctx context.Context, testStore store.Store) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	pubKey := base64.StdEncoding.EncodeToString(pub)
	privKey := base64.StdEncoding.EncodeToString(priv)

	testProxy := &service.Service{
		ID:           "testProxyId",
		AccountID:    "testAccountId",
		Name:         "Test Proxy",
		Domain:       "test-proxy.example.com",
		ProxyCluster: "cluster.example.com",
		Targets: []*service.Target{{
			Path:       strPtr("/"),
			Host:       "localhost",
			Port:       8080,
			Protocol:   "http",
			TargetId:   "peer1",
			TargetType: "peer",
			Enabled:    true,
		}},
		Enabled: true,
		Auth: service.AuthConfig{
			BearerAuth: &service.BearerAuthConfig{
				Enabled:            true,
				DistributionGroups: []string{"allowedGroupId"},
			},
		},
		SessionPrivateKey: privKey,
		SessionPublicKey:  pubKey,
	}
	require.NoError(t, testStore.CreateService(ctx, testProxy))

	restrictedProxy := &service.Service{
		ID:        "restrictedProxyId",
		AccountID: "testAccountId",
		Name:      "Restricted Proxy",
		Domain:    "restricted-proxy.example.com",
		Targets: []*service.Target{{
			Path:       strPtr("/"),
			Host:       "localhost",
			Port:       8080,
			Protocol:   "http",
			TargetId:   "peer1",
			TargetType: "peer",
			Enabled:    true,
		}},
		Enabled: true,
		Auth: service.AuthConfig{
			BearerAuth: &service.BearerAuthConfig{
				Enabled:            true,
				DistributionGroups: []string{"restrictedGroupId"},
			},
		},
		SessionPrivateKey: privKey,
		SessionPublicKey:  pubKey,
	}
	require.NoError(t, testStore.CreateService(ctx, restrictedProxy))

	noAuthProxy := &service.Service{
		ID:        "noAuthProxyId",
		AccountID: "testAccountId",
		Name:      "No Auth Proxy",
		Domain:    "no-auth-proxy.example.com",
		Targets: []*service.Target{{
			Path:       strPtr("/"),
			Host:       "localhost",
			Port:       8080,
			Protocol:   "http",
			TargetId:   "peer1",
			TargetType: "peer",
			Enabled:    true,
		}},
		Enabled: true,
		Auth: service.AuthConfig{
			BearerAuth: &service.BearerAuthConfig{
				Enabled: false,
			},
		},
		SessionPrivateKey: privKey,
		SessionPublicKey:  pubKey,
	}
	require.NoError(t, testStore.CreateService(ctx, noAuthProxy))
}

func strPtr(s string) *string {
	return &s
}

func createTestAccountsAndUsers(t *testing.T, ctx context.Context, testStore store.Store) {
	t.Helper()

	testAccount := &types.Account{
		Id:                     "testAccountId",
		Domain:                 "test.com",
		DomainCategory:         "private",
		IsDomainPrimaryAccount: true,
		CreatedAt:              time.Now(),
	}
	require.NoError(t, testStore.SaveAccount(ctx, testAccount))

	allowedGroup := &types.Group{
		ID:        "allowedGroupId",
		AccountID: "testAccountId",
		Name:      "Allowed Group",
		Issued:    "api",
	}
	require.NoError(t, testStore.CreateGroup(ctx, allowedGroup))

	allowedUser := &types.User{
		Id:         "allowedUserId",
		AccountID:  "testAccountId",
		Role:       types.UserRoleUser,
		AutoGroups: []string{"allowedGroupId"},
		CreatedAt:  time.Now(),
		Issued:     "api",
	}
	require.NoError(t, testStore.SaveUser(ctx, allowedUser))

	// A second tenant, whose users must never be issued a token signed with
	// the first tenant's service session key.
	otherAccount := &types.Account{
		Id:                     "otherAccountId",
		Domain:                 "other.com",
		DomainCategory:         "private",
		IsDomainPrimaryAccount: true,
		CreatedAt:              time.Now(),
	}
	require.NoError(t, testStore.SaveAccount(ctx, otherAccount))

	otherAccountUser := &types.User{
		Id:        "otherAccountUserId",
		AccountID: "otherAccountId",
		Role:      types.UserRoleUser,
		CreatedAt: time.Now(),
		Issued:    "api",
	}
	require.NoError(t, testStore.SaveUser(ctx, otherAccountUser))

	// A user awaiting approval is stored as blocked and pending approval, and
	// carries the same group membership as the approved one.
	pendingUser := &types.User{
		Id:              "pendingUserId",
		AccountID:       "testAccountId",
		Role:            types.UserRoleUser,
		AutoGroups:      []string{"allowedGroupId"},
		Blocked:         true,
		PendingApproval: true,
		CreatedAt:       time.Now(),
		Issued:          "api",
	}
	require.NoError(t, testStore.SaveUser(ctx, pendingUser))

	blockedUser := &types.User{
		Id:         "blockedUserId",
		AccountID:  "testAccountId",
		Role:       types.UserRoleUser,
		AutoGroups: []string{"allowedGroupId"},
		Blocked:    true,
		CreatedAt:  time.Now(),
		Issued:     "api",
	}
	require.NoError(t, testStore.SaveUser(ctx, blockedUser))
}

// testServiceManager is a minimal implementation for testing.
type testServiceManager struct {
	store store.Store
}

func (m *testServiceManager) DeleteAllServices(ctx context.Context, accountID, userID string) error {
	return nil
}

func (m *testServiceManager) GetAllServices(_ context.Context, _, _ string) ([]*service.Service, error) {
	return nil, nil
}

func (m *testServiceManager) GetService(_ context.Context, _, _, _ string) (*service.Service, error) {
	return nil, nil
}

func (m *testServiceManager) CreateService(_ context.Context, _, _ string, _ *service.Service) (*service.Service, error) {
	return nil, nil
}

func (m *testServiceManager) UpdateService(_ context.Context, _, _ string, _ *service.Service) (*service.Service, error) {
	return nil, nil
}

func (m *testServiceManager) DeleteService(_ context.Context, _, _, _ string) error {
	return nil
}

func (m *testServiceManager) DeleteAccountCluster(_ context.Context, _, _, _ string) error {
	return nil
}

func (m *testServiceManager) SetCertificateIssuedAt(_ context.Context, _, _ string, _ time.Time) error {
	return nil
}

func (m *testServiceManager) SetStatus(_ context.Context, _, _ string, _ service.Status) error {
	return nil
}

func (m *testServiceManager) ReloadAllServicesForAccount(_ context.Context, _ string) error {
	return nil
}

func (m *testServiceManager) ReloadService(_ context.Context, _, _ string) error {
	return nil
}

func (m *testServiceManager) GetGlobalServices(ctx context.Context) ([]*service.Service, error) {
	return m.store.GetServices(ctx, store.LockingStrengthNone)
}

func (m *testServiceManager) GetServiceByID(ctx context.Context, accountID, proxyID string) (*service.Service, error) {
	return m.store.GetServiceByID(ctx, store.LockingStrengthNone, accountID, proxyID)
}

func (m *testServiceManager) GetAccountServices(ctx context.Context, accountID string) ([]*service.Service, error) {
	return m.store.GetAccountServices(ctx, store.LockingStrengthNone, accountID)
}

func (m *testServiceManager) GetServiceIDByTargetID(_ context.Context, _, _ string) (string, error) {
	return "", nil
}

func (m *testServiceManager) CreateServiceFromPeer(_ context.Context, _, _ string, _ *service.ExposeServiceRequest) (*service.ExposeServiceResponse, error) {
	return nil, nil
}

func (m *testServiceManager) RenewServiceFromPeer(_ context.Context, _, _, _ string) error {
	return nil
}

func (m *testServiceManager) StopServiceFromPeer(_ context.Context, _, _, _ string) error {
	return nil
}

func (m *testServiceManager) StartExposeReaper(_ context.Context) {}

func (m *testServiceManager) GetServiceByDomain(ctx context.Context, domain string) (*service.Service, error) {
	return m.store.GetServiceByDomain(ctx, domain)
}

func (m *testServiceManager) GetClusters(_ context.Context, _, _ string) ([]nbproxy.Cluster, error) {
	return nil, nil
}

func createTestState(t *testing.T, ps *nbgrpc.ProxyServiceServer, redirectURL string) string {
	t.Helper()

	resp, err := ps.GetOIDCURL(context.Background(), &proto.GetOIDCURLRequest{
		RedirectUrl: redirectURL,
		AccountId:   "testAccountId",
	})
	require.NoError(t, err)

	parsedURL, err := url.Parse(resp.Url)
	require.NoError(t, err)

	return parsedURL.Query().Get("state")
}

func TestAuthCallback_UserAllowedToLogin(t *testing.T) {
	tests := []struct {
		name        string
		manager     nbproxy.Manager
		wantParam   string
		absentParam string
	}{
		{name: "legacy proxy", manager: testSessionCodeManager{}, wantParam: "session_token", absentParam: "nb_session_code"},
		{name: "compatible proxy", manager: testSessionCodeManager{supported: true}, wantParam: "nb_session_code", absentParam: "session_token"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setup := setupAuthCallbackTestWithProxyManager(t, tt.manager)
			defer setup.cleanup()

			setup.oidcServer.tokenSubject = "allowedUserId"
			state := createTestState(t, setup.proxyService, "https://test-proxy.example.com/dashboard")
			req := httptest.NewRequest(http.MethodGet, "/reverse-proxy/callback?code=test-auth-code&state="+url.QueryEscape(state), nil)
			rec := httptest.NewRecorder()
			setup.router.ServeHTTP(rec, req)
			require.Equal(t, http.StatusFound, rec.Code)

			location, err := url.Parse(rec.Header().Get("Location"))
			require.NoError(t, err)
			require.Equal(t, "test-proxy.example.com", location.Host)
			require.NotEmpty(t, location.Query().Get(tt.wantParam))
			require.Empty(t, location.Query().Get(tt.absentParam))
			require.Empty(t, location.Query().Get("error"))

			if tt.wantParam == "nb_session_code" {
				code := location.Query().Get("nb_session_code")
				response, err := setup.proxyService.ValidateSession(context.Background(), &proto.ValidateSessionRequest{
					Domain:      location.Hostname(),
					SessionCode: code,
				})
				require.NoError(t, err)
				require.True(t, response.GetValid())
				require.NotEmpty(t, response.GetSessionToken())
				require.NotEqual(t, code, response.GetSessionToken())

				replayed, err := setup.proxyService.ValidateSession(context.Background(), &proto.ValidateSessionRequest{
					Domain:      location.Hostname(),
					SessionCode: code,
				})
				require.NoError(t, err)
				require.False(t, replayed.GetValid())
				require.Empty(t, replayed.GetSessionToken())
			}
		})
	}
}

// TestAuthCallback_UserDeniedByAccountStatus asserts that a user whose account
// is pending approval or blocked never receives a session token from the OIDC
// callback, and that the redirect carries a description the proxy can render.
// TestAuthCallback_RecordsUserLogin drives the real OIDC callback and asserts
// the login lands on the user row. That timestamp is what activity accounting
// reads, and it is the only signal that can ever count someone who reaches
// proxy-protected services from a browser and never opens the dashboard.
func TestAuthCallback_RecordsUserLogin(t *testing.T) {
	setup := setupAuthCallbackTest(t)
	defer setup.cleanup()

	ctx := context.Background()

	before, err := setup.store.GetUserByUserID(ctx, store.LockingStrengthNone, "allowedUserId")
	require.NoError(t, err)
	require.Nil(t, before.LastLogin, "fixture user starts with no login on record")

	setup.oidcServer.tokenSubject = "allowedUserId"
	state := createTestState(t, setup.proxyService, "https://test-proxy.example.com/dashboard")

	req := httptest.NewRequest(http.MethodGet, "/reverse-proxy/callback?code=test-auth-code&state="+url.QueryEscape(state), nil)
	rec := httptest.NewRecorder()
	setup.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusFound, rec.Code)

	after, err := setup.store.GetUserByUserID(ctx, store.LockingStrengthNone, "allowedUserId")
	require.NoError(t, err)
	require.NotNil(t, after.LastLogin, "a completed proxy SSO login must be recorded on the user")
	require.WithinDuration(t, time.Now().UTC(), after.LastLogin.UTC(), time.Minute, "login should be stamped at sign-in time")
}

// TestAuthCallback_DeniedUserLoginNotRecorded keeps the write on the granted
// path: a refused sign-in is not a login.
func TestAuthCallback_DeniedUserLoginNotRecorded(t *testing.T) {
	setup := setupAuthCallbackTest(t)
	defer setup.cleanup()

	ctx := context.Background()

	setup.oidcServer.tokenSubject = "blockedUserId"
	state := createTestState(t, setup.proxyService, "https://test-proxy.example.com/dashboard")

	req := httptest.NewRequest(http.MethodGet, "/reverse-proxy/callback?code=test-auth-code&state="+url.QueryEscape(state), nil)
	rec := httptest.NewRecorder()
	setup.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusFound, rec.Code)

	after, err := setup.store.GetUserByUserID(ctx, store.LockingStrengthNone, "blockedUserId")
	require.NoError(t, err)
	require.Nil(t, after.LastLogin, "a denied user must not be recorded as having logged in")
}

func TestAuthCallback_UserDeniedByAccountStatus(t *testing.T) {
	tests := []struct {
		name            string
		subject         string
		expectErrorDesc string
	}{
		{
			name:            "pending approval",
			subject:         "pendingUserId",
			expectErrorDesc: "Your account is pending approval by an administrator",
		},
		{
			name:            "blocked",
			subject:         "blockedUserId",
			expectErrorDesc: "Your account is blocked",
		},
		{
			name:            "unknown to management",
			subject:         "userMissingFromStoreId",
			expectErrorDesc: "Service configuration error",
		},
		{
			// The account topology stays out of the browser-visible message.
			name:            "belongs to another account",
			subject:         "otherAccountUserId",
			expectErrorDesc: "Service configuration error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setup := setupAuthCallbackTest(t)
			defer setup.cleanup()

			setup.oidcServer.tokenSubject = tt.subject

			state := createTestState(t, setup.proxyService, "https://test-proxy.example.com/dashboard")

			req := httptest.NewRequest(http.MethodGet, "/reverse-proxy/callback?code=test-auth-code&state="+url.QueryEscape(state), nil)
			rec := httptest.NewRecorder()

			setup.router.ServeHTTP(rec, req)

			require.Equal(t, http.StatusFound, rec.Code)

			parsedLocation, err := url.Parse(rec.Header().Get("Location"))
			require.NoError(t, err)

			require.Empty(t, parsedLocation.Query().Get("session_token"), "Denied user must not receive a session token")
			require.Equal(t, "access_denied", parsedLocation.Query().Get("error"))
			require.Equal(t, tt.expectErrorDesc, parsedLocation.Query().Get("error_description"))
		})
	}
}

func TestAuthCallback_ProxyNotFound(t *testing.T) {
	setup := setupAuthCallbackTest(t)
	defer setup.cleanup()

	setup.oidcServer.tokenSubject = "allowedUserId"

	state := createTestState(t, setup.proxyService, "https://test-proxy.example.com/")

	require.NoError(t, setup.store.DeleteService(context.Background(), "testAccountId", "testProxyId"))

	req := httptest.NewRequest(http.MethodGet, "/reverse-proxy/callback?code=test-auth-code&state="+url.QueryEscape(state), nil)
	rec := httptest.NewRecorder()

	setup.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusFound, rec.Code)

	location := rec.Header().Get("Location")
	parsedLocation, err := url.Parse(location)
	require.NoError(t, err)

	require.Equal(t, "access_denied", parsedLocation.Query().Get("error"))
}

func TestAuthCallback_InvalidToken(t *testing.T) {
	setup := setupAuthCallbackTest(t)
	defer setup.cleanup()

	setup.oidcServer.failExchange = true

	state := createTestState(t, setup.proxyService, "https://test-proxy.example.com/")

	req := httptest.NewRequest(http.MethodGet, "/reverse-proxy/callback?code=invalid-code&state="+url.QueryEscape(state), nil)
	rec := httptest.NewRecorder()

	setup.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusInternalServerError, rec.Code)
	require.Contains(t, rec.Body.String(), "Failed to exchange code")
}

func TestAuthCallback_ExpiredToken(t *testing.T) {
	setup := setupAuthCallbackTest(t)
	defer setup.cleanup()

	setup.oidcServer.tokenSubject = "allowedUserId"
	setup.oidcServer.tokenExpiry = -time.Hour

	state := createTestState(t, setup.proxyService, "https://test-proxy.example.com/")

	req := httptest.NewRequest(http.MethodGet, "/reverse-proxy/callback?code=test-auth-code&state="+url.QueryEscape(state), nil)
	rec := httptest.NewRecorder()

	setup.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Contains(t, rec.Body.String(), "Failed to validate token")
}

func TestAuthCallback_InvalidState(t *testing.T) {
	setup := setupAuthCallbackTest(t)
	defer setup.cleanup()

	req := httptest.NewRequest(http.MethodGet, "/reverse-proxy/callback?code=test-auth-code&state=invalid-state", nil)
	rec := httptest.NewRecorder()

	setup.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), "Invalid state")
}

func TestAuthCallback_MissingState(t *testing.T) {
	setup := setupAuthCallbackTest(t)
	defer setup.cleanup()

	req := httptest.NewRequest(http.MethodGet, "/reverse-proxy/callback?code=test-auth-code", nil)
	rec := httptest.NewRecorder()

	setup.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestAuthCallback_JWTGroups asserts that the callback applies the account's JWT
// group settings to the ID token, like the HTTP API and the peer login do.
func TestAuthCallback_JWTGroups(t *testing.T) {
	tests := []struct {
		name            string
		allowGroups     []string
		tokenGroups     []string
		syncErr         error
		allowed         bool
		expectErrorDesc string
	}{
		{
			name:        "group in the allow list",
			allowGroups: []string{"netbird-users"},
			tokenGroups: []string{"netbird-users", "finance"},
			allowed:     true,
		},
		{
			name:            "no group in the allow list",
			allowGroups:     []string{"netbird-users"},
			tokenGroups:     []string{"former-contractors"},
			expectErrorDesc: "You are not authorized to access this service",
		},
		{
			name:            "no groups claim with an allow list",
			allowGroups:     []string{"netbird-users"},
			expectErrorDesc: "You are not authorized to access this service",
		},
		{
			name:        "no allow list",
			tokenGroups: []string{"finance"},
			allowed:     true,
		},
		{
			name:            "group sync fails",
			tokenGroups:     []string{"finance"},
			syncErr:         errors.New("sync failed"),
			expectErrorDesc: "Service configuration error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setup := setupAuthCallbackTest(t)
			defer setup.cleanup()

			require.NoError(t, setup.store.SaveAccountSettings(context.Background(), "testAccountId", &types.Settings{
				JWTGroupsEnabled:   true,
				JWTGroupsClaimName: "groups",
				JWTAllowGroups:     tt.allowGroups,
				Extra:              &types.ExtraSettings{},
			}))

			setup.accountMgr.syncErr = tt.syncErr
			setup.oidcServer.tokenSubject = "allowedUserId"
			setup.oidcServer.tokenGroups = tt.tokenGroups

			state := createTestState(t, setup.proxyService, "https://test-proxy.example.com/dashboard")

			req := httptest.NewRequest(http.MethodGet, "/reverse-proxy/callback?code=test-auth-code&state="+url.QueryEscape(state), nil)
			rec := httptest.NewRecorder()

			setup.router.ServeHTTP(rec, req)

			require.Equal(t, http.StatusFound, rec.Code)

			parsedLocation, err := url.Parse(rec.Header().Get("Location"))
			require.NoError(t, err)

			if !tt.allowed {
				require.Empty(t, parsedLocation.Query().Get("session_token"), "Denied user must not receive a session token")
				require.Equal(t, "access_denied", parsedLocation.Query().Get("error"))
				require.Equal(t, tt.expectErrorDesc, parsedLocation.Query().Get("error_description"))
				return
			}

			require.Empty(t, parsedLocation.Query().Get("error"))
			require.NotEmpty(t, parsedLocation.Query().Get("session_token"))
			require.Equal(t, []nbauth.UserAuth{{UserId: "allowedUserId", AccountId: "testAccountId", Groups: tt.tokenGroups}}, setup.accountMgr.synced,
				"the groups of the ID token must be synced before the service's group gate runs")
		})
	}
}
