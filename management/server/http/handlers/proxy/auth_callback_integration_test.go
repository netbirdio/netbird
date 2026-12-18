//go:build integration

package proxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/idp/dex"

	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/accesslogs"
	activitymanager "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/activity/manager"
	nbproxy "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/proxy"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	"github.com/netbirdio/netbird/management/server/idp"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/management/server/users"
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
	tokenExpiry  time.Duration
	failExchange bool
	// audience is the client ID the issued ID token is for.
	audience string
	// tokenRequests records the client credentials of every code exchange.
	tokenRequests []tokenRequest
}

type tokenRequest struct {
	clientID     string
	clientSecret string
	redirectURI  string
}

func newFakeOIDCServer() *fakeOIDCServer {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	f := &fakeOIDCServer{
		signingKey:  priv,
		publicKey:   pub,
		keyID:       "test-key-1",
		tokenExpiry: time.Hour,
		audience:    "test-client-id",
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

	req := tokenRequest{clientID: r.PostForm.Get("client_id"), clientSecret: r.PostForm.Get("client_secret"), redirectURI: r.PostForm.Get("redirect_uri")}
	if user, pass, ok := r.BasicAuth(); ok {
		req.clientID, _ = url.QueryUnescape(user)
		req.clientSecret, _ = url.QueryUnescape(pass)
	}
	f.tokenRequests = append(f.tokenRequests, req)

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
		"aud": f.audience,
		"exp": now.Add(f.tokenExpiry).Unix(),
		"iat": now.Unix(),
		"nbf": now.Unix(),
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
	return setupAuthCallbackTestWithIdP(t, proxyManager, nil)
}

func setupAuthCallbackTestWithIdP(t *testing.T, proxyManager nbproxy.Manager, idpManager idp.Manager) *testSetup {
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
		idpManager,
		proxyManager,
		nil,
	)

	proxyService.SetServiceManager(&testServiceManager{store: testStore})
	proxyService.SetActivityManager(activitymanager.NewManager(testStore))

	handler := NewAuthCallbackHandler(proxyService, nil)

	router := mux.NewRouter()
	handler.RegisterEndpoints(router)

	return &testSetup{
		store:        testStore,
		oidcServer:   oidcServer,
		proxyService: proxyService,
		handler:      handler,
		router:       router,
		cleanup: func() {
			cleanup()
			oidcServer.Close()
		},
	}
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

// connectorIdP stands in for the embedded IdP: an idp.Manager that lists its
// upstream connectors.
type connectorIdP struct {
	idp.Manager
	connectors []*dex.ConnectorConfig
}

func (c *connectorIdP) ListConnectors(context.Context) ([]*dex.ConnectorConfig, error) {
	return c.connectors, nil
}

func (c *connectorIdP) GetUserDataByID(_ context.Context, userID string, _ idp.AppMetadata) (*idp.UserData, error) {
	return &idp.UserData{ID: userID, Email: "user@example.com"}, nil
}

// TestAuthCallback_PerServiceOIDCClient drives a login for a service that has
// its own OIDC client at an upstream IdP that is also an embedded IdP
// connector. The login must go straight to that IdP with the service's client,
// return to the management callback, exchange the code with the service's
// credentials, and resolve to the NetBird user the embedded IdP created for the
// same upstream identity.
func TestAuthCallback_PerServiceOIDCClient(t *testing.T) {
	upstream := newFakeOIDCServer()
	defer upstream.Close()
	upstream.audience = "app-client"
	upstream.tokenSubject = "upstream-user"

	const connectorID = "pocketid-test"
	setup := setupAuthCallbackTestWithIdP(t, testSessionCodeManager{}, &connectorIdP{connectors: []*dex.ConnectorConfig{
		{ID: connectorID, Type: "pocketid", Issuer: upstream.issuer},
	}})
	defer setup.cleanup()

	ctx := context.Background()
	netbirdUserID := dex.EncodeDexUserID("upstream-user", connectorID)
	require.NoError(t, setup.store.SaveUser(ctx, &types.User{
		Id:         netbirdUserID,
		AccountID:  "testAccountId",
		Role:       types.UserRoleUser,
		AutoGroups: []string{"allowedGroupId"},
		CreatedAt:  time.Now(),
		Issued:     "api",
	}))

	svc, err := setup.store.GetServiceByID(ctx, store.LockingStrengthNone, "testAccountId", "testProxyId")
	require.NoError(t, err)
	svc.Auth.BearerAuth.OIDCClient = &service.OIDCClientConfig{
		Issuer:       upstream.issuer,
		ClientID:     "app-client",
		ClientSecret: "app-secret",
	}
	require.NoError(t, setup.store.UpdateService(ctx, svc))

	resp, err := setup.proxyService.GetOIDCURL(ctx, &proto.GetOIDCURLRequest{
		RedirectUrl: "https://test-proxy.example.com/dashboard",
		AccountId:   "testAccountId",
	})
	require.NoError(t, err)
	authURL, err := url.Parse(resp.Url)
	require.NoError(t, err)
	assert.Equal(t, upstream.issuer+"/auth", authURL.Scheme+"://"+authURL.Host+authURL.Path, "the login should go straight to the service's IdP")
	assert.Equal(t, "app-client", authURL.Query().Get("client_id"), "the authorize request should carry the service's client")
	assert.Equal(t, "https://management.example.com/reverse-proxy/callback", authURL.Query().Get("redirect_uri"), "every service returns to the management callback")
	state := authURL.Query().Get("state")

	req := httptest.NewRequest(http.MethodGet, "/reverse-proxy/callback?code=test-auth-code&state="+url.QueryEscape(state), nil)
	rec := httptest.NewRecorder()
	setup.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusFound, rec.Code)

	location, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "test-proxy.example.com", location.Host)
	assert.Empty(t, location.Query().Get("error"), "the mapped user should be granted access")
	assert.NotEmpty(t, location.Query().Get("session_token"))

	require.Len(t, upstream.tokenRequests, 1, "the code should be exchanged at the service's IdP")
	assert.Equal(t, tokenRequest{clientID: "app-client", clientSecret: "app-secret", redirectURI: "https://management.example.com/reverse-proxy/callback"}, upstream.tokenRequests[0])
	assert.Empty(t, setup.oidcServer.tokenRequests, "the management IdP must not see the exchange")

	user, err := setup.store.GetUserByUserID(ctx, store.LockingStrengthNone, netbirdUserID)
	require.NoError(t, err)
	assert.NotNil(t, user.LastLogin, "the login should resolve to the embedded IdP's user for the upstream identity")
}

// TestAuthCallback_PerServiceOIDCClientUnknownIssuer refuses a per-service
// client whose issuer is not a known identity source, before any redirect.
func TestAuthCallback_PerServiceOIDCClientUnknownIssuer(t *testing.T) {
	setup := setupAuthCallbackTestWithIdP(t, testSessionCodeManager{}, &connectorIdP{})
	defer setup.cleanup()

	ctx := context.Background()
	svc, err := setup.store.GetServiceByID(ctx, store.LockingStrengthNone, "testAccountId", "testProxyId")
	require.NoError(t, err)
	svc.Auth.BearerAuth.OIDCClient = &service.OIDCClientConfig{Issuer: "https://unknown.example.org", ClientID: "app-client"}
	require.NoError(t, setup.store.UpdateService(ctx, svc))

	_, err = setup.proxyService.GetOIDCURL(ctx, &proto.GetOIDCURLRequest{
		RedirectUrl: "https://test-proxy.example.com/dashboard",
		AccountId:   "testAccountId",
	})
	require.Error(t, err, "an issuer that is not a connector must not start a login")
}

// TestAuthCallback_PerServiceOIDCClientSameIssuer uses a service client at the
// management issuer: the user ID is the subject as-is.
func TestAuthCallback_PerServiceOIDCClientSameIssuer(t *testing.T) {
	setup := setupAuthCallbackTest(t)
	defer setup.cleanup()

	ctx := context.Background()
	svc, err := setup.store.GetServiceByID(ctx, store.LockingStrengthNone, "testAccountId", "testProxyId")
	require.NoError(t, err)
	svc.Auth.BearerAuth.OIDCClient = &service.OIDCClientConfig{ClientID: "app-client"}
	require.NoError(t, setup.store.UpdateService(ctx, svc))

	setup.oidcServer.audience = "app-client"
	setup.oidcServer.tokenSubject = "allowedUserId"
	state := createTestState(t, setup.proxyService, "https://test-proxy.example.com/dashboard")

	req := httptest.NewRequest(http.MethodGet, "/reverse-proxy/callback?code=test-auth-code&state="+url.QueryEscape(state), nil)
	rec := httptest.NewRecorder()
	setup.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusFound, rec.Code)

	location, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	assert.Empty(t, location.Query().Get("error"))
	assert.NotEmpty(t, location.Query().Get("session_token"))
	require.Len(t, setup.oidcServer.tokenRequests, 1)
	assert.Equal(t, "app-client", setup.oidcServer.tokenRequests[0].clientID, "the exchange should use the service's client")
}
