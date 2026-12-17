package handlers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/netbirdio/netbird/management/internals/modules/agentnetwork"
	agentNetworkTypes "github.com/netbirdio/netbird/management/internals/modules/agentnetwork/types"
	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/modules"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/operations"
	rpproxy "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/proxy"
	"github.com/netbirdio/netbird/management/server/account"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/store"
	nbtypes "github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

const (
	testAccountID = "acc-1"
	testUserID    = "user-bob"
	// testClusterAddress is the shared proxy cluster the settings tests pin
	// their gateway to; the fixture seeds a connected private-capable proxy for it.
	testClusterAddress = "eu.proxy.netbird.io"
)

// agentNetworkHandlerFixture builds a real agentnetwork.Manager with
// a sqlite store and a permissions mock, then exposes the HTTP handlers via
// a gorilla router. Tests issue requests through httptest and assert on the
// wire shape — the same path the dashboard exercises.
type agentNetworkHandlerFixture struct {
	store   store.Store
	manager agentnetwork.Manager
	router  *mux.Router
}

// grants answers whether the test caller's role allows operation on module.
type grants func(module modules.Module, operation operations.Operation) bool

func allowAll(modules.Module, operations.Operation) bool { return true }

func denyAll(modules.Module, operations.Operation) bool { return false }

// denyOnly allows everything except operation on module.
func denyOnly(module modules.Module, operation operations.Operation) grants {
	return func(m modules.Module, o operations.Operation) bool {
		return m != module || o != operation
	}
}

// newPermissionsManager returns a permissions manager that answers every check
// with allowed and wraps the endpoints with the real permission check.
func newPermissionsManager(t *testing.T, allowed grants) permissions.Manager {
	t.Helper()
	perms := permissions.NewMockManager(gomock.NewController(t))
	perms.EXPECT().
		ValidateUserPermissions(gomock.Any(), testAccountID, testUserID, gomock.Any(), gomock.Any()).
		DoAndReturn(func(ctx context.Context, _, _ string, module modules.Module, operation operations.Operation) (bool, context.Context, error) {
			return allowed(module, operation), ctx, nil
		}).AnyTimes()
	perms.EXPECT().
		WithPermission(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		DoAndReturn(func(module modules.Module, operation operations.Operation, h func(http.ResponseWriter, *http.Request, *auth.UserAuth), onDenied ...permissions.PermissionDeniedHandler) http.HandlerFunc {
			return permissions.WithPermission(perms, module, operation, h, onDenied...)
		}).AnyTimes()
	return perms
}

func newAgentNetworkHandlerFixture(t *testing.T) *agentNetworkHandlerFixture {
	t.Helper()
	return newAgentNetworkHandlerFixtureWithGrants(t, allowAll)
}

func newAgentNetworkHandlerFixtureWithGrants(t *testing.T, allowed grants) *agentNetworkHandlerFixture {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("sqlite store not properly supported on Windows yet")
	}
	t.Setenv("NETBIRD_STORE_ENGINE", string(nbtypes.SqliteStoreEngine))

	st, cleanUp, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanUp)

	ctrl := gomock.NewController(t)

	// Swallow activity events so the mutation paths (create/update/delete)
	// are exercisable through the HTTP layer.
	accounts := account.NewMockManager(ctrl)
	accounts.EXPECT().
		StoreEvent(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		AnyTimes()
	accounts.EXPECT().
		UpdateAccountPeers(gomock.Any(), gomock.Any(), gomock.Any()).
		AnyTimes()

	manager := agentnetwork.NewManager(st, accounts, nil)

	// The labeled bootstrap validates its proxy_address against the live
	// clusters, so seed the shared cluster these tests pin to as a real,
	// private-capable one — the wire-shape assertions then run through the
	// validated path rather than the "nothing connected yet" carve-out.
	seedSharedPrivateCluster(t, st, testClusterAddress)

	router := mux.NewRouter()
	RegisterEndpoints(manager, newPermissionsManager(t, allowed), router)

	return &agentNetworkHandlerFixture{
		store:   st,
		manager: manager,
		router:  router,
	}
}

func (f *agentNetworkHandlerFixture) do(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{
		UserId:    testUserID,
		AccountId: testAccountID,
	})
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

// seedProvider persists a minimal provider record so policy create
// passes the manager's destination_provider_ids existence check.
func (f *agentNetworkHandlerFixture) seedProvider(t *testing.T, id string) {
	t.Helper()
	require.NoError(t, f.store.SaveAgentNetworkProvider(context.Background(), &agentNetworkTypes.Provider{
		ID:                id,
		AccountID:         testAccountID,
		ProviderID:        "openai_api",
		Name:              "test-" + id,
		UpstreamURL:       "https://api.openai.com",
		APIKey:            "sk-test",
		Enabled:           true,
		SessionPrivateKey: "test-priv-key",
		SessionPublicKey:  "test-pub-key",
	}))
}

// TestPolicyHandler_WindowSecondsRoundTrip ports bash 10 to Go:
// assert that a policy with window_seconds on both Token + Budget
// halves round-trips through GET unchanged AND that legacy
// window_hours / window_days are absent from the JSON response. We
// seed the policy directly via the store rather than POST-ing
// because the create path goes through the manager's
// accountManager.StoreEvent which we don't wire in this fixture; the
// on-wire shape is what matters here, and the POST validation path
// is covered separately by the RejectsSubMinuteWindow test.
func TestPolicyHandler_WindowSecondsRoundTrip(t *testing.T) {
	f := newAgentNetworkHandlerFixture(t)

	policy := &agentNetworkTypes.Policy{
		ID:                     "ainpol_test",
		AccountID:              testAccountID,
		Name:                   "round-trip",
		Enabled:                true,
		SourceGroups:           []string{"grp-engineers"},
		DestinationProviderIDs: []string{"prov-1"},
		Limits: agentNetworkTypes.PolicyLimits{
			TokenLimit:  agentNetworkTypes.PolicyTokenLimit{Enabled: true, GroupCap: 10000, UserCap: 5000, WindowSeconds: 86_400},
			BudgetLimit: agentNetworkTypes.PolicyBudgetLimit{Enabled: true, GroupCapUsd: 10.0, UserCapUsd: 2.5, WindowSeconds: 2_592_000},
		},
	}
	require.NoError(t, f.store.SaveAgentNetworkPolicy(context.Background(), policy))

	rec := f.do(t, http.MethodGet, "/agent-network/policies/"+policy.ID, "")
	require.Equal(t, http.StatusOK, rec.Code, "GET must succeed: %s", rec.Body.String())

	var got api.AgentNetworkPolicy
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	assert.Equal(t, int64(86_400), got.Limits.TokenLimit.WindowSeconds, "token_limit.window_seconds must round-trip")
	assert.Equal(t, int64(2_592_000), got.Limits.BudgetLimit.WindowSeconds, "budget_limit.window_seconds must round-trip")

	// Legacy field names must NOT appear in the response — would
	// signal that the management server is still emitting the old
	// shape and would fool a v1 dashboard into rendering days/hours.
	assert.NotContains(t, rec.Body.String(), "window_hours",
		"legacy window_hours field must be absent from the on-wire response")
	assert.NotContains(t, rec.Body.String(), "window_days",
		"legacy window_days field must be absent from the on-wire response")
}

// TestPolicyHandler_RejectsSubMinuteWindow ports bash 20 to Go: an
// enabled limit with window_seconds < 60 must surface as a 4xx
// because anything finer than per-minute produces an untenable
// volume of consumption rows for a feature whose value comes from
// per-window cap enforcement.
func TestPolicyHandler_RejectsSubMinuteWindow(t *testing.T) {
	f := newAgentNetworkHandlerFixture(t)
	f.seedProvider(t, "prov-1")

	body := `{
        "name": "sub-minute-window",
        "enabled": true,
        "source_groups": ["grp-engineers"],
        "destination_provider_ids": ["prov-1"],
        "guardrail_ids": [],
        "limits": {
            "token_limit": {"enabled": true, "group_cap": 10000, "user_cap": 5000, "window_seconds": 30},
            "budget_limit": {"enabled": false, "group_cap_usd": 0, "user_cap_usd": 0, "window_seconds": 0}
        }
    }`
	rec := f.do(t, http.MethodPost, "/agent-network/policies", body)
	// 422 specifically (InvalidArgument) proves the window-validation path —
	// a route miss would be 404 and an auth failure 403, so a generic 4xx
	// would let those false-pass.
	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code,
		"enabled token_limit with window_seconds<60 must be rejected as a validation error: got %d body=%s", rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "window_seconds",
		"rejection body must name the offending window_seconds field, proving it's the validation path: %s", rec.Body.String())
}

// TestConsumptionHandler_EmptyAccountReturnsArray ports bash 30 to
// Go: GET /agent-network/consumption on a clean account always
// returns a JSON array (possibly empty), never a 404 / 500. The
// dashboard depends on this shape to render its empty state.
func TestConsumptionHandler_EmptyAccountReturnsArray(t *testing.T) {
	f := newAgentNetworkHandlerFixture(t)

	rec := f.do(t, http.MethodGet, "/agent-network/consumption", "")
	require.Equal(t, http.StatusOK, rec.Code)

	var rows []api.AgentNetworkConsumption
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rows),
		"response must always be a JSON array — even when empty: %s", rec.Body.String())
	assert.Empty(t, rows)
}

// TestConsumptionHandler_PopulatedAccountListsRows mirrors the
// /consumption read after a few RecordConsumption calls. Validates
// the wire shape carries every field the dashboard reads (dim_kind,
// dim_id, window_seconds, window_start_utc, tokens, cost_usd) and
// rows are ordered window-newest-first.
func TestConsumptionHandler_PopulatedAccountListsRows(t *testing.T) {
	f := newAgentNetworkHandlerFixture(t)

	require.NoError(t, f.manager.RecordConsumption(
		context.Background(), testAccountID,
		agentNetworkTypes.DimensionGroup, "grp-engineers",
		86_400, 100, 50, 0.0125,
	))
	require.NoError(t, f.manager.RecordConsumption(
		context.Background(), testAccountID,
		agentNetworkTypes.DimensionUser, testUserID,
		86_400, 100, 50, 0.0125,
	))

	rec := f.do(t, http.MethodGet, "/agent-network/consumption", "")
	require.Equal(t, http.StatusOK, rec.Code)

	var rows []api.AgentNetworkConsumption
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rows))
	require.Len(t, rows, 2, "two RecordConsumption calls must yield two rows")

	// Index by dim_kind so we can assert the full wire shape of each row,
	// including the dimension id and the aligned window start the dashboard
	// keys on. Both rows share totals and window.
	byKind := make(map[string]api.AgentNetworkConsumption, len(rows))
	for _, row := range rows {
		assert.Equal(t, int64(100), row.TokensInput)
		assert.Equal(t, int64(50), row.TokensOutput)
		assert.InDelta(t, 0.0125, row.CostUsd, 1e-9)
		assert.Equal(t, int64(86_400), row.WindowSeconds)
		assert.False(t, row.WindowStartUtc.IsZero(), "window_start_utc must be set on every row")
		byKind[string(row.DimensionKind)] = row
	}

	groupRow, ok := byKind["group"]
	require.True(t, ok, "group dimension must surface")
	assert.Equal(t, "grp-engineers", groupRow.DimensionId, "group row must carry the source group id as dimension_id")

	userRow, ok := byKind["user"]
	require.True(t, ok, "user dimension must surface")
	assert.Equal(t, testUserID, userRow.DimensionId, "user row must carry the user id as dimension_id")

	// Both rows fall in the same aligned window (same length, recorded
	// together), so window_start_utc must match across them.
	assert.Equal(t, groupRow.WindowStartUtc, userRow.WindowStartUtc,
		"rows recorded in the same window must share the aligned window_start_utc")
}

// seedSharedPrivateCluster registers a connected, NetBird-operated proxy
// with private capabilities (the `private` capability) so
// clusterAddr is a cluster any account may pin its agent-network gateway to.
func seedSharedPrivateCluster(t *testing.T, st store.Store, clusterAddr string) {
	t.Helper()
	private := true
	now := time.Now().UTC()
	require.NoError(t, st.SaveProxy(context.Background(), &rpproxy.Proxy{
		ID:             "shared-proxy-" + clusterAddr,
		SessionID:      "shared-session",
		ClusterAddress: clusterAddr,
		LastSeen:       now,
		ConnectedAt:    &now,
		Status:         rpproxy.StatusConnected,
		Capabilities:   rpproxy.Capabilities{Private: &private},
	}), "seeding the shared proxy cluster must succeed")
}

// seedCaller persists the test account and the calling user with the given
// auto groups, for routes that resolve the caller's own scope.
func (f *agentNetworkHandlerFixture) seedCaller(t *testing.T, autoGroups ...string) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, f.store.SaveAccount(ctx, &nbtypes.Account{Id: testAccountID}))
	require.NoError(t, f.store.SaveUser(ctx, &nbtypes.User{
		Id: testUserID, AccountID: testAccountID, Role: nbtypes.UserRoleUser, AutoGroups: autoGroups,
	}))
}

// TestRoutes_DeniedRoleGets403 pins every gated route to the module and
// operation of its role check: denying exactly that grant answers 403.
func TestRoutes_DeniedRoleGets403(t *testing.T) {
	cases := []struct {
		method    string
		path      string
		module    modules.Module
		operation operations.Operation
	}{
		{http.MethodPost, "/agent-network/catalog/providers/models", modules.AgentNetworkProviders, operations.Create},
		{http.MethodPost, "/agent-network/providers", modules.AgentNetworkProviders, operations.Create},
		{http.MethodPut, "/agent-network/providers/prov-1", modules.AgentNetworkProviders, operations.Update},
		{http.MethodDelete, "/agent-network/providers/prov-1", modules.AgentNetworkProviders, operations.Delete},
		{http.MethodGet, "/agent-network/policies", modules.AgentNetworkPolicies, operations.Read},
		{http.MethodPost, "/agent-network/policies", modules.AgentNetworkPolicies, operations.Create},
		{http.MethodGet, "/agent-network/policies/pol-1", modules.AgentNetworkPolicies, operations.Read},
		{http.MethodPut, "/agent-network/policies/pol-1", modules.AgentNetworkPolicies, operations.Update},
		{http.MethodDelete, "/agent-network/policies/pol-1", modules.AgentNetworkPolicies, operations.Delete},
		{http.MethodGet, "/agent-network/guardrails", modules.AgentNetworkGuardrails, operations.Read},
		{http.MethodPost, "/agent-network/guardrails", modules.AgentNetworkGuardrails, operations.Create},
		{http.MethodGet, "/agent-network/guardrails/gr-1", modules.AgentNetworkGuardrails, operations.Read},
		{http.MethodPut, "/agent-network/guardrails/gr-1", modules.AgentNetworkGuardrails, operations.Update},
		{http.MethodDelete, "/agent-network/guardrails/gr-1", modules.AgentNetworkGuardrails, operations.Delete},
		{http.MethodGet, "/agent-network/budget-rules", modules.AgentNetworkBudgets, operations.Read},
		{http.MethodPost, "/agent-network/budget-rules", modules.AgentNetworkBudgets, operations.Create},
		{http.MethodGet, "/agent-network/budget-rules/rule-1", modules.AgentNetworkBudgets, operations.Read},
		{http.MethodPut, "/agent-network/budget-rules/rule-1", modules.AgentNetworkBudgets, operations.Update},
		{http.MethodDelete, "/agent-network/budget-rules/rule-1", modules.AgentNetworkBudgets, operations.Delete},
		{http.MethodGet, "/agent-network/settings", modules.AgentNetworkSettings, operations.Read},
		{http.MethodPost, "/agent-network/settings", modules.AgentNetworkSettings, operations.Create},
		{http.MethodPut, "/agent-network/settings", modules.AgentNetworkSettings, operations.Update},
		{http.MethodDelete, "/agent-network/settings", modules.AgentNetworkSettings, operations.Delete},
		{http.MethodGet, "/agent-network/consumption", modules.AgentNetworkUsage, operations.Read},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			f := newAgentNetworkHandlerFixtureWithGrants(t, denyOnly(tc.module, tc.operation))
			rec := f.do(t, tc.method, tc.path, "")
			assert.Equal(t, http.StatusForbidden, rec.Code, "denying %s %s must forbid the route: %s", tc.module, tc.operation, rec.Body.String())
		})
	}
}

// TestRoutes_AuthenticatedOnlyServeAnyRole pins the routes that carry no role
// gate: the static catalog and the caller-scoped agent config.
func TestRoutes_AuthenticatedOnlyServeAnyRole(t *testing.T) {
	f := newAgentNetworkHandlerFixtureWithGrants(t, denyAll)
	f.seedCaller(t)

	rec := f.do(t, http.MethodGet, "/agent-network/catalog/providers", "")
	assert.Equal(t, http.StatusOK, rec.Code, "the catalog must serve any authenticated caller: %s", rec.Body.String())

	rec = f.do(t, http.MethodGet, "/agent-network/agent-config", "")
	assert.Equal(t, http.StatusOK, rec.Code, "the agent config must serve any authenticated caller: %s", rec.Body.String())
}

// seedAccessLogs persists one access log and one usage row for the caller,
// carrying an admin-only error detail, and one of each for another user.
func (f *agentNetworkHandlerFixture) seedAccessLogs(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	for i, userID := range []string{testUserID, "user-other"} {
		require.NoError(t, f.store.CreateAgentNetworkAccessLog(ctx, &agentNetworkTypes.AgentNetworkAccessLog{
			ID:          "log-" + userID,
			AccountID:   testAccountID,
			Timestamp:   now,
			UserID:      userID,
			SessionID:   "sess-" + userID,
			StatusCode:  403,
			ErrorSource: "policy",
			ErrorDetail: "group token cap exhausted",
		}, nil))
		require.NoError(t, f.store.CreateAgentNetworkUsage(ctx, &agentNetworkTypes.AgentNetworkUsage{
			ID:          "usage-" + userID,
			AccountID:   testAccountID,
			Timestamp:   now,
			UserID:      userID,
			InputTokens: int64(100 * (i + 1)),
		}, nil))
	}
}

// TestAccessLogs_DeniedRoleGetsOwnRows pins the logs fallback: a caller
// without the account-wide logs grant gets only their own rows, without the
// admin-only error detail, even when filtering for another user; the grant
// keeps the account-wide view with the detail.
func TestAccessLogs_DeniedRoleGetsOwnRows(t *testing.T) {
	f := newAgentNetworkHandlerFixtureWithGrants(t, denyOnly(modules.AgentNetworkLogs, operations.Read))
	f.seedAccessLogs(t)

	rec := f.do(t, http.MethodGet, "/agent-network/access-logs?user_id=user-other", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var logs api.AgentNetworkAccessLogsResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &logs))
	require.Len(t, logs.Data, 1, "only the caller's own row")
	require.NotNil(t, logs.Data[0].UserId)
	assert.Equal(t, testUserID, *logs.Data[0].UserId)
	assert.Nil(t, logs.Data[0].ErrorDetail, "the own-scoped view must not carry the admin-only detail")

	rec = f.do(t, http.MethodGet, "/agent-network/access-log-sessions?user_id=user-other", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var sessions api.AgentNetworkAccessLogSessionsResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &sessions))
	require.Len(t, sessions.Data, 1, "only the caller's own session")
	require.Len(t, sessions.Data[0].Entries, 1)
	require.NotNil(t, sessions.Data[0].Entries[0].UserId)
	assert.Equal(t, testUserID, *sessions.Data[0].Entries[0].UserId)
	assert.Nil(t, sessions.Data[0].Entries[0].ErrorDetail, "the own-scoped session view must not carry the admin-only detail")

	granted := newAgentNetworkHandlerFixture(t)
	granted.seedAccessLogs(t)
	rec = granted.do(t, http.MethodGet, "/agent-network/access-logs", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &logs))
	require.Len(t, logs.Data, 2, "the grant keeps every user's rows")
	for _, row := range logs.Data {
		assert.NotNil(t, row.ErrorDetail, "the grant keeps the detail")
	}
}

// TestUsageOverview_DeniedRoleGetsOwnUsage pins the usage fallback: a caller
// without the account-wide usage grant gets their own usage aggregated, even
// when filtering for another user; the grant keeps the account-wide total.
func TestUsageOverview_DeniedRoleGetsOwnUsage(t *testing.T) {
	f := newAgentNetworkHandlerFixtureWithGrants(t, denyOnly(modules.AgentNetworkUsage, operations.Read))
	f.seedAccessLogs(t)

	rec := f.do(t, http.MethodGet, "/agent-network/usage/overview?user_id=user-other", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var buckets []api.AgentNetworkUsageBucket
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &buckets))
	require.Len(t, buckets, 1)
	assert.Equal(t, int64(100), buckets[0].InputTokens, "only the caller's own usage counts")

	granted := newAgentNetworkHandlerFixture(t)
	granted.seedAccessLogs(t)
	rec = granted.do(t, http.MethodGet, "/agent-network/usage/overview", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &buckets))
	require.Len(t, buckets, 1)
	assert.Equal(t, int64(300), buckets[0].InputTokens, "the grant keeps the account-wide usage")
}
