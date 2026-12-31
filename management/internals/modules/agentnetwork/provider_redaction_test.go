package agentnetwork

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/agentnetwork/types"
	"github.com/netbirdio/netbird/management/server/store"
	nbtypes "github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/status"
)

// The self-scope tests drive the caller-scoped provider reads over the real
// store: the caller gets the providers their own policies authorize — the
// same selection the self-service setup answer derives from — while the
// account-wide reads keep every provider with full config.

// newSelfScopeStore seeds the account and its users only, so each test
// declares exactly the providers and policies it asserts on, so tests never
// overwrite each other's rows.
func newSelfScopeStore(t *testing.T) (*managerImpl, store.Store) {
	t.Helper()
	mgr, s := newAgentConfigTestMgr(t)
	ctx := context.Background()

	require.NoError(t, s.SaveAccount(ctx, &nbtypes.Account{Id: testAccountID}))
	require.NoError(t, s.SaveUser(ctx, &nbtypes.User{
		Id: "user-a", AccountID: testAccountID, Role: nbtypes.UserRoleUser, AutoGroups: []string{"grp-eng"},
	}))
	require.NoError(t, s.SaveUser(ctx, &nbtypes.User{
		Id: "user-out", AccountID: testAccountID, Role: nbtypes.UserRoleUser,
	}))
	return mgr, s
}

func newSelfScopeProvidersFixture(t *testing.T) (*managerImpl, store.Store) {
	t.Helper()
	mgr, s := newSelfScopeStore(t)
	ctx := context.Background()

	granted := newSynthTestProvider()
	granted.ID = "prov-granted"
	granted.Name = "Granted"
	require.NoError(t, s.SaveAgentNetworkProvider(ctx, granted))

	other := newSynthTestProvider()
	other.ID = "prov-other"
	other.Name = "Other"
	other.CreatedAt = granted.CreatedAt.Add(time.Hour)
	require.NoError(t, s.SaveAgentNetworkProvider(ctx, other))

	disabled := newSynthTestProvider()
	disabled.ID = "prov-disabled"
	disabled.Name = "Disabled"
	disabled.Enabled = false
	require.NoError(t, s.SaveAgentNetworkProvider(ctx, disabled))

	// user-a's group authorizes the granted and the disabled provider; the
	// disabled one must still not surface (the proxy never routes it).
	policy := newSynthTestPolicy(granted.ID, "grp-eng", "")
	policy.DestinationProviderIDs = []string{granted.ID, disabled.ID}
	require.NoError(t, s.SaveAgentNetworkPolicy(ctx, policy))

	return mgr, s
}

func TestGetCallerProviders_ScopedToCallerPolicies(t *testing.T) {
	ctx := context.Background()
	mgr, _ := newSelfScopeProvidersFixture(t)

	scoped, err := mgr.GetCallerProviders(ctx, testAccountID, "user-a")
	require.NoError(t, err)
	require.Len(t, scoped, 1)
	assert.Equal(t, "prov-granted", scoped[0].ID)
	assert.Empty(t, scoped[0].UpstreamURL, "the caller-scoped list is the redacted display surface")
	assert.NotEmpty(t, scoped[0].Models, "model list backs the dashboard filters")

	empty, err := mgr.GetCallerProviders(ctx, testAccountID, "user-out")
	require.NoError(t, err)
	assert.Empty(t, empty, "a caller outside every policy gets an empty list, not an error")

	all, err := mgr.GetAllProviders(ctx, testAccountID, "admin")
	require.NoError(t, err)
	assert.Len(t, all, 3, "the account-wide list keeps every provider, disabled ones included")
	for _, p := range all {
		if p.ID == "prov-granted" {
			assert.NotEmpty(t, p.UpstreamURL, "the account-wide list carries the connection config")
		}
	}
}

func TestGetCallerProvider_ScopedToCallerPolicies(t *testing.T) {
	ctx := context.Background()
	mgr, _ := newSelfScopeProvidersFixture(t)

	p, err := mgr.GetCallerProvider(ctx, testAccountID, "user-a", "prov-granted")
	require.NoError(t, err)
	assert.Equal(t, "prov-granted", p.ID)
	assert.Empty(t, p.UpstreamURL)

	assertNotFound := func(id string) {
		t.Helper()
		_, err := mgr.GetCallerProvider(ctx, testAccountID, "user-a", id)
		require.Error(t, err)
		var sErr *status.Error
		require.ErrorAs(t, err, &sErr)
		assert.Equal(t, status.NotFound, sErr.Type(),
			"out-of-scope and nonexistent providers must be indistinguishable")
	}
	assertNotFound("prov-other")
	assertNotFound("prov-disabled")
	assertNotFound("prov-does-not-exist")
}

func TestGetCallerProviders_ModelsFollowGuardrails(t *testing.T) {
	ctx := context.Background()
	mgr, s := newSelfScopeStore(t)

	// A provider declaring two models, restricted by an allowlist admitting
	// one declared model plus one the operator never declared (unreachable —
	// the router only claims declared models, so it must not surface).
	granted := newSynthTestProvider()
	granted.ID = "prov-models"
	granted.Name = "Granted"
	granted.Models = []types.ProviderModel{
		{ID: "gpt-5.4", InputPer1k: 0.004, OutputPer1k: 0.02},
		{ID: "gpt-4o", InputPer1k: 0.0025, OutputPer1k: 0.01},
	}
	require.NoError(t, s.SaveAgentNetworkProvider(ctx, granted))
	require.NoError(t, s.SaveAgentNetworkGuardrail(ctx, newSetupTestGuardrail("guard-models", "gpt-5.4", "gpt-undeclared")))
	policy := newSynthTestPolicy(granted.ID, "grp-eng", "guard-models")
	policy.ID = "pol-guard-models"
	require.NoError(t, s.SaveAgentNetworkPolicy(ctx, policy))

	scoped, err := mgr.GetCallerProviders(ctx, testAccountID, "user-a")
	require.NoError(t, err)
	require.Len(t, scoped, 1)
	require.Len(t, scoped[0].Models, 1,
		"the self-scoped model list is the effective set: allowlist ∩ declared")
	assert.Equal(t, "gpt-5.4", scoped[0].Models[0].ID)
	assert.Equal(t, 0.004, scoped[0].Models[0].InputPer1k, "declared entry survives, prices included")

	all, err := mgr.GetAllProviders(ctx, testAccountID, "admin")
	require.NoError(t, err)
	for _, p := range all {
		if p.ID == granted.ID {
			assert.Len(t, p.Models, 2,
				"the account-wide list keeps the full declared list — its usage view spans everyone's requests")
		}
	}
}

func TestGetCallerProviders_AllowlistWithoutDeclaredModels(t *testing.T) {
	ctx := context.Background()
	mgr, s := newSelfScopeStore(t)

	// No operator declaration: the router claims every model, so the
	// allowlist union is the effective set and comes back as bare entries.
	granted := newSynthTestProvider()
	granted.ID = "prov-bare"
	granted.Name = "Granted"
	granted.Models = nil
	require.NoError(t, s.SaveAgentNetworkProvider(ctx, granted))
	require.NoError(t, s.SaveAgentNetworkGuardrail(ctx, newSetupTestGuardrail("guard-bare", "gpt-5.4")))
	policy := newSynthTestPolicy(granted.ID, "grp-eng", "guard-bare")
	policy.ID = "pol-guard-bare"
	require.NoError(t, s.SaveAgentNetworkPolicy(ctx, policy))

	scoped, err := mgr.GetCallerProviders(ctx, testAccountID, "user-a")
	require.NoError(t, err)
	require.Len(t, scoped, 1)
	require.Len(t, scoped[0].Models, 1)
	assert.Equal(t, "gpt-5.4", scoped[0].Models[0].ID)
}

func TestGetCallerProviders_UnrestrictedFallsBackToCatalogModels(t *testing.T) {
	ctx := context.Background()
	mgr, s := newSelfScopeStore(t)

	// Unrestricted policy on a provider without an operator declaration:
	// the setup answer advertises the catalog models, and the scoped
	// provider list must match so the model filter is never emptier than
	// the setup page.
	granted := newSynthTestProvider()
	granted.ID = "prov-catalog"
	granted.Name = "Granted"
	granted.Models = nil
	require.NoError(t, s.SaveAgentNetworkProvider(ctx, granted))
	policy := newSynthTestPolicy(granted.ID, "grp-eng", "")
	policy.ID = "pol-catalog"
	require.NoError(t, s.SaveAgentNetworkPolicy(ctx, policy))

	scoped, err := mgr.GetCallerProviders(ctx, testAccountID, "user-a")
	require.NoError(t, err)
	require.Len(t, scoped, 1)
	require.NotEmpty(t, scoped[0].Models, "catalog models back the filter when the operator declared none")
	ids := make([]string, 0, len(scoped[0].Models))
	for _, m := range scoped[0].Models {
		ids = append(ids, m.ID)
	}
	assert.Equal(t, declaredModelIDs(granted), ids, "the scoped list mirrors the setup answer's declared/catalog set")
}
