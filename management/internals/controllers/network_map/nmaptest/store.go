package nmaptest

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map/controller"
	networkmapdb "github.com/netbirdio/netbird/management/internals/network_map_db"
	networkmapdbfactory "github.com/netbirdio/netbird/management/internals/network_map_db/factory"
	"github.com/netbirdio/netbird/management/server/integrations/integrated_validator/validator"
	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/networkmap"
)

const storeDNSDomain = "netbird.selfhosted"

// StoreNetworkMap saves a copy of account to a fresh test store of the engine
// NETBIRD_STORE_ENGINE selects, reads it back through the network-map store
// and returns peerID's network map as the controller computes it for a sync.
// Every peer is validated. Like applyFixtureDefaults, the copy gets the
// account ID, network, peer keys and DNS labels the schema requires and the
// fixture leaves empty.
func StoreNetworkMap(t testing.TB, account *types.Account, peerID string) *types.NetworkMap {
	t.Helper()
	ctx := context.Background()

	stored := storableCopy(account)

	dataDir := t.TempDir()
	sqlStore, cleanup, err := store.NewTestStoreFromSQL(ctx, "", dataDir)
	require.NoError(t, err)
	t.Cleanup(cleanup)
	require.NoError(t, sqlStore.SaveAccount(ctx, stored)) //nolint:staticcheck

	cfg, err := networkmapdb.NewNetworkMapDBStoreConfig().
		WithKind(store.GetStoreEngineFromEnv()).
		WithSqliteDataDir(dataDir).
		WithPostgresDSNFromSQLStore(sqlStore).
		Finish()
	require.NoError(t, err)

	settingsManager := settings.NewMockManager(gomock.NewController(t))
	settingsManager.EXPECT().GetExtraSettings(gomock.Any(), gomock.Any()).Return(&types.ExtraSettings{}, nil).AnyTimes()

	nmdataStore, err := networkmapdbfactory.NewNetworkMapDBStore(ctx, cfg, &validator.IntegratedValidatorImpl{}, settingsManager, nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = nmdataStore.Store.Close() })

	nmData, err := nmdataStore.GetNetworkMapData(ctx, stored.Id)
	require.NoError(t, err)

	services, err := sqlStore.GetAccountServices(ctx, store.LockingStrengthNone, stored.Id)
	require.NoError(t, err)
	nmData.Services = types.TwinServices(services)
	nmData.BuildPrivateServiceCandidates()
	nmData.InjectProxyPolicies()

	dnsDomain := storeDNSDomain
	if nmData.AccountSettings != nil && nmData.AccountSettings.DNSDomain != "" {
		dnsDomain = nmData.AccountSettings.DNSDomain
	}
	peersCustomZone := networkmap.PeersCustomZone(ctx, stored.Id, dnsDomain, nmData.Peers, controller.IPv6AllowedPeersFromData(nmData))
	return controller.NetworkMapFromData(ctx, nmData, peerID, peersCustomZone, nil)
}

// storableCopy deep-copies account, since saving it rewrites the value, and
// fills what the store requires but a fixture may omit.
func storableCopy(account *types.Account) *types.Account {
	shallow := *account
	if shallow.Id == "" {
		shallow.Id = defaultAccountID
	}
	if shallow.Network == nil {
		shallow.Network = &types.Network{}
	}
	stored := shallow.Copy()

	for id, p := range stored.Peers {
		if p.Key == "" {
			p.Key = derivedWgKey(id)
		}
		if p.DNSLabel == "" {
			p.DNSLabel = id
		}
	}
	return stored
}
