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

// StoreDNSDomain is the DNS domain StoreNetworkMap uses when the account
// settings carry none.
const StoreDNSDomain = "netbird.selfhosted"

const storeInstanceID = "nmaptest"

// StoreNetworkMap returns peerID's network map as the controller computes it
// for a sync from the data StoreNetworkMapData loads for account.
func StoreNetworkMap(t testing.TB, account *types.Account, peerID string) *types.NetworkMap {
	t.Helper()
	return DataNetworkMap(storedAccountID(account), StoreNetworkMapData(t, account), peerID)
}

// DataNetworkMap returns peerID's network map as the controller computes it
// for a sync from nmData, the data loaded for accountID.
func DataNetworkMap(accountID string, nmData *networkmap.NetworkMapData, peerID string) *types.NetworkMap {
	ctx := context.Background()

	dnsDomain := StoreDNSDomain
	if nmData.AccountSettings != nil && nmData.AccountSettings.DNSDomain != "" {
		dnsDomain = nmData.AccountSettings.DNSDomain
	}
	peersCustomZone := networkmap.PeersCustomZone(ctx, accountID, dnsDomain, nmData.Peers, controller.IPv6AllowedPeersFromData(nmData))
	return controller.NetworkMapFromData(ctx, nmData, peerID, peersCustomZone, nil)
}

// StoreNetworkMapData saves a copy of account to a fresh test store of the
// engine NETBIRD_STORE_ENGINE selects and reads it back through the
// network-map store, prepared the way the controller prepares it for a sync.
// Every peer is validated and a peer whose status is connected gets a live
// connection. Like applyFixtureDefaults, the copy gets the account ID,
// network, peer keys and DNS labels the schema requires and the fixture
// leaves empty.
func StoreNetworkMapData(t testing.TB, account *types.Account) *networkmap.NetworkMapData {
	t.Helper()
	ctx := context.Background()

	stored := storableCopy(account)

	dataDir := t.TempDir()
	sqlStore, cleanup, err := store.NewTestStoreFromSQL(ctx, "", dataDir)
	require.NoError(t, err)
	t.Cleanup(cleanup)
	require.NoError(t, sqlStore.SaveAccount(ctx, stored)) //nolint:staticcheck
	require.NoError(t, sqlStore.RegisterInstance(ctx, storeInstanceID, storeInstanceID))
	for id, p := range stored.Peers {
		if p.Status != nil && p.Status.Connected {
			applied, err := sqlStore.ConnectPeer(ctx, stored.Id, id, storeInstanceID, 1)
			require.NoError(t, err)
			require.True(t, applied)
		}
	}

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

	return nmData
}

// storableCopy deep-copies account, since saving it rewrites the value, and
// fills what the store requires but a fixture may omit.
func storableCopy(account *types.Account) *types.Account {
	shallow := *account
	shallow.Id = storedAccountID(account)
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

// storedAccountID returns the ID account is stored under.
func storedAccountID(account *types.Account) string {
	if account.Id == "" {
		return defaultAccountID
	}
	return account.Id
}
