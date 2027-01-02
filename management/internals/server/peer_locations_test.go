package server

import (
	"context"
	"net"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/metric/noop"

	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	"github.com/netbirdio/netbird/management/server/geolocation/geolocationtest"
	"github.com/netbirdio/netbird/management/server/integrations/extra_settings"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/posture"
	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/util"
	"github.com/netbirdio/netbird/util/crypt"
)

const (
	geoTestdata = "../../server/testdata/"
	swedenIP    = "89.160.20.128"
	britainIP   = "81.2.69.160"
)

// locationTest is a server with two target peers. Everyone in Sweden may reach onlySweden, and
// everyone outside Britain may reach notBritain.
type locationTest struct {
	*BaseServer
	t         *testing.T
	ctx       context.Context
	accountID string
	userID    string
	sources   *types.Group

	onlySweden, notBritain *nbpeer.Peer
}

// defaultExtraSettings makes the tests independent of the integrations module they are built with.
type defaultExtraSettings struct {
	extra_settings.Manager
}

func (defaultExtraSettings) GetExtraSettings(context.Context, string) (*types.ExtraSettings, error) {
	return &types.ExtraSettings{}, nil
}

func newLocationTest(t *testing.T, dataDir string) *locationTest {
	t.Helper()
	t.Setenv(nbcache.RedisStoreEnvVar, "")
	t.Setenv("NB_IDP_CACHE_REDIS_ADDRESS", "")
	t.Setenv(geolocationDisabledKey, "")
	delay := secondRefreshDelay
	secondRefreshDelay = 3 * time.Second
	t.Cleanup(func() { secondRefreshDelay = delay })

	key, err := crypt.GenerateKey()
	require.NoError(t, err)
	s := NewServer(&Config{
		NbConfig: &nbconfig.Config{
			Datadir:                dataDir,
			DataStoreEncryptionKey: key,
			StoreConfig:            nbconfig.StoreConfig{Engine: types.SqliteStoreEngine},
			HttpConfig:             &nbconfig.HttpServerConfig{},
		},
		DNSDomain:                   DefaultSelfHostedDomain,
		MgmtSingleAccModeDomain:     DefaultSelfHostedDomain,
		DisableLegacyManagementPort: true,
		DisableMetrics:              true,
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	metrics, err := telemetry.NewAppMetricsWithMeter(ctx, noop.NewMeterProvider().Meter(""))
	require.NoError(t, err)
	Inject[telemetry.AppMetrics](s, metrics)
	Inject(s, settings.NewManager(s.Store(), s.UsersManager(), defaultExtraSettings{}, settings.IdpConfig{}))
	require.NoError(t, s.Start(ctx), "the server should start without waiting for the download")
	t.Cleanup(func() { assert.NoError(t, s.Stop()) })

	l := &locationTest{BaseServer: s, t: t, ctx: ctx, userID: "owner"}
	l.accountID, _, err = s.AccountManager().GetAccountIDFromUserAuth(ctx, auth.UserAuth{UserId: l.userID, Email: "owner@netbird.test"})
	require.NoError(t, err)

	policies, err := s.AccountManager().ListPolicies(ctx, l.accountID, l.userID)
	require.NoError(t, err)
	for _, policy := range policies {
		require.NoError(t, s.AccountManager().DeletePolicy(ctx, l.accountID, policy.ID, l.userID))
	}

	l.sources = l.group("sources")
	l.onlySweden = l.addPeer("only-sweden", "192.168.1.1")
	l.notBritain = l.addPeer("not-britain", "192.168.1.2")
	l.allow(l.onlySweden, posture.CheckActionAllow, "SE")
	l.allow(l.notBritain, posture.CheckActionDeny, "GB")
	return l
}

func (l *locationTest) group(name string, peerIDs ...string) *types.Group {
	l.t.Helper()
	group := &types.Group{Name: name, Issued: types.GroupIssuedAPI, Peers: peerIDs}
	require.NoError(l.t, l.AccountManager().CreateGroup(l.ctx, l.accountID, l.userID, group))
	return group
}

// allow lets the sources that pass a location check reach target.
func (l *locationTest) allow(target *nbpeer.Peer, action, country string) {
	l.t.Helper()
	check, err := l.AccountManager().SavePostureChecks(l.ctx, l.accountID, l.userID, &posture.Checks{
		Name: target.Name,
		Checks: posture.ChecksDefinition{GeoLocationCheck: &posture.GeoLocationCheck{
			Action: action, Locations: []posture.Location{{CountryCode: country}},
		}},
	}, true)
	require.NoError(l.t, err)
	_, err = l.AccountManager().SavePolicy(l.ctx, l.accountID, l.userID, &types.Policy{
		Name: target.Name, Enabled: true, SourcePostureChecks: []string{check.ID},
		Rules: []*types.PolicyRule{{
			Name: target.Name, Enabled: true, Action: types.PolicyTrafficActionAccept, Protocol: types.PolicyRuleProtocolALL,
			Sources: []string{l.sources.ID}, Destinations: []string{l.group(target.Name, target.ID).ID},
		}},
	}, true)
	require.NoError(l.t, err)
}

func (l *locationTest) addPeer(name, realIP string) *nbpeer.Peer {
	l.t.Helper()
	peer, _, _, _, err := l.AccountManager().AddPeer(l.ctx, l.accountID, "", l.userID, &nbpeer.Peer{
		Key:      name,
		Meta:     nbpeer.PeerSystemMeta{Hostname: name, GoOS: "linux", WtVersion: "0.60.0"},
		Location: nbpeer.Location{ConnectionIP: net.ParseIP(realIP)},
	}, false)
	require.NoError(l.t, err)
	return peer
}

func (l *locationTest) addSource(name, realIP string) *nbpeer.Peer {
	l.t.Helper()
	peer := l.addPeer(name, realIP)
	require.NoError(l.t, l.AccountManager().GroupAddPeer(l.ctx, l.accountID, l.sources.ID, peer.ID))
	return peer
}

// saveLocation stores a location from an earlier run of the server.
func (l *locationTest) saveLocation(peer *nbpeer.Peer, ip, country, city string) {
	l.t.Helper()
	saved, err := l.Store().GetPeerByID(l.ctx, store.LockingStrengthNone, l.accountID, peer.ID)
	require.NoError(l.t, err)
	saved.Location = nbpeer.Location{ConnectionIP: net.ParseIP(ip), CountryCode: country, CityName: city}
	require.NoError(l.t, l.Store().SavePeer(l.ctx, l.accountID, saved))
}

func (l *locationTest) reconnect(peer *nbpeer.Peer, realIP string) {
	l.t.Helper()
	_, _, _, _, err := l.AccountManager().SyncPeer(l.ctx, types.PeerSync{WireGuardPubKey: peer.Key, Meta: peer.Meta, RealIP: net.ParseIP(realIP)}, l.accountID)
	require.NoError(l.t, err)
}

// reaching returns the names of the peers that may reach target.
func (l *locationTest) reaching(target *nbpeer.Peer) []string {
	l.t.Helper()
	networkMap, _, _, err := l.NetworkMapController().GetValidatedPeerWithMap(l.ctx, false, l.accountID, target.ID)
	require.NoError(l.t, err)
	names := []string{}
	for _, peer := range networkMap.Peers {
		names = append(names, peer.Key)
	}
	slices.Sort(names)
	return names
}

// TestAsyncDownload_LocationChecks covers a server that starts without databases. Nobody may
// pass a location check until they arrive, whatever the store says from before.
func TestAsyncDownload_LocationChecks(t *testing.T) {
	t.Setenv(envGeolocationAsyncDownload, "true")
	download := geolocationtest.NewDownload(t, geoTestdata+"GeoLite2-City_20240305.mmdb")
	l := newLocationTest(t, t.TempDir())

	l.addSource("new-sweden", swedenIP)
	l.addSource("new-britain", britainIP)
	l.addSource("private", "192.168.1.3")
	stayed := l.addSource("stayed-in-sweden", swedenIP)
	l.saveLocation(stayed, swedenIP, "SE", "Linköping")
	l.reconnect(stayed, swedenIP)
	moved := l.addSource("moved-to-britain", swedenIP)
	l.saveLocation(moved, swedenIP, "SE", "Linköping")
	l.reconnect(moved, britainIP)

	assert.Empty(t, l.reaching(l.onlySweden), "an unknown location must not pass a check that allows countries")
	assert.Empty(t, l.reaching(l.notBritain), "an unknown location must not pass a check that blocks countries")

	updates, err := l.NetworkMapController().OnPeerConnected(l.ctx, l.accountID, l.onlySweden.ID)
	require.NoError(t, err)
	download.Release()
	select {
	case <-updates:
	case <-time.After(20 * time.Second):
		t.Fatal("a connected peer should get an update once the locations are known")
	}
	// This peer read its map before the change, but is only ready for updates now.
	late, err := l.NetworkMapController().OnPeerConnected(l.ctx, l.accountID, l.notBritain.ID)
	require.NoError(t, err)
	select {
	case <-late:
	case <-time.After(20 * time.Second):
		t.Fatal("a peer that connected during the change should get an update")
	}

	inSweden := []string{"new-sweden", "stayed-in-sweden"}
	assert.Equal(t, inSweden, l.reaching(l.onlySweden))
	assert.Equal(t, inSweden, l.reaching(l.notBritain), "a private address stays unknown")
}

// TestExistingDatabases_UpdateInBackground covers a server that has older databases. Without
// any setting it uses them at once, and looks connected peers up again in the newer ones.
func TestExistingDatabases_UpdateInBackground(t *testing.T) {
	t.Setenv(envGeolocationAsyncDownload, "")
	dataDir := t.TempDir()
	for _, file := range []string{"GeoLite2-City_20240305.mmdb", "geonames_20240305.db"} {
		require.NoError(t, util.CopyFileContents(geoTestdata+file, filepath.Join(dataDir, file)))
	}
	download := geolocationtest.NewDownload(t, geoTestdata+"GeoLite2-City_20240305.mmdb")
	l := newLocationTest(t, dataDir)

	l.addSource("sweden", swedenIP)
	assert.Equal(t, []string{"sweden"}, l.reaching(l.onlySweden))
	assert.Equal(t, []string{"sweden"}, l.reaching(l.notBritain))

	// Both test databases have the same content, so this stands for an address that the older
	// one placed in another country.
	corrected := l.addSource("corrected", britainIP)
	l.saveLocation(corrected, britainIP, "SE", "Linköping")
	assert.Equal(t, []string{"corrected", "sweden"}, l.reaching(l.onlySweden))

	updates, err := l.NetworkMapController().OnPeerConnected(l.ctx, l.accountID, l.onlySweden.ID)
	require.NoError(t, err)
	download.Release()
	select {
	case <-updates:
	case <-time.After(20 * time.Second):
		t.Fatal("a connected peer should get an update once the locations are corrected")
	}
	assert.Equal(t, []string{"sweden"}, l.reaching(l.onlySweden))
	assert.Equal(t, []string{"sweden"}, l.reaching(l.notBritain))
}
