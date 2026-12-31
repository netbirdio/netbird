package server

import (
	"context"
	"crypto/sha256"
	b64 "encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/xid"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/exp/maps"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/controller"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/controller/cache"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/update_channel"
	"github.com/netbirdio/netbird/management/internals/controllers/peerliveness/peerlivenesstest"
	"github.com/netbirdio/netbird/management/internals/modules/peers"
	ephemeral_manager "github.com/netbirdio/netbird/management/internals/modules/peers/ephemeral/manager"
	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/modules"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/operations"
	networkmapdb "github.com/netbirdio/netbird/management/internals/network_map_db"
	networkmapdbfactory "github.com/netbirdio/netbird/management/internals/network_map_db/factory"
	"github.com/netbirdio/netbird/management/internals/server/config"
	"github.com/netbirdio/netbird/management/internals/shared/grpc"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	peershandler "github.com/netbirdio/netbird/management/server/http/handlers/peers"
	"github.com/netbirdio/netbird/management/server/http/testing/testing_tools"
	"github.com/netbirdio/netbird/management/server/integrations/integrated_validator"
	"github.com/netbirdio/netbird/management/server/job"
	"github.com/netbirdio/netbird/management/server/settings"
	nbstore "github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/status"
	"github.com/netbirdio/netbird/shared/peerauth"

	"github.com/netbirdio/netbird/management/server/util"

	resourceTypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
	routerTypes "github.com/netbirdio/netbird/management/server/networks/routers/types"
	networkTypes "github.com/netbirdio/netbird/management/server/networks/types"

	nbdns "github.com/netbirdio/netbird/dns"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/geolocation"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/posture"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
	nbroute "github.com/netbirdio/netbird/route"
	"github.com/netbirdio/netbird/shared/management/domain"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/shared/management/proto"
)

func TestPeer_LoginExpired(t *testing.T) {
	tt := []struct {
		name              string
		expirationEnabled bool
		lastLogin         time.Time
		expected          bool
		accountSettings   *types.Settings
	}{
		{
			name:              "Peer Login Expiration Disabled. Peer Login Should Not Expire",
			expirationEnabled: false,
			lastLogin:         time.Now().UTC().Add(-25 * time.Hour),
			accountSettings: &types.Settings{
				PeerLoginExpirationEnabled: true,
				PeerLoginExpiration:        time.Hour,
			},
			expected: false,
		},
		{
			name:              "Peer Login Should Expire",
			expirationEnabled: true,
			lastLogin:         time.Now().UTC().Add(-25 * time.Hour),
			accountSettings: &types.Settings{
				PeerLoginExpirationEnabled: true,
				PeerLoginExpiration:        time.Hour,
			},
			expected: true,
		},
		{
			name:              "Peer Login Should Not Expire",
			expirationEnabled: true,
			lastLogin:         time.Now().UTC(),
			accountSettings: &types.Settings{
				PeerLoginExpirationEnabled: true,
				PeerLoginExpiration:        time.Hour,
			},
			expected: false,
		},
	}

	for _, c := range tt {
		t.Run(c.name, func(t *testing.T) {
			peer := &nbpeer.Peer{
				LoginExpirationEnabled: c.expirationEnabled,
				LastLogin:              util.ToPtr(c.lastLogin),
				UserID:                 userID,
			}

			expired, _ := peer.LoginExpired(c.accountSettings.PeerLoginExpiration)
			assert.Equal(t, expired, c.expected)
		})
	}
}

func TestPeer_SessionExpired(t *testing.T) {
	tt := []struct {
		name              string
		expirationEnabled bool
		lastLogin         time.Time
		connected         bool
		expected          bool
		accountSettings   *types.Settings
	}{
		{
			name:              "Peer Inactivity Expiration Disabled. Peer Inactivity Should Not Expire",
			expirationEnabled: false,
			connected:         false,
			lastLogin:         time.Now().UTC().Add(-1 * time.Second),
			accountSettings: &types.Settings{
				PeerInactivityExpirationEnabled: true,
				PeerInactivityExpiration:        time.Hour,
			},
			expected: false,
		},
		{
			name:              "Peer Inactivity Should Expire",
			expirationEnabled: true,
			connected:         false,
			lastLogin:         time.Now().UTC().Add(-1 * time.Second),
			accountSettings: &types.Settings{
				PeerInactivityExpirationEnabled: true,
				PeerInactivityExpiration:        time.Second,
			},
			expected: true,
		},
		{
			name:              "Peer Inactivity Should Not Expire",
			expirationEnabled: true,
			connected:         true,
			lastLogin:         time.Now().UTC(),
			accountSettings: &types.Settings{
				PeerInactivityExpirationEnabled: true,
				PeerInactivityExpiration:        time.Second,
			},
			expected: false,
		},
	}

	for _, c := range tt {
		t.Run(c.name, func(t *testing.T) {
			peerStatus := &nbpeer.PeerStatus{
				Connected: c.connected,
			}
			peer := &nbpeer.Peer{
				InactivityExpirationEnabled: c.expirationEnabled,
				LastLogin:                   util.ToPtr(c.lastLogin),
				Status:                      peerStatus,
				UserID:                      userID,
			}

			expired, _ := peer.SessionExpired(c.accountSettings.PeerInactivityExpiration)
			assert.Equal(t, expired, c.expected)
		})
	}
}

func TestAccountManager_GetNetworkMap(t *testing.T) {
	testGetNetworkMapGeneral(t)
}

func testGetNetworkMapGeneral(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	expectedId := "test_account"
	userId := "account_creator"
	account, err := createAccount(manager, expectedId, userId, "")
	if err != nil {
		t.Fatal(err)
	}

	setupKey, err := manager.CreateSetupKey(context.Background(), account.Id, "test-key", types.SetupKeyReusable, time.Hour, nil, 999, userId, false, false)
	if err != nil {
		t.Fatal("error creating setup key")
		return
	}

	peerKey1, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
		return
	}

	peer1, _, _, _, err := manager.AddPeer(context.Background(), "", setupKey.Key, "", &nbpeer.Peer{
		Key:  peerKey1.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "test-peer-1"},
	}, false)
	if err != nil {
		t.Errorf("expecting peer to be added, got failure %v", err)
		return
	}

	peerKey2, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
		return
	}
	_, _, _, _, err = manager.AddPeer(context.Background(), "", setupKey.Key, "", &nbpeer.Peer{
		Key:  peerKey2.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "test-peer-2"},
	}, false)

	if err != nil {
		t.Errorf("expecting peer to be added, got failure %v", err)
		return
	}

	networkMap, err := peerNetworkMap(context.Background(), manager, peer1.ID)
	if err != nil {
		t.Fatal(err)
		return
	}

	if len(networkMap.Peers) != 1 {
		t.Errorf("expecting Account NetworkMap to have 1 peers, got %v", len(networkMap.Peers))
		return
	}

	if networkMap.Peers[0].Key != peerKey2.PublicKey().String() {
		t.Errorf(
			"expecting Account NetworkMap to have peer with a key %s, got %s",
			peerKey2.PublicKey().String(),
			networkMap.Peers[0].Key,
		)
	}
}

func TestAccountManager_GetNetworkMapWithPolicy(t *testing.T) {
	// TODO: disable until we start use policy again
	t.Skip()
	manager, _, _ := createManagerWithNetworkMapStore(t)

	expectedID := "test_account"
	userID := "account_creator"
	account, err := createAccount(manager, expectedID, userID, "")
	if err != nil {
		t.Fatal(err)
	}

	var setupKey *types.SetupKey
	for _, key := range account.SetupKeys {
		if key.Type == types.SetupKeyReusable {
			setupKey = key
		}
	}

	peerKey1, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
		return
	}

	peer1, _, _, _, err := manager.AddPeer(context.Background(), "", setupKey.Key, "", &nbpeer.Peer{
		Key:  peerKey1.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "test-peer-1"},
	}, false)
	if err != nil {
		t.Errorf("expecting peer to be added, got failure %v", err)
		return
	}

	peerKey2, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
		return
	}
	peer2, _, _, _, err := manager.AddPeer(context.Background(), "", setupKey.Key, "", &nbpeer.Peer{
		Key:  peerKey2.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "test-peer-2"},
	}, false)
	if err != nil {
		t.Errorf("expecting peer to be added, got failure %v", err)
		return
	}

	policies, err := manager.ListPolicies(context.Background(), account.Id, userID)
	if err != nil {
		t.Errorf("expecting to get a list of rules, got failure %v", err)
		return
	}

	err = manager.DeletePolicy(context.Background(), account.Id, policies[0].ID, userID)
	if err != nil {
		t.Errorf("expecting to delete 1 group, got failure %v", err)
		return
	}
	var (
		group1 types.Group
		group2 types.Group
	)

	group1.ID = xid.New().String()
	group2.ID = xid.New().String()
	group1.Name = "src"
	group2.Name = "dst"
	group1.Peers = append(group1.Peers, peer1.ID)
	group2.Peers = append(group2.Peers, peer2.ID)

	err = manager.CreateGroup(context.Background(), account.Id, userID, &group1)
	if err != nil {
		t.Errorf("expecting group1 to be added, got failure %v", err)
		return
	}
	err = manager.CreateGroup(context.Background(), account.Id, userID, &group2)
	if err != nil {
		t.Errorf("expecting group2 to be added, got failure %v", err)
		return
	}

	policy := &types.Policy{
		Name:    "test",
		Enabled: true,
		Rules: []*types.PolicyRule{
			{
				Enabled:       true,
				Sources:       []string{group1.ID},
				Destinations:  []string{group2.ID},
				Bidirectional: true,
				Action:        types.PolicyTrafficActionAccept,
			},
		},
	}
	policy, err = manager.SavePolicy(context.Background(), account.Id, userID, policy, true)
	if err != nil {
		t.Errorf("expecting rule to be added, got failure %v", err)
		return
	}

	networkMap1, err := peerNetworkMap(context.Background(), manager, peer1.ID)
	if err != nil {
		t.Fatal(err)
		return
	}

	if len(networkMap1.Peers) != 1 {
		t.Errorf(
			"expecting Account NetworkMap to have 1 peers, got %v: %v",
			len(networkMap1.Peers),
			networkMap1.Peers,
		)
		return
	}

	if networkMap1.Peers[0].Key != peerKey2.PublicKey().String() {
		t.Errorf(
			"expecting Account NetworkMap to have peer with a key %s, got %s",
			peerKey2.PublicKey().String(),
			networkMap1.Peers[0].Key,
		)
	}

	networkMap2, err := peerNetworkMap(context.Background(), manager, peer2.ID)
	if err != nil {
		t.Fatal(err)
		return
	}

	if len(networkMap2.Peers) != 1 {
		t.Errorf("expecting Account NetworkMap to have 1 peers, got %v", len(networkMap2.Peers))
	}

	if len(networkMap2.Peers) > 0 && networkMap2.Peers[0].Key != peerKey1.PublicKey().String() {
		t.Errorf(
			"expecting Account NetworkMap to have peer with a key %s, got %s",
			peerKey1.PublicKey().String(),
			networkMap2.Peers[0].Key,
		)
	}

	policy.Enabled = false
	_, err = manager.SavePolicy(context.Background(), account.Id, userID, policy, true)
	if err != nil {
		t.Errorf("expecting rule to be added, got failure %v", err)
		return
	}

	networkMap1, err = peerNetworkMap(context.Background(), manager, peer1.ID)
	if err != nil {
		t.Fatal(err)
		return
	}

	if len(networkMap1.Peers) != 0 {
		t.Errorf(
			"expecting Account NetworkMap to have 0 peers, got %v: %v",
			len(networkMap1.Peers),
			networkMap1.Peers,
		)
		return
	}

	networkMap2, err = peerNetworkMap(context.Background(), manager, peer2.ID)
	if err != nil {
		t.Fatal(err)
		return
	}

	if len(networkMap2.Peers) != 0 {
		t.Errorf("expecting Account NetworkMap to have 0 peers, got %v", len(networkMap2.Peers))
	}
}

func TestAccountManager_GetPeerNetwork(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	expectedId := "test_account"
	userId := "account_creator"
	account, err := createAccount(manager, expectedId, userId, "")
	if err != nil {
		t.Fatal(err)
	}

	setupKey, err := manager.CreateSetupKey(context.Background(), account.Id, "test-key", types.SetupKeyReusable, time.Hour, nil, 999, userId, false, false)
	if err != nil {
		t.Fatal("error creating setup key")
		return
	}

	peerKey1, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
		return
	}

	peer1, _, _, _, err := manager.AddPeer(context.Background(), "", setupKey.Key, "", &nbpeer.Peer{
		Key:  peerKey1.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "test-peer-1"},
	}, false)
	if err != nil {
		t.Errorf("expecting peer to be added, got failure %v", err)
		return
	}

	peerKey2, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
		return
	}
	_, _, _, _, err = manager.AddPeer(context.Background(), "", setupKey.Key, "", &nbpeer.Peer{
		Key:  peerKey2.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "test-peer-2"},
	}, false)

	if err != nil {
		t.Errorf("expecting peer to be added, got failure %v", err)
		return
	}

	network, err := manager.GetPeerNetwork(context.Background(), peer1.ID)
	if err != nil {
		t.Fatal(err)
		return
	}

	if account.Network.Identifier != network.Identifier {
		t.Errorf("expecting Account Networks ID to be equal, got %s expected %s", network.Identifier, account.Network.Identifier)
	}
}

func TestDefaultAccountManager_GetPeer(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	// account with an admin and a regular user
	accountID := "test_account"
	adminUser := "account_creator"
	someUser := "some_user"
	account := newAccountWithId(context.Background(), accountID, adminUser, "", "", "", false)
	account.Users[someUser] = &types.User{
		Id:   someUser,
		Role: types.UserRoleUser,
	}
	account.Settings.RegularUsersViewBlocked = false

	err := manager.Store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatal(err)
		return
	}

	// two peers one added by a regular user and one with a setup key
	setupKey, err := manager.CreateSetupKey(context.Background(), account.Id, "test-key", types.SetupKeyReusable, time.Hour, nil, 999, adminUser, false, false)
	if err != nil {
		t.Fatal("error creating setup key")
		return
	}

	peerKey1, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
		return
	}

	peer1, _, _, _, err := manager.AddPeer(context.Background(), "", "", someUser, &nbpeer.Peer{
		Key:  peerKey1.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "test-peer-2"},
	}, false)
	if err != nil {
		t.Errorf("expecting peer to be added, got failure %v", err)
		return
	}

	peerKey2, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
		return
	}

	// the second peer added with a setup key
	peer2, _, _, _, err := manager.AddPeer(context.Background(), "", setupKey.Key, "", &nbpeer.Peer{
		Key:  peerKey2.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "test-peer-2"},
	}, false)
	if err != nil {
		t.Fatal(err)
		return
	}

	// authorization is enforced at the HTTP layer, the manager returns any peer of the account
	peer, err := manager.GetPeer(context.Background(), accountID, peer1.ID, someUser)
	if err != nil {
		t.Fatal(err)
		return
	}
	assert.NotNil(t, peer)

	peer, err = manager.GetPeer(context.Background(), accountID, peer2.ID, someUser)
	if err != nil {
		t.Fatal(err)
		return
	}
	assert.NotNil(t, peer)

	peer, err = manager.GetPeer(context.Background(), accountID, peer1.ID, adminUser)
	if err != nil {
		t.Fatal(err)
		return
	}
	assert.NotNil(t, peer)

	peer, err = manager.GetPeer(context.Background(), accountID, peer2.ID, adminUser)
	if err != nil {
		t.Fatal(err)
		return
	}
	assert.NotNil(t, peer)
}

func TestDefaultAccountManager_GetPeers(t *testing.T) {
	testCases := []struct {
		name                string
		role                types.UserRole
		limitedViewSettings bool
		isServiceUser       bool
		ownPeersOnly        bool
		expectedPeerCount   int
	}{
		{
			name:                "Regular user, no limited view settings, not a service user",
			role:                types.UserRoleUser,
			limitedViewSettings: false,
			isServiceUser:       false,
			expectedPeerCount:   1,
		},
		{
			name:                "Service user, no limited view settings",
			role:                types.UserRoleUser,
			limitedViewSettings: false,
			isServiceUser:       true,
			expectedPeerCount:   1,
		},
		{
			name:                "Regular user, limited view settings",
			role:                types.UserRoleUser,
			limitedViewSettings: true,
			isServiceUser:       false,
			expectedPeerCount:   0,
		},
		{
			name:                "Service user, limited view settings",
			role:                types.UserRoleUser,
			limitedViewSettings: true,
			isServiceUser:       true,
			expectedPeerCount:   0,
		},
		{
			name:                "Admin, no limited view settings, not a service user",
			role:                types.UserRoleAdmin,
			limitedViewSettings: false,
			isServiceUser:       false,
			expectedPeerCount:   2,
		},
		{
			name:                "Admin service user, no limited view settings",
			role:                types.UserRoleAdmin,
			limitedViewSettings: false,
			isServiceUser:       true,
			expectedPeerCount:   2,
		},
		{
			name:                "Admin, limited view settings",
			role:                types.UserRoleAdmin,
			limitedViewSettings: true,
			isServiceUser:       false,
			expectedPeerCount:   2,
		},
		{
			name:                "Admin Service user, limited view settings",
			role:                types.UserRoleAdmin,
			limitedViewSettings: true,
			isServiceUser:       true,
			expectedPeerCount:   2,
		},
		{
			name:                "Owner, no limited view settings",
			role:                types.UserRoleOwner,
			limitedViewSettings: true,
			isServiceUser:       false,
			expectedPeerCount:   2,
		},
		{
			name:                "Owner, limited view settings",
			role:                types.UserRoleOwner,
			limitedViewSettings: true,
			isServiceUser:       false,
			expectedPeerCount:   2,
		},
		{
			name:              "Admin whose peers read grant was denied by the caller",
			role:              types.UserRoleAdmin,
			ownPeersOnly:      true,
			expectedPeerCount: 1,
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			manager, _, _ := createManagerWithNetworkMapStore(t)

			// account with an admin and a regular user
			accountID := "test_account"
			adminUser := "account_creator"
			someUser := "some_user"
			account := newAccountWithId(context.Background(), accountID, adminUser, "", "", "", false)
			account.Users[someUser] = &types.User{
				Id:            someUser,
				Role:          testCase.role,
				IsServiceUser: testCase.isServiceUser,
			}
			account.Policies = []*types.Policy{}
			account.Settings.RegularUsersViewBlocked = testCase.limitedViewSettings

			err := manager.Store.SaveAccount(context.Background(), account)
			if err != nil {
				t.Fatal(err)
				return
			}

			peerKey1, err := wgtypes.GeneratePrivateKey()
			if err != nil {
				t.Fatal(err)
				return
			}

			peerKey2, err := wgtypes.GeneratePrivateKey()
			if err != nil {
				t.Fatal(err)
				return
			}

			_, _, _, _, err = manager.AddPeer(context.Background(), "", "", someUser, &nbpeer.Peer{
				Key:  peerKey1.PublicKey().String(),
				Meta: nbpeer.PeerSystemMeta{Hostname: "test-peer-1"},
			}, false)
			if err != nil {
				t.Errorf("expecting peer to be added, got failure %v", err)
				return
			}

			_, _, _, _, err = manager.AddPeer(context.Background(), "", "", adminUser, &nbpeer.Peer{
				Key:  peerKey2.PublicKey().String(),
				Meta: nbpeer.PeerSystemMeta{Hostname: "test-peer-2"},
			}, false)
			if err != nil {
				t.Errorf("expecting peer to be added, got failure %v", err)
				return
			}

			canReadPeers, _, err := manager.permissionsManager.ValidateUserPermissions(context.Background(), accountID, someUser, modules.Peers, operations.Read)
			require.NoError(t, err)

			peers, err := manager.GetPeers(context.Background(), accountID, someUser, "", "", "", canReadPeers && !testCase.ownPeersOnly)
			if err != nil {
				t.Fatal(err)
				return
			}
			assert.NotNil(t, peers)
			assert.Len(t, peers, testCase.expectedPeerCount)

		})
	}
}

func TestDefaultAccountManager_GetPeers_FilterByMac(t *testing.T) {
	ctx := context.Background()
	manager, _, _ := createManagerWithNetworkMapStore(t)
	account := newAccountWithId(ctx, "mac-account", "mac-admin", "", "", "", false)
	account.Peers["matching"] = &nbpeer.Peer{
		ID: "matching", Key: "matching-key", Name: "laptop", DNSLabel: "laptop",
		IP: netip.MustParseAddr("100.64.0.10"), Status: &nbpeer.PeerStatus{LastSeen: time.Now()},
		Meta: nbpeer.PeerSystemMeta{NetworkAddresses: []nbpeer.NetworkAddress{
			{NetIP: netip.MustParsePrefix("192.168.0.11/24"), Mac: "00:93:37:bd:83:0f"},
			{NetIP: netip.MustParsePrefix("192.168.1.11/24"), Mac: "aa:bb:cc:dd:ee:ff"},
		}},
	}
	account.Peers["other"] = &nbpeer.Peer{
		ID: "other", Key: "other-key", Name: "desktop", DNSLabel: "desktop",
		IP: netip.MustParseAddr("100.64.0.20"), Status: &nbpeer.PeerStatus{LastSeen: time.Now()},
	}
	require.NoError(t, manager.Store.SaveAccount(ctx, account))
	otherAccount := newAccountWithId(ctx, "other-account", "other-admin", "", "", "", false)
	otherPeer := account.Peers["matching"].Copy()
	otherPeer.ID, otherPeer.Key = "outside-account", "outside-key"
	otherAccount.Peers[otherPeer.ID] = otherPeer
	require.NoError(t, manager.Store.SaveAccount(ctx, otherAccount))
	handler := peershandler.NewHandler(manager, manager.networkMapController, manager.permissionsManager)

	tests := []struct {
		name, nameFilter, ipFilter, macFilter string
		wantIDs                               []string
	}{
		{name: "no filter", wantIDs: []string{"matching", "other"}},
		{name: "full MAC", macFilter: "00:93:37:bd:83:0f", wantIDs: []string{"matching"}},
		{name: "partial MAC", macFilter: "93:37:bd", wantIDs: []string{"matching"}},
		{name: "second interface", macFilter: "aa:bb:cc:dd:ee:ff", wantIDs: []string{"matching"}},
		{name: "unknown MAC", macFilter: "11:22:33:44:55:66"},
		{name: "combined filters", nameFilter: "laptop", ipFilter: "100.64.0.10", macFilter: "00:93:37", wantIDs: []string{"matching"}},
		{name: "name mismatch", nameFilter: "desktop", macFilter: "00:93:37"},
		{name: "IP mismatch", ipFilter: "100.64.0.20", macFilter: "00:93:37"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			peers, err := manager.GetPeers(ctx, account.Id, "mac-admin", tt.nameFilter, tt.ipFilter, tt.macFilter, true)
			require.NoError(t, err)
			ids := make([]string, 0, len(peers))
			for _, peer := range peers {
				ids = append(ids, peer.ID)
			}
			assert.ElementsMatch(t, tt.wantIDs, ids, "filters should return only matching peers in the account")

			query := url.Values{"name": {tt.nameFilter}, "ip": {tt.ipFilter}, "mac": {tt.macFilter}}
			req := httptest.NewRequest(http.MethodGet, "/api/peers?"+query.Encode(), nil)
			recorder := httptest.NewRecorder()
			handler.GetAllPeers(recorder, req, &auth.UserAuth{AccountId: account.Id, UserId: "mac-admin"})
			require.Equal(t, http.StatusOK, recorder.Code, "peer listing should succeed: %s", recorder.Body.String())
			var response []api.PeerBatch
			require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &response))
			responseIDs := make([]string, 0, len(response))
			for _, peer := range response {
				responseIDs = append(responseIDs, peer.Id)
			}
			assert.ElementsMatch(t, tt.wantIDs, responseIDs, "HTTP query filters should reach the store")
		})
	}
}

func setupTestAccountManager(b testing.TB, peers int, groups int) (*DefaultAccountManager, *update_channel.PeersUpdateManager, string, string, error) {
	b.Helper()

	manager, updateManager, _ := createManagerWithNetworkMapStore(b)

	accountID := "test_account"
	adminUser := "account_creator"
	regularUser := "regular_user"

	account := newAccountWithId(context.Background(), accountID, adminUser, "", "", "", false)
	account.Users[regularUser] = &types.User{
		Id:   regularUser,
		Role: types.UserRoleUser,
	}

	// Create peers
	for i := 0; i < peers; i++ {
		peerKey, _ := wgtypes.GeneratePrivateKey()
		peer := &nbpeer.Peer{
			ID:       fmt.Sprintf("peer-%d", i),
			DNSLabel: fmt.Sprintf("peer-%d", i),
			Key:      peerKey.PublicKey().String(),
			IP:       netip.MustParseAddr(fmt.Sprintf("100.64.%d.%d", i/256, i%256)),
			IPv6:     netip.MustParseAddr(fmt.Sprintf("fd00::%d", i+1)),
			Status:   &nbpeer.PeerStatus{LastSeen: time.Now().UTC(), Connected: true},
			UserID:   regularUser,
		}
		account.Peers[peer.ID] = peer
	}

	// Create groups and policies
	account.Policies = make([]*types.Policy, 0, groups)
	for i := 0; i < groups; i++ {
		groupID := fmt.Sprintf("group-%d", i)
		group := &types.Group{
			ID:   groupID,
			Name: fmt.Sprintf("Group %d", i),
		}
		for j := 0; j < peers/groups; j++ {
			peerIndex := i*(peers/groups) + j
			group.Peers = append(group.Peers, fmt.Sprintf("peer-%d", peerIndex))
		}

		// Create network, router and resource for this group
		network := &networkTypes.Network{
			ID:        fmt.Sprintf("network-%d", i),
			AccountID: account.Id,
			Name:      fmt.Sprintf("Network for Group %d", i),
		}
		account.Networks = append(account.Networks, network)

		ips := account.GetTakenIPs()
		peerIP, err := types.AllocatePeerIP(netip.MustParsePrefix(account.Network.Net.String()), ips)
		if err != nil {
			return nil, nil, "", "", err
		}
		v6Prefix, err := netip.ParsePrefix(account.Network.NetV6.String())
		if err != nil {
			return nil, nil, "", "", err
		}
		peerIPv6, err := types.AllocateRandomPeerIPv6(v6Prefix)
		if err != nil {
			return nil, nil, "", "", err
		}

		peerKey, _ := wgtypes.GeneratePrivateKey()
		peer := &nbpeer.Peer{
			ID:       fmt.Sprintf("peer-nr-%d", len(account.Peers)+1),
			DNSLabel: fmt.Sprintf("peer-nr-%d", len(account.Peers)+1),
			Key:      peerKey.PublicKey().String(),
			IP:       peerIP,
			IPv6:     peerIPv6,
			Status:   &nbpeer.PeerStatus{LastSeen: time.Now().UTC(), Connected: true},
			UserID:   regularUser,
			Meta: nbpeer.PeerSystemMeta{
				Hostname:  fmt.Sprintf("peer-nr-%d", len(account.Peers)+1),
				GoOS:      "linux",
				Kernel:    "Linux",
				Core:      "21.04",
				Platform:  "x86_64",
				OS:        "Ubuntu",
				WtVersion: "development",
				UIVersion: "development",
			},
		}
		account.Peers[peer.ID] = peer

		group.Peers = append(group.Peers, peer.ID)
		account.Groups[groupID] = group

		router := &routerTypes.NetworkRouter{
			ID:         fmt.Sprintf("network-router-%d", i),
			NetworkID:  network.ID,
			AccountID:  account.Id,
			Peer:       peer.ID,
			PeerGroups: []string{},
			Masquerade: false,
			Metric:     9999,
		}
		account.NetworkRouters = append(account.NetworkRouters, router)

		resource := &resourceTypes.NetworkResource{
			ID:        fmt.Sprintf("network-resource-%d", i),
			NetworkID: network.ID,
			AccountID: account.Id,
			Name:      fmt.Sprintf("Network resource for Group %d", i),
			Type:      "host",
			Address:   "192.0.2.0/32",
		}
		account.NetworkResources = append(account.NetworkResources, resource)

		// Create a policy for this network resource
		nrPolicy := &types.Policy{
			ID:      fmt.Sprintf("policy-nr-%d", i),
			Name:    fmt.Sprintf("Policy for network resource %d", i),
			Enabled: true,
			Rules: []*types.PolicyRule{
				{
					ID:           fmt.Sprintf("rule-nr-%d", i),
					Name:         fmt.Sprintf("Rule for network resource %d", i),
					Enabled:      true,
					Sources:      []string{groupID},
					Destinations: []string{},
					DestinationResource: types.Resource{
						ID: resource.ID,
					},
					Bidirectional: true,
					Protocol:      types.PolicyRuleProtocolALL,
					Action:        types.PolicyTrafficActionAccept,
				},
			},
		}
		account.Policies = append(account.Policies, nrPolicy)

		// Create a policy for this group
		policy := &types.Policy{
			ID:      fmt.Sprintf("policy-%d", i),
			Name:    fmt.Sprintf("Policy for Group %d", i),
			Enabled: true,
			Rules: []*types.PolicyRule{
				{
					ID:            fmt.Sprintf("rule-%d", i),
					Name:          fmt.Sprintf("Rule for Group %d", i),
					Enabled:       true,
					Sources:       []string{groupID},
					Destinations:  []string{groupID},
					Bidirectional: true,
					Protocol:      types.PolicyRuleProtocolALL,
					Action:        types.PolicyTrafficActionAccept,
				},
			},
		}
		account.Policies = append(account.Policies, policy)
	}

	account.PostureChecks = []*posture.Checks{
		{
			ID:   "PostureChecksAll",
			Name: "All",
			Checks: posture.ChecksDefinition{
				NBVersionCheck: &posture.NBVersionCheck{
					MinVersion: "0.0.1",
				},
			},
		},
	}

	err := manager.Store.SaveAccount(context.Background(), account)
	if err != nil {
		return nil, nil, "", "", err
	}

	return manager, updateManager, accountID, regularUser, nil
}

func BenchmarkGetPeers(b *testing.B) {
	benchCases := []struct {
		name   string
		peers  int
		groups int
	}{
		{"Small", 50, 5},
		{"Medium", 500, 10},
		{"Large", 5000, 20},
		{"Small single", 50, 1},
		{"Medium single", 500, 1},
		{"Large 5", 5000, 5},
	}

	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	for _, bc := range benchCases {
		b.Run(bc.name, func(b *testing.B) {
			manager, _, accountID, userID, err := setupTestAccountManager(b, bc.peers, bc.groups)
			if err != nil {
				b.Fatalf("Failed to setup test account manager: %v", err)
			}

			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_, err := manager.GetPeers(context.Background(), accountID, userID, "", "", "", true)
				if err != nil {
					b.Fatalf("GetPeers failed: %v", err)
				}
			}
		})
	}
}
func BenchmarkUpdateAccountPeers(b *testing.B) {
	benchCases := []struct {
		name   string
		peers  int
		groups int
		// We need different expectations for CI/CD and local runs because of the different performance characteristics
		minMsPerOpLocal float64
		maxMsPerOpLocal float64
		minMsPerOpCICD  float64
		maxMsPerOpCICD  float64
	}{
		{"Small", 50, 5, 90, 120, 90, 120},
		{"Medium", 500, 100, 110, 150, 120, 260},
		{"Large", 5000, 200, 800, 1700, 2500, 5000},
		{"Small single", 50, 10, 90, 120, 90, 120},
		{"Medium single", 500, 10, 110, 170, 120, 200},
		{"Large 5", 5000, 15, 1300, 2100, 4900, 7000},
		{"Extra Large", 2000, 2000, 1300, 2400, 3000, 6400},
	}

	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)

	for _, bc := range benchCases {
		b.Run(bc.name, func(b *testing.B) {
			manager, updateManager, accountID, _, err := setupTestAccountManager(b, bc.peers, bc.groups)
			if err != nil {
				b.Fatalf("Failed to setup test account manager: %v", err)
			}

			ctx := context.Background()

			account, err := manager.Store.GetAccount(ctx, accountID)
			if err != nil {
				b.Fatalf("Failed to get account: %v", err)
			}

			for peerID := range account.Peers {
				updateManager.CreateChannel(ctx, peerID)
			}

			b.ResetTimer()
			start := time.Now()

			for i := 0; i < b.N; i++ {
				manager.UpdateAccountPeers(ctx, account.Id, types.UpdateReason{})
			}

			duration := time.Since(start)
			msPerOp := float64(duration.Nanoseconds()) / float64(b.N) / 1e6
			b.ReportMetric(msPerOp, "ms/op")

			maxExpected := bc.maxMsPerOpLocal
			if os.Getenv("CI") == "true" {
				maxExpected = bc.maxMsPerOpCICD
				testing_tools.EvaluateBenchmarkResults(b, bc.name, time.Since(start), "login", "newPeer")
			}

			if msPerOp > maxExpected {
				b.Logf("Benchmark %s: too slow (%.2f ms/op, max %.2f ms/op)", bc.name, msPerOp, maxExpected)
			}
		})
	}
}

func TestUpdateAccountPeers(t *testing.T) {
	testUpdateAccountPeers(t)
}

func testUpdateAccountPeers(t *testing.T) {
	testCases := []struct {
		name   string
		peers  int
		groups int
	}{
		{"Small", 50, 1},
		{"Medium", 500, 1},
		{"Large", 1000, 1},
	}

	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			manager, updateManager, accountID, _, err := setupTestAccountManager(t, tc.peers, tc.groups)
			if err != nil {
				t.Fatalf("Failed to setup test account manager: %v", err)
			}

			ctx := context.Background()

			account, err := manager.Store.GetAccount(ctx, accountID)
			if err != nil {
				t.Fatalf("Failed to get account: %v", err)
			}

			peerChannels := make(map[string]chan *network_map.UpdateMessage)

			for peerID := range account.Peers {
				peerChannels[peerID] = updateManager.CreateChannel(ctx, peerID)
			}

			manager.UpdateAccountPeers(ctx, account.Id, types.UpdateReason{})

			for _, channel := range peerChannels {
				update := <-channel
				assert.Nil(t, update.Update.NetbirdConfig, "fan-out updates must not carry a NetbirdConfig; clients treat a config without relay as relay disabled and wipe their relay URLs")
				assert.Equal(t, tc.peers, len(update.Update.NetworkMap.RemotePeers))
				assert.Equal(t, tc.peers*2, len(update.Update.NetworkMap.FirewallRules))
			}
		})
	}
}

func TestToSyncResponse(t *testing.T) {
	_, ipnet, err := net.ParseCIDR("192.168.1.0/24")
	if err != nil {
		t.Fatal(err)
	}
	domainList, err := domain.FromStringList([]string{"example.com"})
	if err != nil {
		t.Fatal(err)
	}

	config := &config.Config{
		Signal: &config.Host{
			Proto:    "https",
			URI:      "signal.uri",
			Username: "",
			Password: "",
		},
		Stuns: []*config.Host{{URI: "stun.uri", Proto: config.UDP}},
		TURNConfig: &config.TURNConfig{
			Turns: []*config.Host{{URI: "turn.uri", Proto: config.UDP, Username: "turn-user", Password: "turn-pass"}},
		},
	}
	peer := &nbpeer.Peer{
		IP:         netip.MustParseAddr("192.168.1.1"),
		IPv6:       netip.MustParseAddr("fd00::1"),
		SSHEnabled: true,
		Key:        "peer-key",
		DNSLabel:   "peer1",
		SSHKey:     "peer1-ssh-key",
	}
	turnRelayToken := &grpc.Token{
		Payload:   "turn-user",
		Signature: "turn-pass",
	}
	networkMap := &types.NetworkMap{
		Network: &nmdata.Network{Net: *ipnet, Serial: 1000},
		Peers: []*nmdata.Peer{{
			IP:         netip.MustParseAddr("192.168.1.2"),
			IPv6:       netip.MustParseAddr("fd00::2"),
			Key:        "peer2-key",
			DNSLabel:   "peer2",
			SSHEnabled: true,
			SSHKey:     "peer2-ssh-key"}},
		OfflinePeers: []*nmdata.Peer{{
			IP:         netip.MustParseAddr("192.168.1.3"),
			IPv6:       netip.MustParseAddr("fd00::3"),
			Key:        "peer3-key",
			DNSLabel:   "peer3",
			SSHEnabled: true,
			SSHKey:     "peer3-ssh-key"}},
		Routes: []*nmdata.Route{
			{
				ID:          "route1",
				Network:     netip.MustParsePrefix("10.0.0.0/24"),
				Domains:     domainList,
				KeepRoute:   true,
				NetID:       "route1",
				Peer:        "peer1",
				NetworkType: 1,
				Masquerade:  true,
				Metric:      9999,
				Enabled:     true,
			},
		},
		DNSConfig: nbdns.Config{
			ServiceEnable: true,
			NameServerGroups: []*nbdns.NameServerGroup{
				{
					NameServers: []nbdns.NameServer{{
						IP:     netip.MustParseAddr("8.8.8.8"),
						NSType: nbdns.UDPNameServerType,
						Port:   nbdns.DefaultDNSPort,
					}},
					Primary:              true,
					Domains:              []string{"example.com"},
					Enabled:              true,
					SearchDomainsEnabled: true,
				},
				{
					ID: "ns1",
					NameServers: []nbdns.NameServer{{
						IP:     netip.MustParseAddr("1.1.1.1"),
						NSType: nbdns.UDPNameServerType,
						Port:   nbdns.DefaultDNSPort,
					}},
					Groups:               []string{"group1"},
					Primary:              true,
					Domains:              []string{"example.com"},
					Enabled:              true,
					SearchDomainsEnabled: true,
				},
			},
			CustomZones: []nbdns.CustomZone{{Domain: "example.com", Records: []nbdns.SimpleRecord{{Name: "example.com", Type: 1, Class: "IN", TTL: 60, RData: "100.64.0.1"}}}},
		},
		FirewallRules: []*types.FirewallRule{
			{PeerIP: "192.168.1.2", Direction: types.FirewallRuleDirectionIN, Action: string(types.PolicyTrafficActionAccept), Protocol: string(types.PolicyRuleProtocolTCP), Port: "80"},
		},
	}
	dnsName := "example.com"
	checks := []*nmdata.PostureChecks{
		{
			Checks: nmdata.ChecksDefinition{
				ProcessCheck: &nmdata.ProcessCheck{
					Processes: []nmdata.Process{{LinuxPath: "/usr/bin/netbird"}},
				},
			},
		},
	}
	dnsCache := &cache.DNSConfigCache{}
	accountSettings := &types.Settings{RoutingPeerDNSResolutionEnabled: true}
	response := grpc.ToSyncResponse(context.Background(), config, config.HttpConfig, config.DeviceAuthorizationFlow, types.TwinPeer(peer), turnRelayToken, turnRelayToken, networkMap, dnsName, checks, dnsCache, types.TwinAccountSettings(accountSettings), nil, []string{}, int64(dnsForwarderPort))

	assert.NotNil(t, response)
	// assert peer config
	assert.Equal(t, "192.168.1.1/24", response.PeerConfig.Address)
	assert.Equal(t, "peer1.example.com", response.PeerConfig.Fqdn)
	assert.Equal(t, true, response.PeerConfig.SshConfig.SshEnabled)
	// assert netbird config
	assert.Equal(t, "signal.uri", response.NetbirdConfig.Signal.Uri)
	assert.Equal(t, proto.HostConfig_HTTPS, response.NetbirdConfig.Signal.GetProtocol())
	assert.Equal(t, "stun.uri", response.NetbirdConfig.Stuns[0].Uri)
	assert.Equal(t, "turn.uri", response.NetbirdConfig.Turns[0].HostConfig.GetUri())
	assert.Equal(t, "turn-user", response.NetbirdConfig.Turns[0].User)
	assert.Equal(t, "turn-pass", response.NetbirdConfig.Turns[0].Password)
	// assert RemotePeers
	assert.Equal(t, 1, len(response.RemotePeers))
	assert.Equal(t, "192.168.1.2/32", response.RemotePeers[0].AllowedIps[0])
	assert.Equal(t, "peer2-key", response.RemotePeers[0].WgPubKey)
	assert.Equal(t, "peer2.example.com", response.RemotePeers[0].GetFqdn())
	assert.Equal(t, false, response.RemotePeers[0].GetSshConfig().GetSshEnabled())
	assert.Equal(t, []byte("peer2-ssh-key"), response.RemotePeers[0].GetSshConfig().GetSshPubKey())
	// assert network map
	assert.Equal(t, uint64(1000), response.NetworkMap.Serial)
	assert.Equal(t, "192.168.1.1/24", response.NetworkMap.PeerConfig.Address)
	assert.Equal(t, "peer1.example.com", response.NetworkMap.PeerConfig.Fqdn)
	assert.Equal(t, true, response.NetworkMap.PeerConfig.SshConfig.SshEnabled)
	// assert network map RemotePeers
	assert.Equal(t, 1, len(response.NetworkMap.RemotePeers))
	assert.Equal(t, "192.168.1.2/32", response.NetworkMap.RemotePeers[0].AllowedIps[0])
	assert.Equal(t, "peer2-key", response.NetworkMap.RemotePeers[0].WgPubKey)
	assert.Equal(t, "peer2.example.com", response.NetworkMap.RemotePeers[0].GetFqdn())
	assert.Equal(t, []byte("peer2-ssh-key"), response.NetworkMap.RemotePeers[0].GetSshConfig().GetSshPubKey())
	// assert network map OfflinePeers
	assert.Equal(t, 1, len(response.NetworkMap.OfflinePeers))
	assert.Equal(t, "192.168.1.3/32", response.NetworkMap.OfflinePeers[0].AllowedIps[0])
	assert.Equal(t, "peer3-key", response.NetworkMap.OfflinePeers[0].WgPubKey)
	assert.Equal(t, "peer3.example.com", response.NetworkMap.OfflinePeers[0].GetFqdn())
	assert.Equal(t, []byte("peer3-ssh-key"), response.NetworkMap.OfflinePeers[0].GetSshConfig().GetSshPubKey())
	// assert network map Routes
	assert.Equal(t, 1, len(response.NetworkMap.Routes))
	assert.Equal(t, "10.0.0.0/24", response.NetworkMap.Routes[0].Network)
	assert.Equal(t, "route1", response.NetworkMap.Routes[0].ID)
	assert.Equal(t, "peer1", response.NetworkMap.Routes[0].Peer)
	assert.Equal(t, "example.com", response.NetworkMap.Routes[0].Domains[0])
	assert.Equal(t, true, response.NetworkMap.Routes[0].KeepRoute)
	assert.Equal(t, true, response.NetworkMap.Routes[0].Masquerade)
	assert.Equal(t, int64(9999), response.NetworkMap.Routes[0].Metric)
	assert.Equal(t, int64(1), response.NetworkMap.Routes[0].NetworkType)
	assert.Equal(t, "route1", response.NetworkMap.Routes[0].NetID)
	// assert network map DNSConfig
	assert.Equal(t, true, response.NetworkMap.DNSConfig.ServiceEnable)
	//nolint
	assert.Equal(t, int64(dnsForwarderPort), response.NetworkMap.DNSConfig.ForwarderPort)
	assert.Equal(t, 1, len(response.NetworkMap.DNSConfig.CustomZones))
	assert.Equal(t, 2, len(response.NetworkMap.DNSConfig.NameServerGroups))
	// assert network map DNSConfig.CustomZones
	assert.Equal(t, "example.com", response.NetworkMap.DNSConfig.CustomZones[0].Domain)
	assert.Equal(t, 1, len(response.NetworkMap.DNSConfig.CustomZones[0].Records))
	assert.Equal(t, "example.com", response.NetworkMap.DNSConfig.CustomZones[0].Records[0].Name)
	assert.Equal(t, int64(1), response.NetworkMap.DNSConfig.CustomZones[0].Records[0].Type)
	assert.Equal(t, "IN", response.NetworkMap.DNSConfig.CustomZones[0].Records[0].Class)
	assert.Equal(t, int64(60), response.NetworkMap.DNSConfig.CustomZones[0].Records[0].TTL)
	assert.Equal(t, "100.64.0.1", response.NetworkMap.DNSConfig.CustomZones[0].Records[0].RData)
	// assert network map DNSConfig.NameServerGroups
	assert.Equal(t, true, response.NetworkMap.DNSConfig.NameServerGroups[0].Primary)
	assert.Equal(t, true, response.NetworkMap.DNSConfig.NameServerGroups[0].SearchDomainsEnabled)
	assert.Equal(t, "example.com", response.NetworkMap.DNSConfig.NameServerGroups[0].Domains[0])
	assert.Equal(t, "8.8.8.8", response.NetworkMap.DNSConfig.NameServerGroups[0].NameServers[0].GetIP())
	assert.Equal(t, int64(1), response.NetworkMap.DNSConfig.NameServerGroups[0].NameServers[0].GetNSType())
	assert.Equal(t, int64(53), response.NetworkMap.DNSConfig.NameServerGroups[0].NameServers[0].GetPort())
	// assert network map Firewall
	assert.Equal(t, 1, len(response.NetworkMap.FirewallRules))
	//nolint:staticcheck // testing backward-compatible field
	assert.Equal(t, "192.168.1.2", response.NetworkMap.FirewallRules[0].PeerIP)
	assert.Equal(t, proto.RuleDirection_IN, response.NetworkMap.FirewallRules[0].Direction)
	assert.Equal(t, proto.RuleAction_ACCEPT, response.NetworkMap.FirewallRules[0].Action)
	assert.Equal(t, proto.RuleProtocol_TCP, response.NetworkMap.FirewallRules[0].Protocol)
	assert.Equal(t, "80", response.NetworkMap.FirewallRules[0].Port)
	// assert posture checks
	assert.Equal(t, 1, len(response.Checks))
	assert.Equal(t, "/usr/bin/netbird", response.Checks[0].Files[0])
}

func Test_RegisterPeerByUser(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("The SQLite store is not properly supported by Windows yet")
	}

	dataDir := t.TempDir()
	s, cleanup, err := nbstore.NewTestStoreFromSQL(context.Background(), "testdata/extended-store.sql", dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	eventStore := &activity.InMemoryEventStore{}

	metrics, err := telemetry.NewDefaultAppMetrics(context.Background())
	assert.NoError(t, err)

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	settingsMockManager := settings.NewMockManager(ctrl)
	permissionsManager := permissions.NewManager(s)
	peerLiveness := peerlivenesstest.NewStarted(t, s)
	peersManager := peers.NewManager(s, peerLiveness)

	ctx := context.Background()

	cacheStore, err := nbcache.NewStore(ctx, 100*time.Millisecond, 300*time.Millisecond, 100)
	require.NoError(t, err)

	updateManager := update_channel.NewPeersUpdateManager(metrics)
	requestBuffer := NewAccountRequestBuffer(ctx, s)

	nmapStoreConfig, err := networkmapdb.NewNetworkMapDBStoreConfig().
		WithKind(nbstore.GetStoreEngineFromEnv()).
		WithSqliteDataDir(dataDir).
		WithPostgresDSNFromSQLStore(s).
		Finish()
	require.NoError(t, err)

	nmapDbStore, err := networkmapdbfactory.NewNetworkMapDBStore(
		context.Background(),
		nmapStoreConfig,
		&integrated_validator.MockIntegratedValidator{},
		settingsMockManager,
		nil,
		metrics.GetMeter(),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = nmapDbStore.Store.Close() })

	networkMapController := controller.NewController(ctx, s, metrics, updateManager, requestBuffer, MockIntegratedValidator{}, settingsMockManager, "netbird.cloud", ephemeral_manager.NewEphemeralManager(s, peers.NewManager(s, peerLiveness)), &config.Config{}, nmapDbStore)

	am, err := BuildManager(context.Background(), nil, s, networkMapController, job.NewJobManager(nil, s, peersManager), nil, "", eventStore, nil, false, MockIntegratedValidator{}, metrics, settingsMockManager, permissionsManager, false, cacheStore, peerLiveness)
	assert.NoError(t, err)

	existingAccountID := "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	existingUserID := "edafee4e-63fb-11ec-90d6-0242ac120003"

	_, err = s.GetAccount(context.Background(), existingAccountID)
	require.NoError(t, err)

	newPeer := &nbpeer.Peer{
		ID:        xid.New().String(),
		AccountID: existingAccountID,
		Key:       "newPeerKey",
		IP:        netip.AddrFrom4([4]byte{123, 123, 123, 123}),
		IPv6:      netip.MustParseAddr("fd00::7b:7b:7b:7b"),
		Meta: nbpeer.PeerSystemMeta{
			Hostname: "newPeer",
			GoOS:     "linux",
		},
		Name:       "newPeerName",
		DNSLabel:   "newPeer.test",
		UserID:     existingUserID,
		Status:     &nbpeer.PeerStatus{Connected: false, LastSeen: time.Now()},
		SSHEnabled: false,
		LastLogin:  util.ToPtr(time.Now()),
		ExtraDNSLabels: []string{
			"extraLabel1",
			"extraLabel2",
		},
	}

	addedPeer, _, _, _, err := am.AddPeer(context.Background(), "", "", existingUserID, newPeer, false)
	require.NoError(t, err)
	assert.Equal(t, newPeer.ExtraDNSLabels, addedPeer.ExtraDNSLabels)

	peer, err := s.GetPeerByPeerPubKey(context.Background(), nbstore.LockingStrengthNone, addedPeer.Key)
	require.NoError(t, err)
	assert.Equal(t, peer.AccountID, existingAccountID)
	assert.Equal(t, peer.UserID, existingUserID)
	assert.Equal(t, newPeer.ExtraDNSLabels, peer.ExtraDNSLabels)

	account, err := s.GetAccount(context.Background(), existingAccountID)
	require.NoError(t, err)
	assert.Contains(t, account.Peers, addedPeer.ID)
	assert.Equal(t, peer.Meta.Hostname, newPeer.Meta.Hostname)
	assert.Contains(t, account.Groups["cfefqs706sqkneg59g3g"].Peers, addedPeer.ID)
	assert.Contains(t, account.Groups["cfefqs706sqkneg59g4g"].Peers, addedPeer.ID)

	assert.Equal(t, uint64(1), account.Network.Serial)

	lastLogin, err := time.Parse("2006-01-02T15:04:05Z", "0001-01-01T00:00:00Z")
	assert.NoError(t, err)
	assert.NotEqual(t, lastLogin, account.Users[existingUserID].GetLastLogin())
}

func Test_RegisterPeerBySetupKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("The SQLite store is not properly supported by Windows yet")
	}

	dataDir := t.TempDir()
	s, cleanup, err := nbstore.NewTestStoreFromSQL(context.Background(), "testdata/extended-store.sql", dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	eventStore := &activity.InMemoryEventStore{}

	metrics, err := telemetry.NewDefaultAppMetrics(context.Background())
	assert.NoError(t, err)

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	settingsMockManager := settings.NewMockManager(ctrl)
	settingsMockManager.
		EXPECT().
		GetExtraSettings(gomock.Any(), gomock.Any()).
		Return(&types.ExtraSettings{}, nil).
		AnyTimes()
	permissionsManager := permissions.NewManager(s)
	peerLiveness := peerlivenesstest.NewStarted(t, s)
	peersManager := peers.NewManager(s, peerLiveness)

	ctx := context.Background()

	cacheStore, err := nbcache.NewStore(ctx, 100*time.Millisecond, 300*time.Millisecond, 100)
	require.NoError(t, err)

	updateManager := update_channel.NewPeersUpdateManager(metrics)
	requestBuffer := NewAccountRequestBuffer(ctx, s)

	nmapStoreConfig, err := networkmapdb.NewNetworkMapDBStoreConfig().
		WithKind(nbstore.GetStoreEngineFromEnv()).
		WithSqliteDataDir(dataDir).
		WithPostgresDSNFromSQLStore(s).
		Finish()
	require.NoError(t, err)

	nmapDbStore, err := networkmapdbfactory.NewNetworkMapDBStore(
		context.Background(),
		nmapStoreConfig,
		&integrated_validator.MockIntegratedValidator{},
		settingsMockManager,
		nil,
		metrics.GetMeter(),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = nmapDbStore.Store.Close() })

	networkMapController := controller.NewController(ctx, s, metrics, updateManager, requestBuffer, MockIntegratedValidator{}, settingsMockManager, "netbird.cloud", ephemeral_manager.NewEphemeralManager(s, peers.NewManager(s, peerLiveness)), &config.Config{}, nmapDbStore)

	am, err := BuildManager(context.Background(), nil, s, networkMapController, job.NewJobManager(nil, s, peersManager), nil, "", eventStore, nil, false, MockIntegratedValidator{}, metrics, settingsMockManager, permissionsManager, false, cacheStore, peerLiveness)
	assert.NoError(t, err)

	existingAccountID := "bf1c8084-ba50-4ce7-9439-34653001fc3b"

	_, err = s.GetAccount(context.Background(), existingAccountID)
	require.NoError(t, err)

	newPeerTemplate := &nbpeer.Peer{
		AccountID: existingAccountID,
		UserID:    "",
		IP:        netip.AddrFrom4([4]byte{123, 123, 123, 123}),
		IPv6:      netip.MustParseAddr("fd00::7b:7b:7b:7b"),
		Meta: nbpeer.PeerSystemMeta{
			Hostname: "newPeer",
			GoOS:     "linux",
		},
		Name:       "newPeerName",
		DNSLabel:   "newPeer.test",
		Status:     &nbpeer.PeerStatus{Connected: false, LastSeen: time.Now()},
		SSHEnabled: false,
		ExtraDNSLabels: []string{
			"extraLabel1",
			"extraLabel2",
		},
	}

	testCases := []struct {
		name                      string
		existingSetupKeyID        string
		expectedGroupIDsInAccount []string
		expectAddPeerError        bool
		errorType                 status.Type
		expectedErrorMsgSubstring string
	}{
		{
			name:                      "Successful registration with setup key allowing extra DNS labels",
			existingSetupKeyID:        "A2C8E62B-38F5-4553-B31E-DD66C696CEBD",
			expectAddPeerError:        false,
			expectedGroupIDsInAccount: []string{"cfefqs706sqkneg59g2g", "cfefqs706sqkneg59g4g"},
		},
		{
			name:                      "Failed registration with setup key not allowing extra DNS labels",
			existingSetupKeyID:        "A2C8E62B-38F5-4553-B31E-DD66C696CEBB",
			expectAddPeerError:        true,
			errorType:                 status.PreconditionFailed,
			expectedErrorMsgSubstring: "setup key doesn't allow extra DNS labels",
		},
		{
			name:                      "Absent setup key",
			existingSetupKeyID:        "AAAAAAAA-38F5-4553-B31E-DD66C696CEBB",
			expectAddPeerError:        true,
			errorType:                 status.PermissionDenied,
			expectedErrorMsgSubstring: "couldn't add peer: setup key is invalid",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			currentPeer := &nbpeer.Peer{
				ID:             xid.New().String(),
				AccountID:      newPeerTemplate.AccountID,
				Key:            "newPeerKey_" + xid.New().String(),
				UserID:         newPeerTemplate.UserID,
				IP:             newPeerTemplate.IP,
				Meta:           newPeerTemplate.Meta,
				Name:           newPeerTemplate.Name,
				DNSLabel:       newPeerTemplate.DNSLabel,
				Status:         &nbpeer.PeerStatus{Connected: false, LastSeen: time.Now()},
				SSHEnabled:     newPeerTemplate.SSHEnabled,
				ExtraDNSLabels: newPeerTemplate.ExtraDNSLabels,
			}

			addedPeer, _, _, _, err := am.AddPeer(context.Background(), "", tc.existingSetupKeyID, "", currentPeer, false)

			if tc.expectAddPeerError {
				require.Error(t, err, "Expected an error when adding peer with setup key: %s", tc.existingSetupKeyID)
				assert.Contains(t, err.Error(), tc.expectedErrorMsgSubstring, "Error message mismatch")
				e, ok := status.FromError(err)
				if !ok {
					t.Fatal("Failed to map error")
				}
				assert.Equal(t, e.Type(), tc.errorType)
				return
			}

			require.NoError(t, err, "Expected no error when adding peer with setup key: %s", tc.existingSetupKeyID)
			assert.NotNil(t, addedPeer, "addedPeer should not be nil on success")
			assert.Equal(t, currentPeer.ExtraDNSLabels, addedPeer.ExtraDNSLabels, "ExtraDNSLabels mismatch")

			peerFromStore, err := s.GetPeerByPeerPubKey(context.Background(), nbstore.LockingStrengthNone, currentPeer.Key)
			require.NoError(t, err, "Failed to get peer by pub key: %s", currentPeer.Key)
			assert.Equal(t, existingAccountID, peerFromStore.AccountID, "AccountID mismatch for peer from store")
			assert.Equal(t, currentPeer.ExtraDNSLabels, peerFromStore.ExtraDNSLabels, "ExtraDNSLabels mismatch for peer from store")
			assert.Equal(t, addedPeer.ID, peerFromStore.ID, "Peer ID mismatch between addedPeer and peerFromStore")

			account, err := s.GetAccount(context.Background(), existingAccountID)
			require.NoError(t, err, "Failed to get account: %s", existingAccountID)
			assert.Contains(t, account.Peers, addedPeer.ID, "Peer ID not found in account.Peers")

			for _, groupID := range tc.expectedGroupIDsInAccount {
				require.NotNil(t, account.Groups[groupID], "Group %s not found in account", groupID)
				assert.Contains(t, account.Groups[groupID].Peers, addedPeer.ID, "Peer ID %s not found in group %s", addedPeer.ID, groupID)
			}

			assert.Equal(t, uint64(1), account.Network.Serial, "Network.Serial mismatch; this assumes specific initial state or increment logic.")

			hashedKey := sha256.Sum256([]byte(tc.existingSetupKeyID))
			encodedHashedKey := b64.StdEncoding.EncodeToString(hashedKey[:])

			setupKeyData, ok := account.SetupKeys[encodedHashedKey]
			require.True(t, ok, "Setup key data not found in account.SetupKeys for key ID %s (encoded: %s)", tc.existingSetupKeyID, encodedHashedKey)

			var zeroTime time.Time
			assert.NotEqual(t, zeroTime, setupKeyData.LastUsed, "Setup key LastUsed time should have been updated and not be zero.")

			assert.Equal(t, 1, setupKeyData.UsedTimes, "Setup key UsedTimes should be 1 after first use.")
		})
	}

}

func Test_RegisterPeerRollbackOnFailure(t *testing.T) {
	engine := os.Getenv("NETBIRD_STORE_ENGINE")
	if engine == "sqlite" || engine == "" {
		t.Skip("Skipping test because store is not respecting foreign keys")
	}
	if runtime.GOOS == "windows" {
		t.Skip("The SQLite store is not properly supported by Windows yet")
	}

	dataDir := t.TempDir()
	s, cleanup, err := nbstore.NewTestStoreFromSQL(context.Background(), "testdata/extended-store.sql", dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	eventStore := &activity.InMemoryEventStore{}

	metrics, err := telemetry.NewDefaultAppMetrics(context.Background())
	assert.NoError(t, err)

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	settingsMockManager := settings.NewMockManager(ctrl)

	permissionsManager := permissions.NewManager(s)
	peerLiveness := peerlivenesstest.NewStarted(t, s)
	peersManager := peers.NewManager(s, peerLiveness)

	ctx := context.Background()

	cacheStore, err := nbcache.NewStore(ctx, 100*time.Millisecond, 300*time.Millisecond, 100)
	require.NoError(t, err)

	updateManager := update_channel.NewPeersUpdateManager(metrics)
	requestBuffer := NewAccountRequestBuffer(ctx, s)

	nmapStoreConfig, err := networkmapdb.NewNetworkMapDBStoreConfig().
		WithKind(nbstore.GetStoreEngineFromEnv()).
		WithSqliteDataDir(dataDir).
		WithPostgresDSNFromSQLStore(s).
		Finish()
	require.NoError(t, err)

	nmapDbStore, err := networkmapdbfactory.NewNetworkMapDBStore(
		context.Background(),
		nmapStoreConfig,
		&integrated_validator.MockIntegratedValidator{},
		settingsMockManager,
		nil,
		metrics.GetMeter(),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = nmapDbStore.Store.Close() })

	networkMapController := controller.NewController(ctx, s, metrics, updateManager, requestBuffer, MockIntegratedValidator{}, settingsMockManager, "netbird.cloud", ephemeral_manager.NewEphemeralManager(s, peers.NewManager(s, peerLiveness)), &config.Config{}, nmapDbStore)

	am, err := BuildManager(context.Background(), nil, s, networkMapController, job.NewJobManager(nil, s, peersManager), nil, "", eventStore, nil, false, MockIntegratedValidator{}, metrics, settingsMockManager, permissionsManager, false, cacheStore, peerLiveness)
	assert.NoError(t, err)

	existingAccountID := "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	faultyKey := "A2C8E62B-38F5-4553-B31E-DD66C696CEBC"

	_, err = s.GetAccount(context.Background(), existingAccountID)
	require.NoError(t, err)

	newPeer := &nbpeer.Peer{
		ID:        xid.New().String(),
		AccountID: existingAccountID,
		Key:       "newPeerKey",
		UserID:    "",
		IP:        netip.AddrFrom4([4]byte{123, 123, 123, 123}),
		IPv6:      netip.MustParseAddr("fd00::7b:7b:7b:7b"),
		Meta: nbpeer.PeerSystemMeta{
			Hostname: "newPeer",
			GoOS:     "linux",
		},
		Name:       "newPeerName",
		DNSLabel:   "newPeer.test",
		Status:     &nbpeer.PeerStatus{Connected: false, LastSeen: time.Now()},
		SSHEnabled: false,
	}

	_, _, _, _, err = am.AddPeer(context.Background(), "", faultyKey, "", newPeer, false)
	require.Error(t, err)

	_, err = s.GetPeerByPeerPubKey(context.Background(), nbstore.LockingStrengthNone, newPeer.Key)
	require.Error(t, err)

	account, err := s.GetAccount(context.Background(), existingAccountID)
	require.NoError(t, err)
	assert.NotContains(t, account.Peers, newPeer.ID)
	assert.NotContains(t, account.Groups["cfefqs706sqkneg59g3g"].Peers, newPeer.ID)
	assert.NotContains(t, account.Groups["cfefqs706sqkneg59g4g"].Peers, newPeer.ID)

	assert.Equal(t, uint64(0), account.Network.Serial)

	lastUsed, err := time.Parse("2006-01-02T15:04:05Z", "0001-01-01T00:00:00Z")
	assert.NoError(t, err)

	hashedKey := sha256.Sum256([]byte(faultyKey))
	encodedHashedKey := b64.StdEncoding.EncodeToString(hashedKey[:])
	assert.Equal(t, lastUsed, account.SetupKeys[encodedHashedKey].GetLastUsed().UTC())
	assert.Equal(t, 0, account.SetupKeys[encodedHashedKey].UsedTimes)
}

func Test_LoginPeer(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("The SQLite store is not properly supported by Windows yet")
	}

	dataDir := t.TempDir()
	s, cleanup, err := nbstore.NewTestStoreFromSQL(context.Background(), "testdata/extended-store.sql", dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	eventStore := &activity.InMemoryEventStore{}

	metrics, err := telemetry.NewDefaultAppMetrics(context.Background())
	assert.NoError(t, err)

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	settingsMockManager := settings.NewMockManager(ctrl)
	settingsMockManager.
		EXPECT().
		GetExtraSettings(gomock.Any(), gomock.Any()).
		Return(&types.ExtraSettings{}, nil).
		AnyTimes()
	permissionsManager := permissions.NewManager(s)
	peerLiveness := peerlivenesstest.NewStarted(t, s)
	peersManager := peers.NewManager(s, peerLiveness)

	ctx := context.Background()

	cacheStore, err := nbcache.NewStore(ctx, 100*time.Millisecond, 300*time.Millisecond, 100)
	require.NoError(t, err)

	updateManager := update_channel.NewPeersUpdateManager(metrics)
	requestBuffer := NewAccountRequestBuffer(ctx, s)

	nmapStoreConfig, err := networkmapdb.NewNetworkMapDBStoreConfig().
		WithKind(nbstore.GetStoreEngineFromEnv()).
		WithSqliteDataDir(dataDir).
		WithPostgresDSNFromSQLStore(s).
		Finish()
	require.NoError(t, err)

	nmapDbStore, err := networkmapdbfactory.NewNetworkMapDBStore(
		context.Background(),
		nmapStoreConfig,
		&integrated_validator.MockIntegratedValidator{},
		settingsMockManager,
		nil,
		metrics.GetMeter(),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = nmapDbStore.Store.Close() })

	networkMapController := controller.NewController(ctx, s, metrics, updateManager, requestBuffer, MockIntegratedValidator{}, settingsMockManager, "netbird.cloud", ephemeral_manager.NewEphemeralManager(s, peers.NewManager(s, peerLiveness)), &config.Config{}, nmapDbStore)

	am, err := BuildManager(context.Background(), nil, s, networkMapController, job.NewJobManager(nil, s, peersManager), nil, "", eventStore, nil, false, MockIntegratedValidator{}, metrics, settingsMockManager, permissionsManager, false, cacheStore, peerLiveness)
	assert.NoError(t, err)

	existingAccountID := "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	_, err = s.GetAccount(context.Background(), existingAccountID)
	require.NoError(t, err, "Failed to get existing account, check testdata/extended-store.sql. Account ID: %s", existingAccountID)

	baseMeta := nbpeer.PeerSystemMeta{
		Hostname: "loginPeerHost",
		GoOS:     "linux",
	}

	newPeerTemplate := &nbpeer.Peer{
		AccountID: existingAccountID,
		UserID:    "",
		IP:        netip.AddrFrom4([4]byte{123, 123, 123, 123}),
		IPv6:      netip.MustParseAddr("fd00::7b:7b:7b:7b"),
		Meta: nbpeer.PeerSystemMeta{
			Hostname: "newPeer",
			GoOS:     "linux",
		},
		Name:       "newPeerName",
		DNSLabel:   "newPeer.test",
		Status:     &nbpeer.PeerStatus{Connected: false, LastSeen: time.Now()},
		SSHEnabled: false,
		ExtraDNSLabels: []string{
			"extraLabel1",
			"extraLabel2",
		},
	}

	testCases := []struct {
		name                         string
		setupKey                     string
		expectExtraDNSLabelsMismatch bool
		extraDNSLabels               []string
		expectLoginError             bool
		expectedErrorMsgSubstring    string
	}{
		{
			name:             "Successful login with setup key",
			setupKey:         "A2C8E62B-38F5-4553-B31E-DD66C696CEBD",
			expectLoginError: false,
		},
		{
			name:                         "Successful login with setup key with DNS labels mismatch",
			setupKey:                     "A2C8E62B-38F5-4553-B31E-DD66C696CEBD",
			expectExtraDNSLabelsMismatch: true,
			extraDNSLabels:               []string{"anotherLabel1", "anotherLabel2"},
			expectLoginError:             false,
		},
		{
			name:                         "Failed login with setup key not allowing extra DNS labels",
			setupKey:                     "A2C8E62B-38F5-4553-B31E-DD66C696CEBB",
			expectExtraDNSLabelsMismatch: true,
			extraDNSLabels:               []string{"anotherLabel1", "anotherLabel2"},
			expectLoginError:             true,
			expectedErrorMsgSubstring:    "setup key doesn't allow extra DNS labels",
		},
	}

	for _, tc := range testCases {
		currentWireGuardPubKey := "testPubKey_" + xid.New().String()

		t.Run(tc.name, func(t *testing.T) {
			upperKey := strings.ToUpper(tc.setupKey)
			hashedKey := sha256.Sum256([]byte(upperKey))
			encodedHashedKey := b64.StdEncoding.EncodeToString(hashedKey[:])
			sk, err := s.GetSetupKeyBySecret(context.Background(), nbstore.LockingStrengthUpdate, encodedHashedKey)
			require.NoError(t, err, "Failed to get setup key %s from storage", tc.setupKey)

			currentPeer := &nbpeer.Peer{
				ID:         xid.New().String(),
				AccountID:  newPeerTemplate.AccountID,
				Key:        currentWireGuardPubKey,
				UserID:     newPeerTemplate.UserID,
				IP:         newPeerTemplate.IP,
				Meta:       newPeerTemplate.Meta,
				Name:       newPeerTemplate.Name,
				DNSLabel:   newPeerTemplate.DNSLabel,
				Status:     &nbpeer.PeerStatus{Connected: false, LastSeen: time.Now()},
				SSHEnabled: newPeerTemplate.SSHEnabled,
			}
			// add peer manually to bypass creation during login stage
			if sk.AllowExtraDNSLabels {
				currentPeer.ExtraDNSLabels = newPeerTemplate.ExtraDNSLabels
			}
			_, _, _, _, err = am.AddPeer(context.Background(), "", tc.setupKey, "", currentPeer, false)
			require.NoError(t, err, "Expected no error when adding peer with setup key: %s", tc.setupKey)

			loginInput := types.PeerLogin{
				WireGuardPubKey: currentWireGuardPubKey,
				SSHKey:          "test-ssh-key",
				Meta:            baseMeta,
				UserID:          "",
				SetupKey:        tc.setupKey,
				ConnectionIP:    net.ParseIP("192.0.2.100"),
			}

			if tc.expectExtraDNSLabelsMismatch {
				loginInput.ExtraDNSLabels = tc.extraDNSLabels
			}

			loggedinPeer, network, postureChecks, _, loginErr := am.LoginPeer(context.Background(), loginInput)
			if tc.expectLoginError {
				require.Error(t, loginErr, "Expected an error during LoginPeer with setup key: %s", tc.setupKey)
				assert.Contains(t, loginErr.Error(), tc.expectedErrorMsgSubstring, "Error message mismatch")
				assert.Nil(t, loggedinPeer, "LoggedinPeer should be nil on error")
				assert.Nil(t, network, "Network should be nil on error")
				assert.Nil(t, postureChecks, "PostureChecks should be empty or nil on error")
				return
			}

			require.NoError(t, loginErr, "Expected no error during LoginPeer with setup key: %s", tc.setupKey)
			assert.NotNil(t, loggedinPeer, "loggedinPeer should not be nil on success")
			if tc.expectExtraDNSLabelsMismatch {
				assert.NotEqual(t, tc.extraDNSLabels, loggedinPeer.ExtraDNSLabels, "ExtraDNSLabels should not match on loggedinPeer")
				assert.Equal(t, currentPeer.ExtraDNSLabels, loggedinPeer.ExtraDNSLabels, "ExtraDNSLabels mismatch on loggedinPeer")
			} else {
				assert.Equal(t, currentPeer.ExtraDNSLabels, loggedinPeer.ExtraDNSLabels, "ExtraDNSLabels mismatch on loggedinPeer")
			}
			assert.NotNil(t, network, "network should not be nil on success")

			assert.Equal(t, existingAccountID, loggedinPeer.AccountID, "AccountID mismatch for logged peer")

			peerFromStore, err := s.GetPeerByPeerPubKey(context.Background(), nbstore.LockingStrengthNone, loginInput.WireGuardPubKey)
			require.NoError(t, err, "Failed to get peer by pub key: %s", loginInput.WireGuardPubKey)
			assert.Equal(t, existingAccountID, peerFromStore.AccountID, "AccountID mismatch for peer from store")
			assert.Equal(t, loggedinPeer.ID, peerFromStore.ID, "Peer ID mismatch between loggedinPeer and peerFromStore")
		})
	}
}

func TestPeerAccountPeersUpdate(t *testing.T) {
	runPeerUpdateTest(t, func(t *testing.T) {
		manager, updateManager, account, peer1, peer2, peer3 := setupNetworkMapTest(t)

		err := manager.DeletePolicy(context.Background(), account.Id, account.Policies[0].ID, userID)
		require.NoError(t, err)

		g := []*types.Group{
			{
				ID:    "groupA",
				Name:  "GroupA",
				Peers: []string{peer1.ID, peer2.ID, peer3.ID},
			},
			{
				ID:    "groupB",
				Name:  "GroupB",
				Peers: []string{},
			},
			{
				ID:    "groupC",
				Name:  "GroupC",
				Peers: []string{},
			},
		}
		for _, group := range g {
			err = manager.CreateGroup(context.Background(), account.Id, userID, group)
			require.NoError(t, err)
		}

		// create a user with auto groups
		_, err = manager.SaveOrAddUsers(context.Background(), account.Id, userID, []*types.User{
			{
				Id:         "regularUser1",
				AccountID:  account.Id,
				Role:       types.UserRoleAdmin,
				Issued:     types.UserIssuedAPI,
				AutoGroups: []string{"groupA"},
			},
			{
				Id:         "regularUser2",
				AccountID:  account.Id,
				Role:       types.UserRoleAdmin,
				Issued:     types.UserIssuedAPI,
				AutoGroups: []string{"groupB"},
			},
			{
				Id:         "regularUser3",
				AccountID:  account.Id,
				Role:       types.UserRoleAdmin,
				Issued:     types.UserIssuedAPI,
				AutoGroups: []string{"groupC"},
			},
		}, true)
		require.NoError(t, err)

		var peer4 *nbpeer.Peer
		var peer5 *nbpeer.Peer
		var peer6 *nbpeer.Peer

		updMsg := updateManager.CreateChannel(context.Background(), peer1.ID)
		t.Cleanup(func() {
			updateManager.CloseChannel(context.Background(), peer1.ID)
		})

		// Adding peer to unlinked group should not update account peers and not send peer update
		step(t, "adding peer to unlinked group", func(t *testing.T) {
			settleAffectedUpdates(updMsg)
			done := make(chan struct{})
			go func() {
				peerShouldNotReceiveUpdate(t, updMsg)
				close(done)
			}()

			key, err := wgtypes.GeneratePrivateKey()
			require.NoError(t, err)

			expectedPeerKey := key.PublicKey().String()
			peer4, _, _, _, err = manager.AddPeer(context.Background(), "", "", "regularUser1", &nbpeer.Peer{
				Key:  expectedPeerKey,
				Meta: nbpeer.PeerSystemMeta{Hostname: expectedPeerKey},
			}, false)
			require.NoError(t, err)

			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("timeout waiting for peerShouldNotReceiveUpdate")
			}
		})

		// Deleting peer with unlinked group should not update account peers and not send peer update
		step(t, "deleting peer with unlinked group", func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				peerShouldNotReceiveUpdate(t, updMsg)
				close(done)
			}()

			err = manager.DeletePeer(context.Background(), account.Id, peer4.ID, userID)
			require.NoError(t, err)

			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("timeout waiting for peerShouldNotReceiveUpdate")
			}
		})

		// Updating peer label should update account peers and send peer update
		step(t, "updating peer label", func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				peerShouldReceiveUpdate(t, updMsg)
				close(done)
			}()

			peer1.Name = "peer-1"
			_, err = manager.UpdatePeer(context.Background(), account.Id, userID, peer1)
			require.NoError(t, err)

			select {
			case <-done:
			case <-time.After(peerUpdateTimeout):
				t.Error("timeout waiting for peerShouldReceiveUpdate")
			}
		})

		step(t, "validator requires update", func(t *testing.T) {
			requireUpdateFunc := func(_ context.Context, update *nbpeer.Peer, peer *nbpeer.Peer, userID string, accountID string, dnsDomain string, peersGroup []string, extraSettings *types.ExtraSettings) (*nbpeer.Peer, bool, error) {
				return update, true, nil
			}

			manager.integratedPeerValidator = MockIntegratedValidator{ValidatePeerFunc: requireUpdateFunc}
			done := make(chan struct{})
			go func() {
				peerShouldReceiveUpdate(t, updMsg)
				close(done)
			}()

			_, err = manager.UpdatePeer(context.Background(), account.Id, userID, peer1)
			require.NoError(t, err)

			select {
			case <-done:
			case <-time.After(peerUpdateTimeout):
				t.Error("timeout waiting for peerShouldReceiveUpdate")
			}
		})

		// Adding peer to group linked with policy should update account peers and send peer update
		step(t, "adding peer to group linked with policy", func(t *testing.T) {
			_, err = manager.SavePolicy(context.Background(), account.Id, userID, &types.Policy{
				AccountID: account.Id,
				Enabled:   true,
				Rules: []*types.PolicyRule{
					{
						Enabled:       true,
						Sources:       []string{"groupA"},
						Destinations:  []string{"groupA"},
						Bidirectional: true,
						Action:        types.PolicyTrafficActionAccept,
					},
				},
			}, true)
			require.NoError(t, err)

			done := make(chan struct{})
			go func() {
				peerShouldReceiveUpdate(t, updMsg)
				close(done)
			}()

			key, err := wgtypes.GeneratePrivateKey()
			require.NoError(t, err)

			expectedPeerKey := key.PublicKey().String()
			peer4, _, _, _, err = manager.AddPeer(context.Background(), "", "", "regularUser1", &nbpeer.Peer{
				Key:                    expectedPeerKey,
				LoginExpirationEnabled: true,
				Meta:                   nbpeer.PeerSystemMeta{Hostname: expectedPeerKey},
			}, false)
			require.NoError(t, err)

			select {
			case <-done:
			case <-time.After(peerUpdateTimeout):
				t.Error("timeout waiting for peerShouldReceiveUpdate")
			}
		})

		// Deleting peer with linked group to policy should update account peers and send peer update
		step(t, "deleting peer with linked group to policy", func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				peerShouldReceiveUpdate(t, updMsg)
				close(done)
			}()

			err = manager.DeletePeer(context.Background(), account.Id, peer4.ID, userID)
			require.NoError(t, err)

			select {
			case <-done:
			case <-time.After(peerUpdateTimeout):
				t.Error("timeout waiting for peerShouldReceiveUpdate")
			}
		})

		// drain any buffered updates from previous subtests
		drainPeerUpdates(updMsg)

		// Adding peer to group linked with route should update peers in that group, not unrelated peers
		step(t, "adding peer to group linked with route", func(t *testing.T) {
			route := nbroute.Route{
				ID:          "testingRoute1",
				Network:     netip.MustParsePrefix("100.65.250.202/32"),
				NetID:       "superNet",
				NetworkType: nbroute.IPv4Network,
				PeerGroups:  []string{"groupB"},
				Description: "super",
				Masquerade:  false,
				Metric:      9999,
				Enabled:     true,
				Groups:      []string{"groupB"},
			}

			_, err := manager.CreateRoute(
				context.Background(), account.Id, route.Network, route.NetworkType, route.Domains, route.Peer,
				route.PeerGroups, route.Description, route.NetID, route.Masquerade, route.Metric,
				route.Groups, []string{}, true, userID, route.KeepRoute, route.SkipAutoApply,
			)
			require.NoError(t, err)

			settleAffectedUpdates(updMsg)
			done := make(chan struct{})
			go func() {
				peerShouldNotReceiveUpdate(t, updMsg)
				close(done)
			}()

			key, err := wgtypes.GeneratePrivateKey()
			require.NoError(t, err)

			expectedPeerKey := key.PublicKey().String()
			peer5, _, _, _, err = manager.AddPeer(context.Background(), "", "", "regularUser2", &nbpeer.Peer{
				Key:                    expectedPeerKey,
				LoginExpirationEnabled: true,
				Meta:                   nbpeer.PeerSystemMeta{Hostname: expectedPeerKey},
			}, false)
			require.NoError(t, err)

			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("timeout waiting for peerShouldNotReceiveUpdate")
			}
		})

		// Deleting peer with linked group to route should update peers in that group, not unrelated peers
		step(t, "deleting peer with linked group to route", func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				peerShouldNotReceiveUpdate(t, updMsg)
				close(done)
			}()

			err = manager.DeletePeer(context.Background(), account.Id, peer5.ID, userID)
			require.NoError(t, err)

			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("timeout waiting for peerShouldNotReceiveUpdate")
			}
		})

		// Adding peer to group linked with name server group should update peers in that group, not unrelated peers
		step(t, "adding peer to group linked with name server group", func(t *testing.T) {
			_, err = manager.CreateNameServerGroup(
				context.Background(), account.Id, "nsGroup", "nsGroup", []nbdns.NameServer{{
					IP:     netip.MustParseAddr("1.1.1.1"),
					NSType: nbdns.UDPNameServerType,
					Port:   nbdns.DefaultDNSPort,
				}},
				[]string{"groupC"},
				true, []string{}, true, userID, false,
			)
			require.NoError(t, err)

			settleAffectedUpdates(updMsg)
			done := make(chan struct{})
			go func() {
				peerShouldNotReceiveUpdate(t, updMsg)
				close(done)
			}()

			key, err := wgtypes.GeneratePrivateKey()
			require.NoError(t, err)

			expectedPeerKey := key.PublicKey().String()
			peer6, _, _, _, err = manager.AddPeer(context.Background(), "", "", "regularUser3", &nbpeer.Peer{
				Key:                    expectedPeerKey,
				LoginExpirationEnabled: true,
				Meta:                   nbpeer.PeerSystemMeta{Hostname: expectedPeerKey},
			}, false)
			require.NoError(t, err)

			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("timeout waiting for peerShouldNotReceiveUpdate")
			}
		})

		// Deleting peer with linked group to name server group should update peers in that group, not unrelated peers
		step(t, "deleting peer with linked group to name server group", func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				peerShouldNotReceiveUpdate(t, updMsg)
				close(done)
			}()

			err = manager.DeletePeer(context.Background(), account.Id, peer6.ID, userID)
			require.NoError(t, err)

			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("timeout waiting for peerShouldNotReceiveUpdate")
			}
		})
	})
}

func Test_DeletePeer(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	// account with an admin and a regular user
	accountID := "test_account"
	adminUser := "account_creator"
	account := newAccountWithId(context.Background(), accountID, adminUser, "", "", "", false)
	account.Peers = map[string]*nbpeer.Peer{
		"peer1": {
			ID:        "peer1",
			AccountID: accountID,
			Key:       "key1",
			IP:        netip.AddrFrom4([4]byte{1, 1, 1, 1}),
			IPv6:      netip.MustParseAddr("fd00::1"),
			DNSLabel:  "peer1.test",
		},
		"peer2": {
			ID:        "peer2",
			AccountID: accountID,
			Key:       "key2",
			IP:        netip.AddrFrom4([4]byte{2, 2, 2, 2}),
			IPv6:      netip.MustParseAddr("fd00::2"),
			DNSLabel:  "peer2.test",
		},
	}
	account.Groups = map[string]*types.Group{
		"group1": {
			ID:    "group1",
			Name:  "Group1",
			Peers: []string{"peer1", "peer2"},
		},
	}

	err := manager.Store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatal(err)
		return
	}

	err = manager.DeletePeer(context.Background(), accountID, "peer1", adminUser)
	if err != nil {
		t.Fatalf("DeletePeer failed: %v", err)
	}

	_, err = manager.GetPeer(context.Background(), accountID, "peer1", adminUser)
	assert.Error(t, err)

	group, err := manager.GetGroup(context.Background(), accountID, "group1", adminUser)
	assert.NoError(t, err)
	assert.NotContains(t, group.Peers, "peer1")

}

func Test_IsUniqueConstraintError(t *testing.T) {
	tests := []struct {
		name   string
		engine types.Engine
	}{
		{
			name:   "PostgreSQL uniqueness error",
			engine: types.PostgresStoreEngine,
		},
		{
			name:   "SQLite uniqueness error",
			engine: types.SqliteStoreEngine,
		},
	}

	peer := &nbpeer.Peer{
		ID:        "test-peer-id",
		AccountID: "bf1c8084-ba50-4ce7-9439-34653001fc3b",
		DNSLabel:  "test-peer-dns-label",
		Status: &nbpeer.PeerStatus{
			LastSeen: time.Now(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("NETBIRD_STORE_ENGINE", string(tt.engine))
			s, cleanup, err := nbstore.NewTestStoreFromSQL(context.Background(), "testdata/extended-store.sql", t.TempDir())
			if err != nil {
				t.Fatalf("Error when creating store: %s", err)
			}
			t.Cleanup(cleanup)

			err = s.AddPeerToAccount(context.Background(), peer)
			assert.NoError(t, err)

			err = s.AddPeerToAccount(context.Background(), peer)
			result := isUniqueConstraintError(err)
			assert.True(t, result)
		})
	}
}

func Test_AddPeer(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	accountID := "testaccount"
	userID := "testuser"

	_, err := createAccount(manager, accountID, userID, "domain.com")
	if err != nil {
		t.Fatalf("error creating account: %v", err)
		return
	}

	setupKey, err := manager.CreateSetupKey(context.Background(), accountID, "test-key", types.SetupKeyReusable, time.Hour, nil, 10000, userID, false, false)
	if err != nil {
		t.Fatal("error creating setup key")
		return
	}

	const totalPeers = 300

	var wg sync.WaitGroup
	errs := make(chan error, totalPeers)
	start := make(chan struct{})
	for i := 0; i < totalPeers; i++ {
		wg.Add(1)

		go func(i int) {
			defer wg.Done()

			newPeer := &nbpeer.Peer{
				AccountID: accountID,
				Key:       "key" + strconv.Itoa(i),
				Meta:      nbpeer.PeerSystemMeta{Hostname: "peer" + strconv.Itoa(i), GoOS: "linux"},
			}

			<-start

			_, _, _, _, err := manager.AddPeer(context.Background(), "", setupKey.Key, "", newPeer, false)
			if err != nil {
				errs <- fmt.Errorf("AddPeer failed for peer %d: %w", i, err)
				return
			}

		}(i)
	}
	startTime := time.Now()

	close(start)
	wg.Wait()
	close(errs)

	t.Logf("time since start: %s", time.Since(startTime))

	for err := range errs {
		t.Fatal(err)
	}

	account, err := manager.Store.GetAccount(context.Background(), accountID)
	if err != nil {
		t.Fatalf("Failed to get account %s: %v", accountID, err)
	}

	assert.Equal(t, totalPeers, len(account.Peers), "Expected %d peers in account %s, got %d", totalPeers, accountID, len(account.Peers))

	seenIP := make(map[string]bool)
	for _, p := range account.Peers {
		ipStr := p.IP.String()
		if seenIP[ipStr] {
			t.Fatalf("Duplicate IP found in account %s: %s", accountID, ipStr)
		}
		seenIP[ipStr] = true
	}

	seenLabel := make(map[string]bool)
	for _, p := range account.Peers {
		if seenLabel[p.DNSLabel] {
			t.Fatalf("Duplicate Label found in account %s: %s", accountID, p.DNSLabel)
		}
		seenLabel[p.DNSLabel] = true
	}

	assert.Equal(t, totalPeers, maps.Values(account.SetupKeys)[0].UsedTimes)
	assert.Equal(t, uint64(totalPeers), account.Network.Serial)
}

func TestAddPeer_UserPendingApprovalBlocked(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	// Create account
	account := newAccountWithId(context.Background(), "test-account", "owner", "", "", "", false)
	err := manager.Store.SaveAccount(context.Background(), account)
	require.NoError(t, err)

	// Create user pending approval
	pendingUser := types.NewRegularUser("pending-user", "", "")
	pendingUser.AccountID = account.Id
	pendingUser.Blocked = true
	pendingUser.PendingApproval = true
	err = manager.Store.SaveUser(context.Background(), pendingUser)
	require.NoError(t, err)

	// Try to add peer with pending approval user
	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)

	peer := &nbpeer.Peer{
		Key:  key.PublicKey().String(),
		Name: "test-peer",
		Meta: nbpeer.PeerSystemMeta{
			Hostname: "test-peer",
			OS:       "linux",
		},
	}

	_, _, _, _, err = manager.AddPeer(context.Background(), "", "", pendingUser.Id, peer, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "user pending approval cannot add peers")
}

func TestAddPeer_ApprovedUserCanAddPeers(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	// Create account
	account := newAccountWithId(context.Background(), "test-account", "owner", "", "", "", false)
	err := manager.Store.SaveAccount(context.Background(), account)
	require.NoError(t, err)

	// Create regular user (not pending approval)
	regularUser := types.NewRegularUser("regular-user", "", "")
	regularUser.AccountID = account.Id
	err = manager.Store.SaveUser(context.Background(), regularUser)
	require.NoError(t, err)

	// Try to add peer with regular user
	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)

	peer := &nbpeer.Peer{
		Key:  key.PublicKey().String(),
		Name: "test-peer",
		Meta: nbpeer.PeerSystemMeta{
			Hostname: "test-peer",
			OS:       "linux",
		},
	}

	_, _, _, _, err = manager.AddPeer(context.Background(), "", "", regularUser.Id, peer, false)
	require.NoError(t, err, "Regular user should be able to add peers")
}

func TestLoginPeer_UserPendingApprovalBlocked(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	// Create account
	account := newAccountWithId(context.Background(), "test-account", "owner", "", "", "", false)
	err := manager.Store.SaveAccount(context.Background(), account)
	require.NoError(t, err)

	// Create user pending approval
	pendingUser := types.NewRegularUser("pending-user", "", "")
	pendingUser.AccountID = account.Id
	pendingUser.Blocked = true
	pendingUser.PendingApproval = true
	err = manager.Store.SaveUser(context.Background(), pendingUser)
	require.NoError(t, err)

	// Create a peer using AddPeer method for the pending user (simulate existing peer)
	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)

	// Set the user to not be pending initially so peer can be added
	pendingUser.Blocked = false
	pendingUser.PendingApproval = false
	err = manager.Store.SaveUser(context.Background(), pendingUser)
	require.NoError(t, err)

	// Add peer using regular flow
	newPeer := &nbpeer.Peer{
		Key:  key.PublicKey().String(),
		Name: "test-peer",
		Meta: nbpeer.PeerSystemMeta{
			Hostname:  "test-peer",
			OS:        "linux",
			WtVersion: "0.28.0",
		},
	}
	existingPeer, _, _, _, err := manager.AddPeer(context.Background(), "", "", pendingUser.Id, newPeer, false)
	require.NoError(t, err)

	// Now set the user back to pending approval after peer was created
	pendingUser.Blocked = true
	pendingUser.PendingApproval = true
	err = manager.Store.SaveUser(context.Background(), pendingUser)
	require.NoError(t, err)

	// Try to login with pending approval user
	login := types.PeerLogin{
		WireGuardPubKey: existingPeer.Key,
		UserID:          pendingUser.Id,
		Meta: nbpeer.PeerSystemMeta{
			Hostname: "test-peer",
			OS:       "linux",
		},
	}

	_, _, _, _, err = manager.LoginPeer(context.Background(), login)
	require.Error(t, err)
	e, ok := status.FromError(err)
	require.True(t, ok, "error is not a gRPC status error")
	assert.Equal(t, status.PermissionDenied, e.Type(), "expected PermissionDenied error code")
}

func TestLoginPeer_ApprovedUserCanLogin(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	// Create account
	account := newAccountWithId(context.Background(), "test-account", "owner", "", "", "", false)
	err := manager.Store.SaveAccount(context.Background(), account)
	require.NoError(t, err)

	// Create regular user (not pending approval)
	regularUser := types.NewRegularUser("regular-user", "", "")
	regularUser.AccountID = account.Id
	err = manager.Store.SaveUser(context.Background(), regularUser)
	require.NoError(t, err)

	// Add peer using regular flow for the regular user
	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)

	newPeer := &nbpeer.Peer{
		Key:  key.PublicKey().String(),
		Name: "test-peer",
		Meta: nbpeer.PeerSystemMeta{
			Hostname:  "test-peer",
			OS:        "linux",
			WtVersion: "0.28.0",
		},
	}
	existingPeer, _, _, _, err := manager.AddPeer(context.Background(), "", "", regularUser.Id, newPeer, false)
	require.NoError(t, err)

	// Try to login with regular user
	login := types.PeerLogin{
		WireGuardPubKey: existingPeer.Key,
		UserID:          regularUser.Id,
		Meta: nbpeer.PeerSystemMeta{
			Hostname: "test-peer",
			OS:       "linux",
		},
	}

	_, _, _, _, err = manager.LoginPeer(context.Background(), login)
	require.NoError(t, err, "Regular user should be able to login peers")
}

func TestBlockedPeerOwnerCannotReadmitPeer(t *testing.T) {
	ctx := context.Background()
	manager, _, _ := createManagerWithNetworkMapStore(t)

	account := newAccountWithId(ctx, "test-account", "owner", "", "", "", false)
	account.Settings.PeerLoginExpirationEnabled = true
	account.Settings.PeerLoginExpiration = 24 * time.Hour
	require.NoError(t, manager.Store.SaveAccount(ctx, account))

	user := types.NewRegularUser("blocked-user", "", "")
	user.AccountID = account.Id
	require.NoError(t, manager.Store.SaveUser(ctx, user))

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	meta := nbpeer.PeerSystemMeta{Hostname: "blocked-peer", OS: "linux", WtVersion: "0.85.2"}
	added, _, _, _, err := manager.AddPeer(ctx, "", "", user.Id, &nbpeer.Peer{Key: key.PublicKey().String(), Meta: meta}, false)
	require.NoError(t, err)
	require.True(t, added.LoginExpirationEnabled)

	setLoginExpired := func(t *testing.T, expired bool) {
		t.Helper()
		peer, err := manager.Store.GetPeerByPeerPubKey(ctx, nbstore.LockingStrengthNone, added.Key)
		require.NoError(t, err)
		peer.Status.LoginExpired = expired
		require.NoError(t, manager.Store.SavePeer(ctx, account.Id, peer))
	}
	setBlocked := func(t *testing.T, blocked bool) {
		t.Helper()
		user.Blocked = blocked
		require.NoError(t, manager.Store.SaveUser(ctx, user))
	}
	requirePermissionDenied := func(t *testing.T, err error) {
		t.Helper()
		require.Error(t, err)
		e, ok := status.FromError(err)
		require.True(t, ok, "error is not a status error: %v", err)
		assert.Equal(t, status.PermissionDenied, e.Type())
	}

	setBlocked(t, true)
	setLoginExpired(t, true)

	t.Run("session extend keeps the peer expired", func(t *testing.T) {
		_, err := manager.ExtendPeerSession(ctx, added.Key, user.Id)
		requirePermissionDenied(t, err)

		peer, err := manager.Store.GetPeerByPeerPubKey(ctx, nbstore.LockingStrengthNone, added.Key)
		require.NoError(t, err)
		assert.True(t, peer.Status.LoginExpired, "a refused extend must not clear the login-expired flag")
	})

	t.Run("login without JWT of a peer that is not expired", func(t *testing.T) {
		setLoginExpired(t, false)
		t.Cleanup(func() { setLoginExpired(t, true) })

		_, _, _, _, err := manager.LoginPeer(ctx, types.PeerLogin{WireGuardPubKey: added.Key, Meta: meta})
		requirePermissionDenied(t, err)
	})

	t.Run("registering a new peer with a JWT", func(t *testing.T) {
		newKey, err := wgtypes.GenerateKey()
		require.NoError(t, err)

		_, _, _, _, err = manager.AddPeer(ctx, "", "", user.Id, &nbpeer.Peer{Key: newKey.PublicKey().String(), Meta: meta}, false)
		requirePermissionDenied(t, err)

		_, err = manager.Store.GetPeerByPeerPubKey(ctx, nbstore.LockingStrengthNone, newKey.PublicKey().String())
		e, ok := status.FromError(err)
		require.True(t, ok, "error is not a status error: %v", err)
		assert.Equal(t, status.NotFound, e.Type(), "the refused peer must not be stored")
	})

	t.Run("unblocked user extends the session again", func(t *testing.T) {
		setBlocked(t, false)

		_, err := manager.ExtendPeerSession(ctx, added.Key, user.Id)
		require.NoError(t, err)

		peer, err := manager.Store.GetPeerByPeerPubKey(ctx, nbstore.LockingStrengthNone, added.Key)
		require.NoError(t, err)
		assert.False(t, peer.Status.LoginExpired)
	})
}

func TestHandleUserAddedPeer(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	account := newAccountWithId(context.Background(), "test-account", "owner", "", "", "", false)
	err := manager.Store.SaveAccount(context.Background(), account)
	require.NoError(t, err)

	t.Run("regular user can add peer", func(t *testing.T) {
		regularUser := types.NewRegularUser("regular-user-1", "", "")
		regularUser.AccountID = account.Id
		regularUser.AutoGroups = []string{"group1", "group2"}
		err = manager.Store.SaveUser(context.Background(), regularUser)
		require.NoError(t, err)

		opEvent := &activity.Event{}
		config := &peerAddAuthConfig{}

		err = manager.handleUserAddedPeer(context.Background(), account.Id, regularUser.Id, false, opEvent, config)
		require.NoError(t, err)
		assert.Equal(t, account.Id, config.AccountID)
		assert.Equal(t, regularUser.AutoGroups, config.GroupsToAdd)
		assert.Equal(t, regularUser.Id, opEvent.InitiatorID)
		assert.Equal(t, activity.PeerAddedByUser, opEvent.Activity)
	})

	t.Run("pending approval user cannot add peer", func(t *testing.T) {
		pendingUser := types.NewRegularUser("pending-user", "", "")
		pendingUser.AccountID = account.Id
		pendingUser.PendingApproval = true
		err = manager.Store.SaveUser(context.Background(), pendingUser)
		require.NoError(t, err)

		opEvent := &activity.Event{}
		config := &peerAddAuthConfig{}

		err = manager.handleUserAddedPeer(context.Background(), account.Id, pendingUser.Id, false, opEvent, config)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "user pending approval cannot add peers")
	})

	t.Run("blocked user cannot add peer", func(t *testing.T) {
		blockedUser := types.NewRegularUser("blocked-user", "", "")
		blockedUser.AccountID = account.Id
		blockedUser.Blocked = true
		err = manager.Store.SaveUser(context.Background(), blockedUser)
		require.NoError(t, err)

		err = manager.handleUserAddedPeer(context.Background(), account.Id, blockedUser.Id, false, &activity.Event{}, &peerAddAuthConfig{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "user is blocked")
	})

	t.Run("user not found", func(t *testing.T) {
		opEvent := &activity.Event{}
		config := &peerAddAuthConfig{}

		err = manager.handleUserAddedPeer(context.Background(), account.Id, "non-existent-user", false, opEvent, config)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "user not found")
	})

	t.Run("temporary peer keeps the caller's account and groups unset", func(t *testing.T) {
		regularUser := types.NewRegularUser("regular-user-2", "", "")
		regularUser.AccountID = account.Id
		regularUser.AutoGroups = []string{"group1"}
		err = manager.Store.SaveUser(context.Background(), regularUser)
		require.NoError(t, err)

		opEvent := &activity.Event{}
		config := &peerAddAuthConfig{}

		err = manager.handleUserAddedPeer(context.Background(), account.Id, regularUser.Id, true, opEvent, config)
		require.NoError(t, err)
		assert.Empty(t, config.AccountID)
		assert.Empty(t, config.GroupsToAdd)
		assert.Equal(t, activity.PeerAddedByUser, opEvent.Activity)
	})
}

func TestHandleSetupKeyAddedPeer(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	account := newAccountWithId(context.Background(), "test-account", "owner", "", "", "", false)
	err := manager.Store.SaveAccount(context.Background(), account)
	require.NoError(t, err)

	// Create admin user for setup key creation
	adminUser := types.NewAdminUser("admin-user")
	adminUser.AccountID = account.Id
	err = manager.Store.SaveUser(context.Background(), adminUser)
	require.NoError(t, err)

	t.Run("valid setup key", func(t *testing.T) {
		setupKey, err := manager.CreateSetupKey(context.Background(), account.Id, "test-key", types.SetupKeyReusable, time.Hour, []string{}, 0, adminUser.Id, false, false)
		require.NoError(t, err)

		upperKey := strings.ToUpper(setupKey.Key)
		hashedKey := sha256.Sum256([]byte(upperKey))
		encodedHashedKey := b64.StdEncoding.EncodeToString(hashedKey[:])

		opEvent := &activity.Event{}
		config := &peerAddAuthConfig{}
		peer := &nbpeer.Peer{ExtraDNSLabels: []string{}}

		err = manager.handleSetupKeyAddedPeer(context.Background(), encodedHashedKey, peer, opEvent, config)
		require.NoError(t, err)
		assert.Equal(t, setupKey.Id, config.SetupKeyID)
		assert.Equal(t, setupKey.Name, config.SetupKeyName)
		assert.Equal(t, setupKey.AutoGroups, config.GroupsToAdd)
		assert.Equal(t, setupKey.Ephemeral, config.Ephemeral)
		assert.Equal(t, setupKey.Id, opEvent.InitiatorID)
		assert.Equal(t, activity.PeerAddedWithSetupKey, opEvent.Activity)
	})

	t.Run("invalid setup key", func(t *testing.T) {
		invalidKey := "invalid-key"
		hashedKey := sha256.Sum256([]byte(invalidKey))
		encodedHashedKey := b64.StdEncoding.EncodeToString(hashedKey[:])

		opEvent := &activity.Event{}
		config := &peerAddAuthConfig{}
		peer := &nbpeer.Peer{}

		err = manager.handleSetupKeyAddedPeer(context.Background(), encodedHashedKey, peer, opEvent, config)
		require.Error(t, err)
		require.IsType(t, &status.Error{}, err)
		require.Equal(t, err.(*status.Error).ErrorType, status.PermissionDenied)
		assert.Contains(t, err.Error(), "setup key is invalid")
	})

	t.Run("expired setup key", func(t *testing.T) {
		setupKey, err := manager.CreateSetupKey(context.Background(), account.Id, "expired-key", types.SetupKeyReusable, time.Millisecond, []string{}, 0, adminUser.Id, false, false)
		require.NoError(t, err)

		// Wait for key to expire
		time.Sleep(10 * time.Millisecond)

		upperKey := strings.ToUpper(setupKey.Key)
		hashedKey := sha256.Sum256([]byte(upperKey))
		encodedHashedKey := b64.StdEncoding.EncodeToString(hashedKey[:])

		opEvent := &activity.Event{}
		config := &peerAddAuthConfig{}
		peer := &nbpeer.Peer{}

		err = manager.handleSetupKeyAddedPeer(context.Background(), encodedHashedKey, peer, opEvent, config)
		require.Error(t, err)
		require.IsType(t, &status.Error{}, err)
		require.Equal(t, err.(*status.Error).ErrorType, status.PermissionDenied)
		assert.Contains(t, err.Error(), "setup key is invalid")
	})

	t.Run("extra DNS labels not allowed", func(t *testing.T) {
		setupKey, err := manager.CreateSetupKey(context.Background(), account.Id, "no-dns-key", types.SetupKeyReusable, time.Hour, []string{}, 0, adminUser.Id, false, false)
		require.NoError(t, err)

		upperKey := strings.ToUpper(setupKey.Key)
		hashedKey := sha256.Sum256([]byte(upperKey))
		encodedHashedKey := b64.StdEncoding.EncodeToString(hashedKey[:])

		opEvent := &activity.Event{}
		config := &peerAddAuthConfig{}
		peer := &nbpeer.Peer{ExtraDNSLabels: []string{"custom.label"}}

		err = manager.handleSetupKeyAddedPeer(context.Background(), encodedHashedKey, peer, opEvent, config)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "doesn't allow extra DNS labels")
	})

	t.Run("extra DNS labels allowed", func(t *testing.T) {
		setupKey, err := manager.CreateSetupKey(context.Background(), account.Id, "dns-key", types.SetupKeyReusable, time.Hour, []string{}, 0, adminUser.Id, false, true)
		require.NoError(t, err)

		upperKey := strings.ToUpper(setupKey.Key)
		hashedKey := sha256.Sum256([]byte(upperKey))
		encodedHashedKey := b64.StdEncoding.EncodeToString(hashedKey[:])

		opEvent := &activity.Event{}
		config := &peerAddAuthConfig{}
		peer := &nbpeer.Peer{ExtraDNSLabels: []string{"custom.label"}}

		err = manager.handleSetupKeyAddedPeer(context.Background(), encodedHashedKey, peer, opEvent, config)
		require.NoError(t, err)
		assert.True(t, config.AllowExtraDNSLabels)
	})
}

func TestProcessPeerAddAuth(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	account := newAccountWithId(context.Background(), "test-account", "owner", "", "", "", false)
	err := manager.Store.SaveAccount(context.Background(), account)
	require.NoError(t, err)

	adminUser := types.NewAdminUser("admin")
	adminUser.AccountID = account.Id
	err = manager.Store.SaveUser(context.Background(), adminUser)
	require.NoError(t, err)

	t.Run("user authentication flow", func(t *testing.T) {
		regularUser := types.NewRegularUser("user-auth-test", "", "")
		regularUser.AccountID = account.Id
		regularUser.AutoGroups = []string{"group1"}
		err = manager.Store.SaveUser(context.Background(), regularUser)
		require.NoError(t, err)

		opEvent := &activity.Event{Timestamp: time.Now()}
		peer := &nbpeer.Peer{Ephemeral: false}

		config, err := manager.processPeerAddAuth(context.Background(), account.Id, regularUser.Id, "", peer, false, true, false, opEvent)
		require.NoError(t, err)
		assert.Equal(t, account.Id, config.AccountID)
		assert.False(t, config.Ephemeral)
		assert.Equal(t, regularUser.AutoGroups, config.GroupsToAdd)
		assert.Equal(t, account.Id, opEvent.AccountID)
	})

	t.Run("setup key authentication flow", func(t *testing.T) {
		setupKey, err := manager.CreateSetupKey(context.Background(), account.Id, "auth-test-key", types.SetupKeyReusable, time.Hour, []string{}, 0, adminUser.Id, true, false)
		require.NoError(t, err)

		upperKey := strings.ToUpper(setupKey.Key)
		hashedKey := sha256.Sum256([]byte(upperKey))
		encodedHashedKey := b64.StdEncoding.EncodeToString(hashedKey[:])

		opEvent := &activity.Event{Timestamp: time.Now()}
		peer := &nbpeer.Peer{Ephemeral: false}

		config, err := manager.processPeerAddAuth(context.Background(), account.Id, "", encodedHashedKey, peer, false, false, true, opEvent)
		require.NoError(t, err)
		assert.Equal(t, account.Id, config.AccountID)
		assert.True(t, config.Ephemeral) // setupKey.Ephemeral is true
		assert.Equal(t, setupKey.AutoGroups, config.GroupsToAdd)
		assert.Equal(t, account.Id, opEvent.AccountID)
	})

	t.Run("temporary flag overrides ephemeral", func(t *testing.T) {
		regularUser := types.NewRegularUser("temp-user", "", "")
		regularUser.AccountID = account.Id
		err = manager.Store.SaveUser(context.Background(), regularUser)
		require.NoError(t, err)

		opEvent := &activity.Event{Timestamp: time.Now()}
		peer := &nbpeer.Peer{Ephemeral: false}

		config, err := manager.processPeerAddAuth(context.Background(), account.Id, regularUser.Id, "", peer, true, true, false, opEvent)
		require.NoError(t, err)
		assert.True(t, config.Ephemeral)
	})

	t.Run("proxy embedded peer (no auth)", func(t *testing.T) {
		opEvent := &activity.Event{Timestamp: time.Now()}
		peer := &nbpeer.Peer{
			Ephemeral: false,
			ProxyMeta: nbpeer.ProxyMeta{Embedded: true},
		}

		config, err := manager.processPeerAddAuth(context.Background(), account.Id, "", "", peer, false, false, false, opEvent)
		require.NoError(t, err)
		assert.Equal(t, account.Id, config.AccountID)
		assert.False(t, config.Ephemeral)
		assert.Empty(t, config.GroupsToAdd)
	})
}

func TestPeerWillHaveIPv6(t *testing.T) {
	settings := &types.Settings{
		IPv6EnabledGroups: []string{"all-group-id", "group-a"},
	}

	assert.True(t, peerWillHaveIPv6(settings, nil, "all-group-id"), "peer in All group should get IPv6")
	assert.True(t, peerWillHaveIPv6(settings, []string{"group-a"}, ""), "peer with matching auto-group should get IPv6")
	assert.False(t, peerWillHaveIPv6(settings, []string{"group-b"}, "other-all"), "peer with no matching groups should not get IPv6")
	assert.False(t, peerWillHaveIPv6(settings, nil, ""), "embedded peer with no groups should not get IPv6")

	emptySettings := &types.Settings{IPv6EnabledGroups: []string{}}
	assert.False(t, peerWillHaveIPv6(emptySettings, []string{"group-a"}, "all-group-id"), "no IPv6 groups means no IPv6")
}

// TestSyncPeer_IPv6CapabilityChangePropagates ensures that when a peer reports
// a new IPv6 overlay capability via SyncPeer (e.g. after a client upgrade or
// flipping --disable-ipv6) without bumping its WtVersion, other account peers
// receive a fresh network map so their AAAA records for it become unstale.
func TestSyncPeer_IPv6CapabilityChangePropagates(t *testing.T) {
	runPeerUpdateTest(t, func(t *testing.T) {
		manager, _, _, _, peer2, _ := setupNetworkMapTest(t)

		step(t, "should not signal peer updates when capabilities are unchanged", func(t *testing.T) {
			_, _, requiresPeerUpdate, _, err := manager.SyncPeer(context.Background(), types.PeerSync{
				WireGuardPubKey: peer2.Key,
				Meta:            peer2.Meta,
			}, peer2.AccountID)
			require.NoError(t, err)
			require.False(t, requiresPeerUpdate)
		})

		step(t, "signal peer updates when IPv6 capability is added", func(t *testing.T) {
			newMeta := peer2.Meta
			newMeta.Capabilities = append([]int32{}, peer2.Meta.Capabilities...)
			newMeta.Capabilities = append(newMeta.Capabilities, nbpeer.PeerCapabilityIPv6Overlay)

			_, _, requiresPeerUpdate, _, err := manager.SyncPeer(context.Background(), types.PeerSync{
				WireGuardPubKey: peer2.Key,
				Meta:            newMeta,
			}, peer2.AccountID)
			require.NoError(t, err)
			require.True(t, requiresPeerUpdate)
		})
	})
}

func TestSyncPeer_PQMLKEMSettingChangePropagates(t *testing.T) {
	runPeerUpdateTest(t, func(t *testing.T) {
		manager, _, _, _, peer2, _ := setupNetworkMapTest(t)

		strictMeta := peer2.Meta
		strictMeta.Capabilities = append(slices.Clone(peer2.Meta.Capabilities), nbpeer.PeerCapabilityPQMLKEM)
		strictMeta.Flags.PQMLKEMEnabled = true
		strictMeta.Flags.PQMLKEMStrict = true

		step(t, "a peer turning on strict ML-KEM signals peer updates", func(t *testing.T) {
			_, _, requiresPeerUpdate, _, err := manager.SyncPeer(context.Background(), types.PeerSync{
				WireGuardPubKey: peer2.Key,
				Meta:            strictMeta,
			}, peer2.AccountID)
			require.NoError(t, err)
			require.True(t, requiresPeerUpdate)
		})

		step(t, "no peer updates signal when the ML-KEM setting is unchanged", func(t *testing.T) {
			_, _, requiresPeerUpdate, _, err := manager.SyncPeer(context.Background(), types.PeerSync{
				WireGuardPubKey: peer2.Key,
				Meta:            strictMeta,
			}, peer2.AccountID)
			require.NoError(t, err)
			require.False(t, requiresPeerUpdate)
		})
	})
}

func TestUpdatePeer_DnsLabelCollisionWithFQDN(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")

	// Add first peer with hostname that produces DNS label "netbird1"
	key1, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	peer1, _, _, _, err := manager.AddPeer(context.Background(), "", "", userID, &nbpeer.Peer{
		Key:  key1.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "netbird1.netbird.cloud"},
	}, false)
	require.NoError(t, err, "unable to add first peer")
	assert.Equal(t, "netbird1", peer1.DNSLabel)

	// Add second peer with a different hostname
	key2, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	peer2, _, _, _, err := manager.AddPeer(context.Background(), "", "", userID, &nbpeer.Peer{
		Key:  key2.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "ip-10-29-5-130"},
	}, false)
	require.NoError(t, err)

	update := peer2.Copy()
	update.Name = "netbird1.demo.netbird.cloud"
	updated, err := manager.UpdatePeer(context.Background(), accountID, userID, update)
	require.NoError(t, err, "renaming peer should not fail with duplicate DNS label error")
	assert.Equal(t, "netbird1.demo.netbird.cloud", updated.Name)
	assert.NotEqual(t, "netbird1", updated.DNSLabel, "DNS label should not collide with existing peer")
	assert.Contains(t, updated.DNSLabel, "netbird1-", "DNS label should be IP-based fallback")
}

func TestUpdatePeer_DnsLabelPreservedOnFQDNRename(t *testing.T) {
	manager, _, err := createManager(t)
	require.NoError(t, err)

	ctx := context.Background()
	accountID, err := manager.GetAccountIDByUserID(ctx, auth.UserAuth{UserId: userID})
	require.NoError(t, err)

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	peer, _, _, _, err := manager.AddPeer(ctx, "", "", userID, &nbpeer.Peer{
		Key:  key.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "mypeer"},
	}, false)
	require.NoError(t, err)
	require.Equal(t, "mypeer", peer.DNSLabel, "initial DNS label should match hostname")

	update := peer.Copy()
	update.Name = "mypeer.mydomain.nl"
	updated, err := manager.UpdatePeer(ctx, accountID, userID, update)
	require.NoError(t, err)
	assert.Equal(t, update.Name, updated.Name, "peer name should reflect the rename")
	assert.Equal(t, "mypeer", updated.DNSLabel, "peer should retain its own DNS label")
}

func TestUpdatePeer_DnsLabelUniqueName(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")

	key1, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	peer1, _, _, _, err := manager.AddPeer(context.Background(), "", "", userID, &nbpeer.Peer{
		Key:  key1.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "web-server"},
	}, false)
	require.NoError(t, err)
	assert.Equal(t, "web-server", peer1.DNSLabel)

	// Add second peer and rename it to a unique FQDN whose first label doesn't collide
	key2, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	peer2, _, _, _, err := manager.AddPeer(context.Background(), "", "", userID, &nbpeer.Peer{
		Key:  key2.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "old-name"},
	}, false)
	require.NoError(t, err)

	update := peer2.Copy()
	update.Name = "api-server.example.com"
	updated, err := manager.UpdatePeer(context.Background(), accountID, userID, update)
	require.NoError(t, err, "renaming to unique FQDN should succeed")
	assert.Equal(t, "api-server", updated.DNSLabel, "DNS label should be first label of FQDN")
}

// fakeGeo is a configurable geolocation.Geolocation implementation for tests. It
// returns a record built from the configured city geoname id, or an error when set.
type fakeGeo struct {
	geoNameID uint
	isoCode   string
	cityName  string
	err       error
}

func (g *fakeGeo) Lookup(net.IP) (*geolocation.Record, error) {
	if g.err != nil {
		return nil, g.err
	}
	record := &geolocation.Record{}
	record.City.GeonameID = g.geoNameID
	record.City.Names.En = g.cityName
	record.Country.ISOCode = g.isoCode
	return record, nil
}

func (g *fakeGeo) GetAllCountries() ([]geolocation.Country, error) { return nil, nil }

func (g *fakeGeo) GetCitiesByCountry(string) ([]geolocation.City, error) { return nil, nil }

func (g *fakeGeo) Stop() error { return nil }

func TestResolvePeerLocation(t *testing.T) {
	realIP := net.ParseIP("203.0.113.10")

	tests := []struct {
		name    string
		geo     geolocation.Geolocation
		peer    *nbpeer.Peer
		realIP  net.IP
		want    *nbpeer.Location
		wantNil bool
	}{
		{
			name:    "no geo configured returns nil",
			geo:     nil,
			peer:    &nbpeer.Peer{ID: "p1"},
			realIP:  realIP,
			wantNil: true,
		},
		{
			name:    "nil real IP returns nil",
			geo:     &fakeGeo{geoNameID: 100},
			peer:    &nbpeer.Peer{ID: "p1"},
			realIP:  nil,
			wantNil: true,
		},
		{
			name:    "lookup error returns nil",
			geo:     &fakeGeo{err: fmt.Errorf("lookup boom")},
			peer:    &nbpeer.Peer{ID: "p1"},
			realIP:  realIP,
			wantNil: true,
		},
		{
			name: "same IP and same location returns nil",
			geo:  &fakeGeo{geoNameID: 100, isoCode: "US", cityName: "City A"},
			peer: &nbpeer.Peer{
				ID: "p1",
				Location: nbpeer.Location{
					ConnectionIP: realIP,
					CountryCode:  "US",
					CityName:     "City A",
					GeoNameID:    100,
				},
			},
			realIP:  realIP,
			wantNil: true,
		},
		{
			// An updated GeoLite database can resolve a country for an IP it
			// previously did not know, while still having no city (GeoNameID 0).
			name: "same IP and geoname but newly resolved country returns location",
			geo:  &fakeGeo{geoNameID: 0, isoCode: "IN"},
			peer: &nbpeer.Peer{
				ID: "p1",
				Location: nbpeer.Location{
					ConnectionIP: realIP,
					GeoNameID:    0,
				},
			},
			realIP: realIP,
			want: &nbpeer.Location{
				ConnectionIP: realIP,
				CountryCode:  "IN",
				GeoNameID:    0,
			},
		},
		{
			name: "same IP and geoname but changed city name returns location",
			geo:  &fakeGeo{geoNameID: 100, isoCode: "US", cityName: "City A Renamed"},
			peer: &nbpeer.Peer{
				ID: "p1",
				Location: nbpeer.Location{
					ConnectionIP: realIP,
					CountryCode:  "US",
					CityName:     "City A",
					GeoNameID:    100,
				},
			},
			realIP: realIP,
			want: &nbpeer.Location{
				ConnectionIP: realIP,
				CountryCode:  "US",
				CityName:     "City A Renamed",
				GeoNameID:    100,
			},
		},
		{
			name: "same IP but changed geoname returns location",
			geo:  &fakeGeo{geoNameID: 200, isoCode: "US", cityName: "City B"},
			peer: &nbpeer.Peer{
				ID: "p1",
				Location: nbpeer.Location{
					ConnectionIP: realIP,
					GeoNameID:    100,
				},
			},
			realIP: realIP,
			want: &nbpeer.Location{
				ConnectionIP: realIP,
				CountryCode:  "US",
				CityName:     "City B",
				GeoNameID:    200,
			},
		},
		{
			name: "different IP returns location",
			geo:  &fakeGeo{geoNameID: 100, isoCode: "US", cityName: "City A"},
			peer: &nbpeer.Peer{
				ID: "p1",
				Location: nbpeer.Location{
					ConnectionIP: net.ParseIP("198.51.100.7"),
					GeoNameID:    100,
				},
			},
			realIP: realIP,
			want: &nbpeer.Location{
				ConnectionIP: realIP,
				CountryCode:  "US",
				CityName:     "City A",
				GeoNameID:    100,
			},
		},
		{
			name:   "no prior location returns location",
			geo:    &fakeGeo{geoNameID: 100, isoCode: "US", cityName: "City A"},
			peer:   &nbpeer.Peer{ID: "p1"},
			realIP: realIP,
			want: &nbpeer.Location{
				ConnectionIP: realIP,
				CountryCode:  "US",
				CityName:     "City A",
				GeoNameID:    100,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			am := &DefaultAccountManager{geo: tt.geo}
			got := am.resolvePeerLocation(context.Background(), tt.peer, tt.realIP)
			if tt.wantNil {
				assert.Nil(t, got, "resolved location should be nil")
				return
			}
			require.NotNil(t, got, "resolved location should not be nil")
			assert.True(t, tt.want.ConnectionIP.Equal(got.ConnectionIP), "connection IP should match")
			assert.Equal(t, tt.want.CountryCode, got.CountryCode, "country code should match")
			assert.Equal(t, tt.want.CityName, got.CityName, "city name should match")
			assert.Equal(t, tt.want.GeoNameID, got.GeoNameID, "geoname id should match")
		})
	}
}

func TestAddPeer_HostnameCollisionRejected(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	account := newAccountWithId(context.Background(), "test-account", "owner", "", "", "", false)
	account.Settings.PeerHostnameCollisionRejected = true
	require.NoError(t, manager.Store.SaveAccount(context.Background(), account))

	setupKey, err := manager.CreateSetupKey(context.Background(), account.Id, "key", types.SetupKeyReusable, time.Hour, nil, 100, "owner", false, false)
	require.NoError(t, err)
	ephemeralKey, err := manager.CreateSetupKey(context.Background(), account.Id, "ephemeral", types.SetupKeyReusable, time.Hour, nil, 100, "owner", true, false)
	require.NoError(t, err)

	addPeer := func(hostname, key string) (*nbpeer.Peer, error) {
		wgKey, err := wgtypes.GenerateKey()
		require.NoError(t, err)
		peer := &nbpeer.Peer{
			Key:  wgKey.PublicKey().String(),
			Meta: nbpeer.PeerSystemMeta{Hostname: hostname, OS: "linux"},
		}
		added, _, _, _, err := manager.AddPeer(context.Background(), "", key, "", peer, false)
		return added, err
	}

	first, err := addPeer("my-host", setupKey.Key)
	require.NoError(t, err)
	assert.Equal(t, "my-host", first.DNSLabel)

	_, err = addPeer("My-Host", setupKey.Key)
	require.Error(t, err)
	e, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.PermissionDenied, e.Type())

	other, err := addPeer("other-host", setupKey.Key)
	require.NoError(t, err)
	assert.Equal(t, "other-host", other.DNSLabel)

	_, err = addPeer("my-host", ephemeralKey.Key)
	require.Error(t, err)
	e, ok = status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.PermissionDenied, e.Type())

	ephemeral, err := addPeer("ephemeral-host", ephemeralKey.Key)
	require.NoError(t, err)
	assert.Equal(t, "ephemeral-host", ephemeral.DNSLabel)

	account.Settings.PeerHostnameCollisionRejected = false
	require.NoError(t, manager.Store.SaveAccountSettings(context.Background(), account.Id, account.Settings))

	suffixed, err := addPeer("my-host", setupKey.Key)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(suffixed.DNSLabel, "my-host-"))
}

func TestUpdatePeer_HostnameCollisionRejected(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	account := newAccountWithId(context.Background(), "test-account", "owner", "", "", "", false)
	account.Settings.PeerHostnameCollisionRejected = true
	require.NoError(t, manager.Store.SaveAccount(context.Background(), account))

	addPeer := func(hostname string) *nbpeer.Peer {
		wgKey, err := wgtypes.GenerateKey()
		require.NoError(t, err)
		added, _, _, _, err := manager.AddPeer(context.Background(), "", "", "owner", &nbpeer.Peer{
			Key:  wgKey.PublicKey().String(),
			Meta: nbpeer.PeerSystemMeta{Hostname: hostname, OS: "linux"},
		}, false)
		require.NoError(t, err)
		return added
	}
	first := addPeer("web-server")
	second := addPeer("old-name")

	update := second.Copy()
	update.Name = "Web-Server"
	_, err := manager.UpdatePeer(context.Background(), account.Id, "owner", update)
	require.Error(t, err)
	e, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.PermissionDenied, e.Type())

	update = second.Copy()
	update.Name = "api-server.example.com"
	updated, err := manager.UpdatePeer(context.Background(), account.Id, "owner", update)
	require.NoError(t, err)
	assert.Equal(t, "api-server", updated.DNSLabel)

	update = first.Copy()
	update.Name = "WEB-SERVER"
	updated, err = manager.UpdatePeer(context.Background(), account.Id, "owner", update)
	require.NoError(t, err, "renaming to a different spelling of the own label must not collide with itself")
	assert.Equal(t, "web-server", updated.DNSLabel)
}

func TestAddPeer_HostnameCollisionRejectedConcurrent(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	account := newAccountWithId(context.Background(), "test-account", "owner", "", "", "", false)
	account.Settings.PeerHostnameCollisionRejected = true
	require.NoError(t, manager.Store.SaveAccount(context.Background(), account))

	setupKey, err := manager.CreateSetupKey(context.Background(), account.Id, "key", types.SetupKeyReusable, time.Hour, nil, 100, "owner", false, false)
	require.NoError(t, err)

	const attempts = 20
	start := make(chan struct{})
	errs := make(chan error, attempts)
	var wg sync.WaitGroup
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			wgKey, err := wgtypes.GenerateKey()
			if err != nil {
				errs <- err
				return
			}
			<-start
			_, _, _, _, err = manager.AddPeer(context.Background(), "", setupKey.Key, "", &nbpeer.Peer{
				Key:  wgKey.PublicKey().String(),
				Meta: nbpeer.PeerSystemMeta{Hostname: "same-host", OS: "linux"},
			}, false)
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)

	succeeded := 0
	for err := range errs {
		if err == nil {
			succeeded++
			continue
		}
		e, ok := status.FromError(err)
		require.True(t, ok, "unexpected error: %v", err)
		assert.Equal(t, status.PermissionDenied, e.Type(), "unexpected error: %v", err)
	}
	assert.Equal(t, 1, succeeded)

	peers, err := manager.Store.GetAccountPeers(context.Background(), nbstore.LockingStrengthNone, account.Id, "", "", "")
	require.NoError(t, err)
	require.Len(t, peers, 1)
	assert.Equal(t, "same-host", peers[0].DNSLabel)
}

func TestAddPeer_IPCollisionKeepsLabel(t *testing.T) {
	for _, rejectCollision := range []bool{false, true} {
		t.Run(fmt.Sprintf("collision rejected %t", rejectCollision), func(t *testing.T) {
			manager, _, _ := createManagerWithNetworkMapStore(t)

			account := newAccountWithId(context.Background(), "test-account", "owner", "", "", "", false)
			account.Settings.PeerHostnameCollisionRejected = rejectCollision
			_, smallNet, err := net.ParseCIDR("100.64.0.0/26")
			require.NoError(t, err)
			account.Network.Net = *smallNet
			require.NoError(t, manager.Store.SaveAccount(context.Background(), account))

			const totalPeers = 20
			for i := 0; i < totalPeers; i++ {
				wgKey, err := wgtypes.GenerateKey()
				require.NoError(t, err)
				hostname := fmt.Sprintf("host-%d", i)
				added, _, _, _, err := manager.AddPeer(context.Background(), "", "", "owner", &nbpeer.Peer{
					Key:  wgKey.PublicKey().String(),
					Meta: nbpeer.PeerSystemMeta{Hostname: hostname, OS: "linux"},
				}, false)
				require.NoError(t, err)
				assert.Equal(t, hostname, added.DNSLabel, "an IP collision must not change the DNS label")
			}
		})
	}
}

func TestAddPeer_StoresAuthKey(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)
	ctx := context.Background()
	account := newAccountWithId(ctx, "test-account", "owner", "", "", "", false)
	require.NoError(t, manager.Store.SaveAccount(ctx, account))

	wgKey, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	authPriv, err := peerauth.GenerateKey()
	require.NoError(t, err)
	authKey := b64.StdEncoding.EncodeToString(authPriv.Public().Bytes())
	require.Len(t, authKey, 1792, "auth key column value")
	added, _, _, _, err := manager.AddPeer(ctx, "", "", "owner", &nbpeer.Peer{
		Key:        wgKey.PublicKey().String(),
		AuthPubKey: authKey,
		Meta:       nbpeer.PeerSystemMeta{Hostname: "host", OS: "linux"},
	}, false)
	require.NoError(t, err)

	saved, err := manager.Store.GetPeerByID(ctx, nbstore.LockingStrengthNone, account.Id, added.ID)
	require.NoError(t, err)
	assert.Equal(t, authKey, saved.AuthPubKey, "registration must store the auth key the peer sent")

	peers, err := manager.Store.GetAccountPeers(ctx, nbstore.LockingStrengthNone, account.Id, "", "", "")
	require.NoError(t, err)
	require.Len(t, peers, 1)
	assert.Equal(t, authKey, peers[0].AuthPubKey, "the account peer list must load the auth key")

	// On Postgres the full account goes through the pgx loader, which lists its columns by hand.
	loaded, err := manager.Store.GetAccount(ctx, account.Id)
	require.NoError(t, err)
	require.Contains(t, loaded.Peers, added.ID)
	assert.Equal(t, authKey, loaded.Peers[added.ID].AuthPubKey, "the account loader must load the auth key")
}

func TestAddPeer_ExhaustedIPAllocationFails(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	account := newAccountWithId(context.Background(), "test-account", "owner", "", "", "", false)
	_, tinyNet, err := net.ParseCIDR("100.64.0.0/30")
	require.NoError(t, err)
	account.Network.Net = *tinyNet
	require.NoError(t, manager.Store.SaveAccount(context.Background(), account))

	addPeer := func(hostname string) error {
		wgKey, err := wgtypes.GenerateKey()
		require.NoError(t, err)
		_, _, _, _, err = manager.AddPeer(context.Background(), "", "", "owner", &nbpeer.Peer{
			Key:  wgKey.PublicKey().String(),
			Meta: nbpeer.PeerSystemMeta{Hostname: hostname, OS: "linux"},
		}, false)
		return err
	}
	require.NoError(t, addPeer("host-1"))

	err = addPeer("host-2")
	require.Error(t, err, "no free IP left, registration must fail")

	peers, err := manager.Store.GetAccountPeers(context.Background(), nbstore.LockingStrengthNone, account.Id, "", "", "")
	require.NoError(t, err)
	require.Len(t, peers, 1)
	assert.Equal(t, netip.MustParseAddr("100.64.0.1"), peers[0].IP)
}

func TestPeerWrites_BumpNetworkSerial(t *testing.T) {
	manager, _, account, peer1, peer2, _ := setupNetworkMapTest(t)
	ctx := context.Background()

	t.Run("SyncPeer with changed meta bumps, unchanged does not", func(t *testing.T) {
		current, err := manager.Store.GetPeerByID(ctx, nbstore.LockingStrengthNone, account.Id, peer1.ID)
		require.NoError(t, err)

		before := networkSerial(t, manager, account.Id)
		_, _, _, _, err = manager.SyncPeer(ctx, types.PeerSync{WireGuardPubKey: peer1.Key, Meta: current.Meta}, account.Id)
		require.NoError(t, err)
		assert.Equal(t, before, networkSerial(t, manager, account.Id))

		meta := current.Meta
		meta.Hostname = "renamed-host"
		_, _, _, _, err = manager.SyncPeer(ctx, types.PeerSync{WireGuardPubKey: peer1.Key, Meta: meta}, account.Id)
		require.NoError(t, err)
		assert.Greater(t, networkSerial(t, manager, account.Id), before)
	})

	t.Run("LoginPeer with changed ssh key bumps, unchanged does not", func(t *testing.T) {
		current, err := manager.Store.GetPeerByID(ctx, nbstore.LockingStrengthNone, account.Id, peer1.ID)
		require.NoError(t, err)

		before := networkSerial(t, manager, account.Id)
		_, _, _, _, err = manager.LoginPeer(ctx, types.PeerLogin{WireGuardPubKey: peer1.Key, SSHKey: current.SSHKey, Meta: current.Meta})
		require.NoError(t, err)
		assert.Equal(t, before, networkSerial(t, manager, account.Id))

		_, _, _, _, err = manager.LoginPeer(ctx, types.PeerLogin{WireGuardPubKey: peer1.Key, SSHKey: "ssh-ed25519 AAAAnew", Meta: current.Meta})
		require.NoError(t, err)
		assert.Greater(t, networkSerial(t, manager, account.Id), before)
	})

	t.Run("LoginPeer replaces the auth key without bumping", func(t *testing.T) {
		current, err := manager.Store.GetPeerByID(ctx, nbstore.LockingStrengthNone, account.Id, peer1.ID)
		require.NoError(t, err)
		login := types.PeerLogin{WireGuardPubKey: peer1.Key, SSHKey: current.SSHKey, Meta: current.Meta}

		prevLevel := log.GetLevel()
		log.SetLevel(log.DebugLevel)
		t.Cleanup(func() { log.SetLevel(prevLevel) })
		hook := logtest.NewGlobal()
		t.Cleanup(hook.Reset)

		// A first key is routine; replacing or dropping a stored one is rare and logged at info.
		before := networkSerial(t, manager, account.Id)
		for _, step := range []struct {
			authKey string
			level   log.Level
		}{
			{"auth-key-1", log.DebugLevel},
			{"auth-key-2", log.InfoLevel},
			{"", log.InfoLevel},
		} {
			hook.Reset()
			login.AuthPubKey = step.authKey
			_, _, _, _, err = manager.LoginPeer(ctx, login)
			require.NoError(t, err)

			saved, err := manager.Store.GetPeerByID(ctx, nbstore.LockingStrengthNone, account.Id, peer1.ID)
			require.NoError(t, err)
			assert.Equal(t, step.authKey, saved.AuthPubKey, "every login must replace the stored auth key, empty included")

			var changes []*log.Entry
			for _, e := range hook.AllEntries() {
				if strings.Contains(e.Message, "peer auth key") {
					changes = append(changes, e)
				}
			}
			require.Len(t, changes, 1, "the auth key change to %q must be logged once", step.authKey)
			assert.Equal(t, step.level, changes[0].Level, "log level, message %q", changes[0].Message)
		}
		assert.Equal(t, before, networkSerial(t, manager, account.Id), "the auth key is in no network map")
	})

	t.Run("MarkPeerConnected and MarkPeerDisconnected", func(t *testing.T) {
		session := time.Now().UTC().UnixNano()

		before := networkSerial(t, manager, account.Id)
		require.NoError(t, manager.MarkPeerConnected(ctx, peer2.Key, account.Id, session, nil))
		require.NoError(t, manager.MarkPeerDisconnected(ctx, peer2.Key, account.Id, session))
		assert.Equal(t, before, networkSerial(t, manager, account.Id), "regular peers must not bump")

		expired, err := manager.Store.GetPeerByID(ctx, nbstore.LockingStrengthNone, account.Id, peer2.ID)
		require.NoError(t, err)
		expired.Status.LoginExpired = true
		require.NoError(t, manager.Store.SavePeer(ctx, account.Id, expired))

		session += 2
		require.NoError(t, manager.MarkPeerConnected(ctx, peer2.Key, account.Id, session, nil))
		afterExpired := networkSerial(t, manager, account.Id)
		assert.Equal(t, before, afterExpired, "login-expired reconnect writes no network map data")

		embedded, err := manager.Store.GetPeerByID(ctx, nbstore.LockingStrengthNone, account.Id, peer2.ID)
		require.NoError(t, err)
		embedded.Status.LoginExpired = false
		embedded.ProxyMeta.Embedded = true
		require.NoError(t, manager.Store.SavePeer(ctx, account.Id, embedded))

		require.NoError(t, manager.MarkPeerDisconnected(ctx, peer2.Key, account.Id, session))
		afterDisconnect := networkSerial(t, manager, account.Id)
		assert.Greater(t, afterDisconnect, afterExpired, "embedded proxy disconnect must bump")

		session += 2
		require.NoError(t, manager.MarkPeerConnected(ctx, peer2.Key, account.Id, session, nil))
		assert.Greater(t, networkSerial(t, manager, account.Id), afterDisconnect, "embedded proxy connect must bump")
	})

	t.Run("embedded proxy write is not applied when the increment fails", func(t *testing.T) {
		embedded, err := manager.Store.GetPeerByID(ctx, nbstore.LockingStrengthNone, account.Id, peer2.ID)
		require.NoError(t, err)
		require.True(t, embedded.ProxyMeta.Embedded)
		session := embedded.Status.SessionStartedAt

		original := manager.Store
		manager.Store = &serialFailingStore{Store: original}
		t.Cleanup(func() { manager.Store = original })

		require.Error(t, manager.MarkPeerDisconnected(ctx, peer2.Key, account.Id, session))
		current, err := original.GetPeerByID(ctx, nbstore.LockingStrengthNone, account.Id, peer2.ID)
		require.NoError(t, err)
		assert.Equal(t, session, current.Status.SessionStartedAt, "a failed increment leaves the connection untouched")
		assert.True(t, current.Status.Connected)

		manager.Store = original
		before := networkSerial(t, manager, account.Id)
		require.NoError(t, manager.MarkPeerConnected(ctx, peer2.Key, account.Id, session-1, nil))
		assert.Greater(t, networkSerial(t, manager, account.Id), before, "a write that does not apply still bumped")
		current, err = original.GetPeerByID(ctx, nbstore.LockingStrengthNone, account.Id, peer2.ID)
		require.NoError(t, err)
		assert.Equal(t, session, current.Status.SessionStartedAt)
	})
}

type serialFailingStore struct {
	nbstore.Store
}

func (s *serialFailingStore) IncrementNetworkSerial(context.Context, string) error {
	return errors.New("increment failed")
}

type txCountingStore struct {
	nbstore.Store
	txs atomic.Int32
}

func (s *txCountingStore) ExecuteInTransaction(ctx context.Context, f func(nbstore.Store) error) error {
	s.txs.Add(1)
	return s.Store.ExecuteInTransaction(ctx, f)
}

func TestPeerSyncAndLogin_LockOnlyOnChange(t *testing.T) {
	manager, _, account, peer1, _, _ := setupNetworkMapTest(t)
	ctx := context.Background()
	counting := &txCountingStore{Store: manager.Store}
	manager.Store = counting

	current, err := manager.Store.GetPeerByID(ctx, nbstore.LockingStrengthNone, account.Id, peer1.ID)
	require.NoError(t, err)

	t.Run("SyncPeer without meta change opens no transaction", func(t *testing.T) {
		counting.txs.Store(0)
		_, _, _, _, err := manager.SyncPeer(ctx, types.PeerSync{WireGuardPubKey: peer1.Key, Meta: current.Meta}, account.Id)
		require.NoError(t, err)
		assert.Zero(t, counting.txs.Load())
	})

	t.Run("SyncPeer with meta change saves in one transaction", func(t *testing.T) {
		counting.txs.Store(0)
		meta := current.Meta
		meta.Hostname = "lock-on-change-host"
		_, _, _, _, err := manager.SyncPeer(ctx, types.PeerSync{WireGuardPubKey: peer1.Key, Meta: meta}, account.Id)
		require.NoError(t, err)
		assert.Equal(t, int32(1), counting.txs.Load())

		saved, err := manager.Store.GetPeerByID(ctx, nbstore.LockingStrengthNone, account.Id, peer1.ID)
		require.NoError(t, err)
		assert.Equal(t, "lock-on-change-host", saved.Meta.Hostname)
	})

	t.Run("LoginPeer without change opens no transaction", func(t *testing.T) {
		saved, err := manager.Store.GetPeerByID(ctx, nbstore.LockingStrengthNone, account.Id, peer1.ID)
		require.NoError(t, err)

		counting.txs.Store(0)
		_, _, _, _, err = manager.LoginPeer(ctx, types.PeerLogin{WireGuardPubKey: peer1.Key, SSHKey: saved.SSHKey, Meta: saved.Meta})
		require.NoError(t, err)
		assert.Zero(t, counting.txs.Load())
	})

	t.Run("LoginPeer with new ssh key saves in one transaction", func(t *testing.T) {
		counting.txs.Store(0)
		_, _, _, _, err := manager.LoginPeer(ctx, types.PeerLogin{WireGuardPubKey: peer1.Key, SSHKey: "ssh-ed25519 AAAAlockonchange", Meta: current.Meta})
		require.NoError(t, err)
		assert.Equal(t, int32(1), counting.txs.Load())

		saved, err := manager.Store.GetPeerByID(ctx, nbstore.LockingStrengthNone, account.Id, peer1.ID)
		require.NoError(t, err)
		assert.Equal(t, "ssh-ed25519 AAAAlockonchange", saved.SSHKey)
	})

	t.Run("LoginPeer rejects a user mismatch without a transaction", func(t *testing.T) {
		counting.txs.Store(0)
		_, _, _, _, err := manager.LoginPeer(ctx, types.PeerLogin{WireGuardPubKey: peer1.Key, UserID: "someone-else", SSHKey: "ssh-ed25519 AAAAother", Meta: current.Meta})
		assert.Equal(t, status.NewPeerLoginMismatchError(), err)
		assert.Zero(t, counting.txs.Load())

		saved, err := manager.Store.GetPeerByID(ctx, nbstore.LockingStrengthNone, account.Id, peer1.ID)
		require.NoError(t, err)
		assert.Equal(t, "ssh-ed25519 AAAAlockonchange", saved.SSHKey, "a rejected login must not store its ssh key")
	})

	t.Run("LoginPeer rejects disallowed extra DNS labels without a transaction", func(t *testing.T) {
		counting.txs.Store(0)
		_, _, _, _, err := manager.LoginPeer(ctx, types.PeerLogin{WireGuardPubKey: peer1.Key, SSHKey: "ssh-ed25519 AAAAlabels", ExtraDNSLabels: []string{"extra"}, Meta: current.Meta})
		errStatus, ok := status.FromError(err)
		require.True(t, ok, "expected a status error, got %v", err)
		assert.Equal(t, status.PreconditionFailed, errStatus.Type())
		assert.Zero(t, counting.txs.Load())
	})
}

func TestCheckPeerMaySync(t *testing.T) {
	manager, _, account, peer1, peer2, _ := setupNetworkMapTest(t)
	ctx := context.Background()

	require.NoError(t, manager.CheckPeerMaySync(ctx, account.Id, peer1.Key, nil))

	expired, err := manager.Store.GetPeerByID(ctx, nbstore.LockingStrengthNone, account.Id, peer1.ID)
	require.NoError(t, err)
	expired.Status.LoginExpired = true
	require.NoError(t, manager.Store.SavePeer(ctx, account.Id, expired))
	assert.Equal(t, status.NewPeerLoginExpiredError(), manager.CheckPeerMaySync(ctx, account.Id, peer1.Key, nil))

	owner := types.NewRegularUser("blocked-owner", "", "")
	owner.AccountID = account.Id
	owner.Blocked = true
	require.NoError(t, manager.Store.SaveUser(ctx, owner))
	blocked, err := manager.Store.GetPeerByID(ctx, nbstore.LockingStrengthNone, account.Id, peer2.ID)
	require.NoError(t, err)
	blocked.UserID = owner.Id
	require.NoError(t, manager.Store.SavePeer(ctx, account.Id, blocked))
	err = manager.CheckPeerMaySync(ctx, account.Id, peer2.Key, nil)
	errStatus, ok := status.FromError(err)
	require.True(t, ok, "expected a status error, got %v", err)
	assert.Equal(t, status.PermissionDenied, errStatus.Type())

	assert.Equal(t, status.NewPeerNotRegisteredError(), manager.CheckPeerMaySync(ctx, account.Id, "unknown-key", nil))
}

type failingPeerLookupStore struct {
	nbstore.Store
}

func (s *failingPeerLookupStore) GetPeerByPeerPubKey(context.Context, nbstore.LockingStrength, string) (*nbpeer.Peer, error) {
	return nil, status.Errorf(status.Internal, "issue getting peer from store: connection reset")
}

func TestPeerLookupErrorKeepsTransientStoreErrors(t *testing.T) {
	manager, _, account, peer1, _, _ := setupNetworkMapTest(t)
	ctx := context.Background()
	manager.Store = &failingPeerLookupStore{Store: manager.Store}

	err := manager.CheckPeerMaySync(ctx, account.Id, peer1.Key, nil)
	errStatus, ok := status.FromError(err)
	require.True(t, ok, "expected a status error, got %v", err)
	assert.Equal(t, status.Internal, errStatus.Type(), "a store failure must not look like an unregistered peer")

	_, _, _, _, err = manager.SyncPeer(ctx, types.PeerSync{WireGuardPubKey: peer1.Key}, account.Id)
	errStatus, ok = status.FromError(err)
	require.True(t, ok, "expected a status error, got %v", err)
	assert.Equal(t, status.Internal, errStatus.Type(), "a store failure must not look like an unregistered peer")
}
