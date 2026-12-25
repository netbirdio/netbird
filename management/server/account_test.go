package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus/push"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/mock/gomock"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	nbdns "github.com/netbirdio/netbird/dns"
	"github.com/netbirdio/netbird/idp/dex"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/controller"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/update_channel"
	"github.com/netbirdio/netbird/management/internals/controllers/peerliveness"
	"github.com/netbirdio/netbird/management/internals/controllers/peerliveness/peerlivenesstest"
	"github.com/netbirdio/netbird/management/internals/modules/peers"
	ephemeral_manager "github.com/netbirdio/netbird/management/internals/modules/peers/ephemeral/manager"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/domain"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/proxy"
	proxymanager "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/proxy/manager"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service"
	reverseproxymanager "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service/manager"
	"github.com/netbirdio/netbird/management/internals/modules/zones"
	networkmapdb "github.com/netbirdio/netbird/management/internals/network_map_db"
	networkmapdbfactory "github.com/netbirdio/netbird/management/internals/network_map_db/factory"
	networkmap_sqlite "github.com/netbirdio/netbird/management/internals/network_map_db/sqlite"
	"github.com/netbirdio/netbird/management/internals/server/config"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	nbAccount "github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/cache"
	"github.com/netbirdio/netbird/management/server/http/testing/testing_tools"
	"github.com/netbirdio/netbird/management/server/idp"
	"github.com/netbirdio/netbird/management/server/instance"
	"github.com/netbirdio/netbird/management/server/job"
	resourceTypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
	routerTypes "github.com/netbirdio/netbird/management/server/networks/routers/types"
	networkTypes "github.com/netbirdio/netbird/management/server/networks/types"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/posture"
	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/management/server/util"
	"github.com/netbirdio/netbird/route"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/status"
)

func verifyCanAddPeerToAccount(t *testing.T, manager nbAccount.Manager, account *types.Account, userID string) {
	t.Helper()
	peer := &nbpeer.Peer{
		Key:  "BhRPtynAAYRDy08+q4HTMsos8fs4plTP4NOSh7C1ry8=",
		Name: "test-host@netbird.io",
		Meta: nbpeer.PeerSystemMeta{
			Hostname:  "test-host@netbird.io",
			GoOS:      "linux",
			Kernel:    "Linux",
			Core:      "21.04",
			Platform:  "x86_64",
			OS:        "Ubuntu",
			WtVersion: "development",
			UIVersion: "development",
		},
	}

	var setupKey string
	for _, key := range account.SetupKeys {
		setupKey = key.Key
	}

	_, _, _, _, err := manager.AddPeer(context.Background(), "", setupKey, userID, peer, false)
	if err != nil {
		t.Error("expected to add new peer successfully after creating new account, but failed", err)
	}
}

func verifyNewAccountHasDefaultFields(t *testing.T, account *types.Account, createdBy, domain string, expectedUsers []string) {
	t.Helper()
	if len(account.Peers) != 0 {
		t.Errorf("expected account to have len(Peers) = %v, got %v", 0, len(account.Peers))
	}

	if len(account.SetupKeys) != 0 {
		t.Errorf("expected account to have len(SetupKeys) = %v, got %v", 2, len(account.SetupKeys))
	}

	ipNet := net.IPNet{IP: net.ParseIP("100.64.0.0"), Mask: net.IPMask{255, 192, 0, 0}}
	if !ipNet.Contains(account.Network.Net.IP) {
		t.Errorf("expected account's Network to be a subnet of %v, got %v", ipNet.String(), account.Network.Net.String())
	}

	g, err := account.GetGroupAll()
	if err != nil {
		t.Fatal(err)
	}
	if g.Name != "All" {
		t.Errorf("expecting account to have group ALL added by default")
	}
	if len(account.Users) != len(expectedUsers) {
		t.Errorf("expecting account to have %d users, got %d", len(expectedUsers), len(account.Users))
	}

	if account.Users[createdBy] == nil {
		t.Errorf("expecting account to have createdBy user %s in a user map ", createdBy)
	}

	for _, expectedUserID := range expectedUsers {
		if account.Users[expectedUserID] == nil {
			t.Errorf("expecting account to have a user %s in a user map", expectedUserID)
		}
	}

	if account.CreatedBy != createdBy {
		t.Errorf("expecting newly created account to be created by user %s, got %s", createdBy, account.CreatedBy)
	}

	if account.CreatedAt.IsZero() {
		t.Errorf("expecting newly created account to have a non-zero creation time")
	}

	if account.Domain != domain {
		t.Errorf("expecting newly created account to have domain %s, got %s", domain, account.Domain)
	}
}

func TestAccount_GetPeerNetworkMap(t *testing.T) {
	peerID1 := "peer-1"
	peerID2 := "peer-2"
	// peerID3 := "peer-3"
	tt := []struct {
		name                 string
		accountSettings      types.Settings
		peerID               string
		expectedPeers        []string
		expectedOfflinePeers []string
		peers                map[string]*nbpeer.Peer
	}{
		{
			name:                 "Should return ALL peers when global peer login expiration disabled",
			accountSettings:      types.Settings{PeerLoginExpirationEnabled: false, PeerLoginExpiration: time.Hour},
			peerID:               peerID1,
			expectedPeers:        []string{peerID2},
			expectedOfflinePeers: []string{},
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					ID:       peerID1,
					Key:      "peer-1-key",
					IP:       netip.AddrFrom4([4]byte{100, 64, 0, 1}),
					IPv6:     netip.MustParseAddr("fd00::6440:1"),
					Name:     peerID1,
					DNSLabel: peerID1,
					Status: &nbpeer.PeerStatus{
						LastSeen:     time.Now().UTC(),
						Connected:    false,
						LoginExpired: true,
					},
					UserID:    userID,
					LastLogin: util.ToPtr(time.Now().UTC().Add(-time.Hour * 24 * 30 * 30)),
				},
				"peer-2": {
					ID:       peerID2,
					Key:      "peer-2-key",
					IP:       netip.AddrFrom4([4]byte{100, 64, 0, 1}),
					IPv6:     netip.MustParseAddr("fd00::6440:1"),
					Name:     peerID2,
					DNSLabel: peerID2,
					Status: &nbpeer.PeerStatus{
						LastSeen:     time.Now().UTC(),
						Connected:    false,
						LoginExpired: false,
					},
					UserID:                 userID,
					LastLogin:              util.ToPtr(time.Now().UTC()),
					LoginExpirationEnabled: true,
				},
			},
		},
		{
			name:                 "Should return no peers when global peer login expiration enabled and peers expired",
			accountSettings:      types.Settings{PeerLoginExpirationEnabled: true, PeerLoginExpiration: time.Hour},
			peerID:               peerID1,
			expectedPeers:        []string{},
			expectedOfflinePeers: []string{peerID2},
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					ID:       peerID1,
					Key:      "peer-1-key",
					IP:       netip.AddrFrom4([4]byte{100, 64, 0, 1}),
					IPv6:     netip.MustParseAddr("fd00::6440:1"),
					Name:     peerID1,
					DNSLabel: peerID1,
					Status: &nbpeer.PeerStatus{
						LastSeen:     time.Now().UTC(),
						Connected:    false,
						LoginExpired: true,
					},
					UserID:                 userID,
					LastLogin:              util.ToPtr(time.Now().UTC().Add(-time.Hour * 24 * 30 * 30)),
					LoginExpirationEnabled: true,
				},
				"peer-2": {
					ID:       peerID2,
					Key:      "peer-2-key",
					IP:       netip.AddrFrom4([4]byte{100, 64, 0, 1}),
					IPv6:     netip.MustParseAddr("fd00::6440:1"),
					Name:     peerID2,
					DNSLabel: peerID2,
					Status: &nbpeer.PeerStatus{
						LastSeen:     time.Now().UTC(),
						Connected:    false,
						LoginExpired: true,
					},
					UserID:                 userID,
					LastLogin:              util.ToPtr(time.Now().UTC().Add(-time.Hour * 24 * 30 * 30)),
					LoginExpirationEnabled: true,
				},
			},
		},
		// {
		// 	name:                 "Should return only peers that are approved when peer approval is enabled",
		// 	accountSettings:      Settings{PeerApprovalEnabled: true},
		// 	peerID:               peerID1,
		// 	expectedPeers:        []string{peerID3},
		// 	expectedOfflinePeers: []string{},
		// 	peers: map[string]*Peer{
		// 		"peer-1": {
		// 			ID:       peerID1,
		// 			Key:      "peer-1-key",
		// 			IP:       netip.AddrFrom4([4]byte{100, 64, 0, 1}),
		// 			Name:     peerID1,
		// 			DNSLabel: peerID1,
		// 			Status: &PeerStatus{
		// 				LastSeen:  time.Now().UTC(),
		// 				Connected: false,
		// 				Approved:  true,
		// 			},
		// 			UserID:    userID,
		// 			LastLogin: time.Now().UTC().Add(-time.Hour * 24 * 30 * 30),
		// 		},
		// 		"peer-2": {
		// 			ID:       peerID2,
		// 			Key:      "peer-2-key",
		// 			IP:       netip.AddrFrom4([4]byte{100, 64, 0, 1}),
		// 			Name:     peerID2,
		// 			DNSLabel: peerID2,
		// 			Status: &PeerStatus{
		// 				LastSeen:  time.Now().UTC(),
		// 				Connected: false,
		// 				Approved:  false,
		// 			},
		// 			UserID:    userID,
		// 			LastLogin: time.Now().UTC().Add(-time.Hour * 24 * 30 * 30),
		// 		},
		// 		"peer-3": {
		// 			ID:       peerID3,
		// 			Key:      "peer-3-key",
		// 			IP:       netip.AddrFrom4([4]byte{100, 64, 0, 1}),
		// 			Name:     peerID3,
		// 			DNSLabel: peerID3,
		// 			Status: &PeerStatus{
		// 				LastSeen:  time.Now().UTC(),
		// 				Connected: false,
		// 				Approved:  true,
		// 			},
		// 			UserID:    userID,
		// 			LastLogin: time.Now().UTC().Add(-time.Hour * 24 * 30 * 30),
		// 		},
		// 	},
		// },
		// {
		// 	name:                 "Should return all peers when peer approval is disabled",
		// 	accountSettings:      Settings{PeerApprovalEnabled: false},
		// 	peerID:               peerID1,
		// 	expectedPeers:        []string{peerID2, peerID3},
		// 	expectedOfflinePeers: []string{},
		// 	peers: map[string]*Peer{
		// 		"peer-1": {
		// 			ID:       peerID1,
		// 			Key:      "peer-1-key",
		// 			IP:       netip.AddrFrom4([4]byte{100, 64, 0, 1}),
		// 			Name:     peerID1,
		// 			DNSLabel: peerID1,
		// 			Status: &PeerStatus{
		// 				LastSeen:  time.Now().UTC(),
		// 				Connected: false,
		// 				Approved:  true,
		// 			},
		// 			UserID:    userID,
		// 			LastLogin: time.Now().UTC().Add(-time.Hour * 24 * 30 * 30),
		// 		},
		// 		"peer-2": {
		// 			ID:       peerID2,
		// 			Key:      "peer-2-key",
		// 			IP:       netip.AddrFrom4([4]byte{100, 64, 0, 1}),
		// 			Name:     peerID2,
		// 			DNSLabel: peerID2,
		// 			Status: &PeerStatus{
		// 				LastSeen:  time.Now().UTC(),
		// 				Connected: false,
		// 				Approved:  false,
		// 			},
		// 			UserID:    userID,
		// 			LastLogin: time.Now().UTC().Add(-time.Hour * 24 * 30 * 30),
		// 		},
		// 		"peer-3": {
		// 			ID:       peerID3,
		// 			Key:      "peer-3-key",
		// 			IP:       netip.AddrFrom4([4]byte{100, 64, 0, 1}),
		// 			Name:     peerID3,
		// 			DNSLabel: peerID3,
		// 			Status: &PeerStatus{
		// 				LastSeen:  time.Now().UTC(),
		// 				Connected: false,
		// 				Approved:  true,
		// 			},
		// 			UserID:    userID,
		// 			LastLogin: time.Now().UTC().Add(-time.Hour * 24 * 30 * 30),
		// 		},
		// 	},
		// },
		// {
		// 	name:                 "Should return no peers when peer approval is enabled and the requesting peer is not approved",
		// 	accountSettings:      Settings{PeerApprovalEnabled: true},
		// 	peerID:               peerID1,
		// 	expectedPeers:        []string{},
		// 	expectedOfflinePeers: []string{},
		// 	peers: map[string]*Peer{
		// 		"peer-1": {
		// 			ID:       peerID1,
		// 			Key:      "peer-1-key",
		// 			IP:       netip.AddrFrom4([4]byte{100, 64, 0, 1}),
		// 			Name:     peerID1,
		// 			DNSLabel: peerID1,
		// 			Status: &PeerStatus{
		// 				LastSeen:  time.Now().UTC(),
		// 				Connected: false,
		// 				Approved:  false,
		// 			},
		// 			UserID:    userID,
		// 			LastLogin: time.Now().UTC().Add(-time.Hour * 24 * 30 * 30),
		// 		},
		// 		"peer-2": {
		// 			ID:       peerID2,
		// 			Key:      "peer-2-key",
		// 			IP:       netip.AddrFrom4([4]byte{100, 64, 0, 1}),
		// 			Name:     peerID2,
		// 			DNSLabel: peerID2,
		// 			Status: &PeerStatus{
		// 				LastSeen:  time.Now().UTC(),
		// 				Connected: false,
		// 				Approved:  true,
		// 			},
		// 			UserID:    userID,
		// 			LastLogin: time.Now().UTC().Add(-time.Hour * 24 * 30 * 30),
		// 		},
		// 		"peer-3": {
		// 			ID:       peerID3,
		// 			Key:      "peer-3-key",
		// 			IP:       netip.AddrFrom4([4]byte{100, 64, 0, 1}),
		// 			Name:     peerID3,
		// 			DNSLabel: peerID3,
		// 			Status: &PeerStatus{
		// 				LastSeen:  time.Now().UTC(),
		// 				Connected: false,
		// 				Approved:  true,
		// 			},
		// 			UserID:    userID,
		// 			LastLogin: time.Now().UTC().Add(-time.Hour * 24 * 30 * 30),
		// 		},
		// 	},
		// },
	}

	netIP := net.IP{100, 64, 0, 0}
	netMask := net.IPMask{255, 255, 0, 0}
	network := &types.Network{
		Identifier: "network",
		Net:        net.IPNet{IP: netIP, Mask: netMask},
		Dns:        "netbird.selfhosted",
		Serial:     0,
		Mu:         sync.Mutex{},
	}

	for _, testCase := range tt {
		account := newAccountWithId(context.Background(), "account-1", userID, "netbird.io", "", "", false)
		account.UpdateSettings(&testCase.accountSettings)
		account.Network = network
		account.Peers = testCase.peers
		for _, peer := range account.Peers {
			all, _ := account.GetGroupAll()
			account.Groups[all.ID].Peers = append(account.Groups[all.ID].Peers, peer.ID)
		}

		validatedPeers := map[string]struct{}{}
		for p := range account.Peers {
			validatedPeers[p] = struct{}{}
		}

		networkMap := account.GetPeerNetworkMapFromComponents(context.Background(), testCase.peerID, "netbird.io", nil, validatedPeers, account.GetResourcePoliciesMap(), account.GetResourceRoutersMap(), nil, account.GetActiveGroupUsers())
		assert.Len(t, networkMap.Peers, len(testCase.expectedPeers))
		assert.Len(t, networkMap.OfflinePeers, len(testCase.expectedOfflinePeers))
	}
}

func TestNewAccount(t *testing.T) {
	domain := "netbird.io"
	userId := "account_creator"
	accountID := "account_id"
	account := newAccountWithId(context.Background(), accountID, userId, domain, "", "", false)
	verifyNewAccountHasDefaultFields(t, account, userId, domain, []string{userId})
}

func TestAccountManager_GetOrCreateAccountByUser(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	account, err := manager.GetOrCreateAccountByUser(context.Background(), auth.UserAuth{UserId: userID, Domain: ""})
	if err != nil {
		t.Fatal(err)
	}
	if account == nil {
		t.Fatalf("expected to create an account for a user %s", userID)
		return
	}

	account, err = manager.Store.GetAccountByUser(context.Background(), userID)
	if err != nil {
		t.Errorf("expected to get existing account after creation, no account was found for a user %s", userID)
		return
	}

	if account != nil && account.Users[userID] == nil {
		t.Fatalf("expected to create an account for a user %s but no user was found after creation under the account %s", userID, account.Id)
		return
	}

	// check the corresponding events that should have been generated
	ev := getEvent(t, account.Id, manager, activity.AccountCreated)

	assert.NotNil(t, ev)
	assert.Equal(t, account.Id, ev.AccountID)
	assert.Equal(t, userID, ev.InitiatorID)
	assert.Equal(t, account.Id, ev.TargetID)
}

func TestDefaultAccountManager_GetAccountIDFromToken(t *testing.T) {
	type initUserParams auth.UserAuth

	var (
		publicDomain  = "public.com"
		privateDomain = "private.com"
		unknownDomain = "unknown.com"
	)

	defaultInitAccount := initUserParams{
		Domain: publicDomain,
		UserId: "defaultUser",
	}

	initUnknown := defaultInitAccount
	initUnknown.DomainCategory = types.UnknownCategory
	initUnknown.Domain = unknownDomain

	privateInitAccount := defaultInitAccount
	privateInitAccount.Domain = privateDomain
	privateInitAccount.DomainCategory = types.PrivateCategory

	testCases := []struct {
		name                        string
		inputClaims                 auth.UserAuth
		inputInitUserParams         initUserParams
		inputUpdateAttrs            bool
		inputUpdateClaimAccount     bool
		testingFunc                 require.ComparisonAssertionFunc
		expectedMSG                 string
		expectedUserRole            types.UserRole
		expectedDomainCategory      string
		expectedDomain              string
		expectedPrimaryDomainStatus bool
		expectedCreatedBy           string
		expectedUsers               []string
	}{
		{
			name: "New User With Public Domain",
			inputClaims: auth.UserAuth{
				Domain:         publicDomain,
				UserId:         "pub-domain-user",
				DomainCategory: types.PublicCategory,
			},
			inputInitUserParams:         defaultInitAccount,
			testingFunc:                 require.NotEqual,
			expectedMSG:                 "account IDs shouldn't match",
			expectedUserRole:            types.UserRoleOwner,
			expectedDomainCategory:      "",
			expectedDomain:              publicDomain,
			expectedPrimaryDomainStatus: false,
			expectedCreatedBy:           "pub-domain-user",
			expectedUsers:               []string{"pub-domain-user"},
		},
		{
			name: "New User With Unknown Domain",
			inputClaims: auth.UserAuth{
				Domain:         unknownDomain,
				UserId:         "unknown-domain-user",
				DomainCategory: types.UnknownCategory,
			},
			inputInitUserParams:         initUnknown,
			testingFunc:                 require.NotEqual,
			expectedMSG:                 "account IDs shouldn't match",
			expectedUserRole:            types.UserRoleOwner,
			expectedDomain:              unknownDomain,
			expectedDomainCategory:      "",
			expectedPrimaryDomainStatus: false,
			expectedCreatedBy:           "unknown-domain-user",
			expectedUsers:               []string{"unknown-domain-user"},
		},
		{
			name: "New User With Private Domain",
			inputClaims: auth.UserAuth{
				Domain:         privateDomain,
				UserId:         "pvt-domain-user",
				DomainCategory: types.PrivateCategory,
			},
			inputInitUserParams:         defaultInitAccount,
			testingFunc:                 require.NotEqual,
			expectedMSG:                 "account IDs shouldn't match",
			expectedUserRole:            types.UserRoleOwner,
			expectedDomain:              privateDomain,
			expectedDomainCategory:      types.PrivateCategory,
			expectedPrimaryDomainStatus: true,
			expectedCreatedBy:           "pvt-domain-user",
			expectedUsers:               []string{"pvt-domain-user"},
		},
		{
			name: "New Regular User With Existing Private Domain",
			inputClaims: auth.UserAuth{
				Domain:         privateDomain,
				UserId:         "new-pvt-domain-user",
				DomainCategory: types.PrivateCategory,
			},
			inputUpdateAttrs:            true,
			inputInitUserParams:         privateInitAccount,
			testingFunc:                 require.Equal,
			expectedMSG:                 "account IDs should match",
			expectedUserRole:            types.UserRoleUser,
			expectedDomain:              privateDomain,
			expectedDomainCategory:      types.PrivateCategory,
			expectedPrimaryDomainStatus: true,
			expectedCreatedBy:           defaultInitAccount.UserId,
			expectedUsers:               []string{defaultInitAccount.UserId, "new-pvt-domain-user"},
		},
		{
			name: "Existing User With Existing Reclassified Private Domain",
			inputClaims: auth.UserAuth{
				Domain:         defaultInitAccount.Domain,
				UserId:         defaultInitAccount.UserId,
				DomainCategory: types.PrivateCategory,
			},
			inputInitUserParams:         defaultInitAccount,
			testingFunc:                 require.Equal,
			expectedMSG:                 "account IDs should match",
			expectedUserRole:            types.UserRoleOwner,
			expectedDomain:              defaultInitAccount.Domain,
			expectedDomainCategory:      types.PrivateCategory,
			expectedPrimaryDomainStatus: true,
			expectedCreatedBy:           defaultInitAccount.UserId,
			expectedUsers:               []string{defaultInitAccount.UserId},
		},
		{
			name: "Existing Account Id With Existing Reclassified Private Domain",
			inputClaims: auth.UserAuth{
				Domain:         defaultInitAccount.Domain,
				UserId:         defaultInitAccount.UserId,
				DomainCategory: types.PrivateCategory,
			},
			inputUpdateClaimAccount:     true,
			inputInitUserParams:         defaultInitAccount,
			testingFunc:                 require.Equal,
			expectedMSG:                 "account IDs should match",
			expectedUserRole:            types.UserRoleOwner,
			expectedDomain:              defaultInitAccount.Domain,
			expectedDomainCategory:      types.PrivateCategory,
			expectedPrimaryDomainStatus: true,
			expectedCreatedBy:           defaultInitAccount.UserId,
			expectedUsers:               []string{defaultInitAccount.UserId},
		},
		{
			name: "User With Private Category And Empty Domain",
			inputClaims: auth.UserAuth{
				Domain:         "",
				UserId:         "pvt-domain-user",
				DomainCategory: types.PrivateCategory,
			},
			inputInitUserParams:         defaultInitAccount,
			testingFunc:                 require.NotEqual,
			expectedMSG:                 "account IDs shouldn't match",
			expectedUserRole:            types.UserRoleOwner,
			expectedDomain:              "",
			expectedDomainCategory:      "",
			expectedPrimaryDomainStatus: false,
			expectedCreatedBy:           "pvt-domain-user",
			expectedUsers:               []string{"pvt-domain-user"},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			manager, _, _ := createManagerWithNetworkMapStore(t)

			accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: testCase.inputInitUserParams.UserId, Domain: testCase.inputInitUserParams.Domain})
			require.NoError(t, err, "create init user failed")

			initAccount, err := manager.Store.GetAccount(context.Background(), accountID)
			require.NoError(t, err, "get init account failed")

			if testCase.inputUpdateAttrs {
				err = manager.updateAccountDomainAttributesIfNotUpToDate(context.Background(), initAccount.Id, auth.UserAuth{UserId: testCase.inputInitUserParams.UserId, Domain: testCase.inputInitUserParams.Domain, DomainCategory: testCase.inputInitUserParams.DomainCategory}, true)
				require.NoError(t, err, "update init user failed")
			}

			if testCase.inputUpdateClaimAccount {
				testCase.inputClaims.AccountId = initAccount.Id
			}

			accountID, _, err = manager.GetAccountIDFromUserAuth(context.Background(), testCase.inputClaims)
			require.NoError(t, err, "support function failed")

			account, err := manager.Store.GetAccount(context.Background(), accountID)
			require.NoError(t, err, "get account failed")

			verifyNewAccountHasDefaultFields(t, account, testCase.expectedCreatedBy, testCase.inputClaims.Domain, testCase.expectedUsers)
			verifyCanAddPeerToAccount(t, manager, account, testCase.expectedCreatedBy)

			testCase.testingFunc(t, initAccount.Id, account.Id, testCase.expectedMSG)

			require.EqualValues(t, testCase.expectedUserRole, account.Users[testCase.inputClaims.UserId].Role, "expected user role should match")
			require.EqualValues(t, testCase.expectedDomainCategory, account.DomainCategory, "expected account domain category should match")
			require.EqualValues(t, testCase.expectedPrimaryDomainStatus, account.IsDomainPrimaryAccount, "expected account primary status should match")
			require.EqualValues(t, testCase.expectedDomain, account.Domain, "expected account domain should match")
		})
	}
}

func TestDefaultAccountManager_SyncUserJWTGroups(t *testing.T) {
	userId := "user-id"
	domain := "test.domain"
	_ = newAccountWithId(context.Background(), "", userId, domain, "", "", false)
	manager, _, _ := createManagerWithNetworkMapStore(t)
	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userId, Domain: domain})
	require.NoError(t, err, "create init user failed")
	// as initAccount was created without account id we have to take the id after account initialization
	// that happens inside the GetAccountIDByUserID where the id is getting generated
	// it is important to set the id as it help to avoid creating additional account with empty Id and re-pointing indices to it
	initAccount, err := manager.Store.GetAccount(context.Background(), accountID)
	require.NoError(t, err, "get init account failed")
	claims := auth.UserAuth{
		AccountId:      accountID, // is empty as it is based on accountID right after initialization of initAccount
		Domain:         domain,
		UserId:         userId,
		DomainCategory: "test-category",
		Groups:         []string{"group1", "group2"},
	}
	t.Run("JWT groups disabled", func(t *testing.T) {
		err := manager.SyncUserJWTGroups(context.Background(), claims)
		require.NoError(t, err, "synt user jwt groups failed")
		account, err := manager.Store.GetAccount(context.Background(), accountID)
		require.NoError(t, err, "get account failed")
		require.Len(t, account.Groups, 1, "only ALL group should exists")
	})
	t.Run("JWT groups enabled without claim name", func(t *testing.T) {
		initAccount.Settings.JWTGroupsEnabled = true
		err := manager.Store.SaveAccount(context.Background(), initAccount)
		require.NoError(t, err, "save account failed")
		require.Len(t, manager.Store.GetAllAccounts(context.Background()), 1, "only one account should exist")
		err = manager.SyncUserJWTGroups(context.Background(), claims)
		require.NoError(t, err, "synt user jwt groups failed")
		account, err := manager.Store.GetAccount(context.Background(), accountID)
		require.NoError(t, err, "get account failed")
		require.Len(t, account.Groups, 1, "if group claim is not set no group added from JWT")
	})
	t.Run("JWT groups enabled", func(t *testing.T) {
		initAccount.Settings.JWTGroupsEnabled = true
		initAccount.Settings.JWTGroupsClaimName = "idp-groups"
		err := manager.Store.SaveAccount(context.Background(), initAccount)
		require.NoError(t, err, "save account failed")
		require.Len(t, manager.Store.GetAllAccounts(context.Background()), 1, "only one account should exist")
		err = manager.SyncUserJWTGroups(context.Background(), claims)
		require.NoError(t, err, "synt user jwt groups failed")
		account, err := manager.Store.GetAccount(context.Background(), accountID)
		require.NoError(t, err, "get account failed")
		require.Len(t, account.Groups, 3, "groups should be added to the account")
		groupsByNames := map[string]*types.Group{}
		for _, g := range account.Groups {
			groupsByNames[g.Name] = g
		}
		g1, ok := groupsByNames["group1"]
		require.True(t, ok, "group1 should be added to the account")
		require.Equal(t, g1.Name, "group1", "group1 name should match")
		require.Equal(t, g1.Issued, types.GroupIssuedJWT, "group1 issued should match")
		g2, ok := groupsByNames["group2"]
		require.True(t, ok, "group2 should be added to the account")
		require.Equal(t, g2.Name, "group2", "group2 name should match")
		require.Equal(t, g2.Issued, types.GroupIssuedJWT, "group2 issued should match")
	})
	t.Run("local embedded-Dex user is skipped", func(t *testing.T) {
		initAccount.Settings.JWTGroupsEnabled = true
		initAccount.Settings.JWTGroupsClaimName = "idp-groups"
		err := manager.Store.SaveAccount(context.Background(), initAccount)
		require.NoError(t, err, "save account failed")

		localClaims := auth.UserAuth{
			AccountId: accountID,
			Domain:    domain,
			UserId:    dex.EncodeDexUserID("local-owner", "local"),
			Groups:    []string{"group3", "group4"},
		}
		err = manager.SyncUserJWTGroups(context.Background(), localClaims)
		require.NoError(t, err, "sync should be a no-op for local users")

		account, err := manager.Store.GetAccount(context.Background(), accountID)
		require.NoError(t, err, "get account failed")
		for _, g := range account.Groups {
			require.NotEqual(t, "group3", g.Name, "local user JWT groups must not be synced")
			require.NotEqual(t, "group4", g.Name, "local user JWT groups must not be synced")
		}
	})
}

func TestAccountManager_PrivateAccount(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	userId := "test_user"
	account, err := manager.GetOrCreateAccountByUser(context.Background(), auth.UserAuth{UserId: userId, Domain: ""})
	if err != nil {
		t.Fatal(err)
	}
	if account == nil {
		t.Fatalf("expected to create an account for a user %s", userId)
	}

	account, err = manager.Store.GetAccountByUser(context.Background(), userId)
	if err != nil {
		t.Errorf("expected to get existing account after creation, no account was found for a user %s", userId)
	}

	if account != nil && account.Users[userId] == nil {
		t.Fatalf("expected to create an account for a user %s but no user was found after creation under the account %s", userId, account.Id)
	}
}

func TestAccountManager_SetOrUpdateDomain(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	userId := "test_user"
	domain := "hotmail.com"
	account, err := manager.GetOrCreateAccountByUser(context.Background(), auth.UserAuth{UserId: userId, Domain: domain})
	if err != nil {
		t.Fatal(err)
	}
	if account == nil {
		t.Fatalf("expected to create an account for a user %s", userId)
	}

	if account.Domain != domain {
		t.Errorf("setting account domain failed, expected %s, got %s", domain, account.Domain)
	}

	domain = "gmail.com"

	account, err = manager.GetOrCreateAccountByUser(context.Background(), auth.UserAuth{UserId: userId, Domain: domain})
	if err != nil {
		t.Fatalf("got the following error while retrieving existing acc: %v", err)
	}

	if account == nil {
		t.Fatalf("expected to get an account for a user %s", userId)
	}

	if account.Domain != domain {
		t.Errorf("updating domain. expected %s got %s", domain, account.Domain)
	}
}

func TestAccountManager_GetAccountByUserID(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	userId := "test_user"

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userId, Domain: ""})
	if err != nil {
		t.Fatal(err)
	}
	if accountID == "" {
		t.Fatalf("expected to create an account for a user %s", userId)
		return
	}

	exists, err := manager.Store.AccountExists(context.Background(), store.LockingStrengthNone, accountID)
	assert.NoError(t, err)
	assert.True(t, exists, "expected to get existing account after creation using userid")

	_, err = manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: "", Domain: ""})
	if err == nil {
		t.Errorf("expected an error when user ID is empty")
	}
}

type setupOwnerInstanceManager struct {
	instance.Manager
	user *idp.UserData
}

func (m setupOwnerInstanceManager) CreateOwnerUser(context.Context, string, string, string) (*idp.UserData, error) {
	return m.user, nil
}

// The /api/setup owner account must get the single account mode domain, so later
// users join that account instead of forking a new one.
func TestSetupOwner_SingleAccountMode_LaterUsersJoinSetupAccount(t *testing.T) {
	t.Setenv(instance.SetupPATEnabledEnvKey, "true")

	manager, _, _ := createManagerWithNetworkMapStore(t)
	manager.singleAccountMode = true
	manager.singleAccountModeDomain = "netbird.selfhosted"

	ctx := context.Background()
	owner := &idp.UserData{ID: "owner", Email: "owner@example.com", Name: "Owner"}
	setup := instance.NewSetupService(setupOwnerInstanceManager{user: owner}, manager)
	_, err := setup.SetupOwner(ctx, owner.Email, "password", owner.Name, instance.SetupOptions{CreatePAT: true})
	require.NoError(t, err)

	ownerAccountID, err := manager.Store.GetAccountIDByUserID(ctx, store.LockingStrengthNone, owner.ID)
	require.NoError(t, err)
	acc, err := manager.Store.GetAccount(ctx, ownerAccountID)
	require.NoError(t, err)
	assert.Equal(t, "netbird.selfhosted", acc.Domain)
	assert.Equal(t, types.PrivateCategory, acc.DomainCategory)
	assert.True(t, acc.IsDomainPrimaryAccount)

	jitAccountID, _, err := manager.GetAccountIDFromUserAuth(ctx, auth.UserAuth{
		UserId:         "jit-user",
		Email:          "jit@gmail.com",
		Domain:         "gmail.com",
		DomainCategory: types.PublicCategory,
	})
	require.NoError(t, err)
	assert.Equal(t, ownerAccountID, jitAccountID)
}

func createAccount(am *DefaultAccountManager, accountID, userID, domain string) (*types.Account, error) {
	account := newAccountWithId(context.Background(), accountID, userID, domain, "", "", false)
	err := am.Store.SaveAccount(context.Background(), account)
	if err != nil {
		return nil, err
	}
	return account, nil
}

func TestAccountManager_GetAccount(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	expectedId := "test_account"
	userId := "account_creator"
	account, err := createAccount(manager, expectedId, userId, "")
	if err != nil {
		t.Fatal(err)
	}

	// AddAccount has been already tested so we can assume it is correct and compare results
	getAccount, err := manager.Store.GetAccount(context.Background(), account.Id)
	if err != nil {
		t.Fatal(err)
		return
	}

	if account.Id != getAccount.Id {
		t.Errorf("expected account.Id %s, got %s", account.Id, getAccount.Id)
	}

	for _, peer := range account.Peers {
		if _, ok := getAccount.Peers[peer.ID]; !ok {
			t.Errorf("expected account to have peer %s, not found", peer.ID)
		}
	}

	for _, key := range account.SetupKeys {
		if _, ok := getAccount.SetupKeys[key.Key]; !ok {
			t.Errorf("expected account to have setup key %s, not found", key.Key)
		}
	}
}

func TestAccountManager_DeleteAccount(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	expectedId := "test_account"
	userId := "account_creator"
	account, err := createAccount(manager, expectedId, userId, "")
	if err != nil {
		t.Fatal(err)
	}

	account.Users["service-user-1"] = &types.User{
		Id:            "service-user-1",
		Role:          types.UserRoleAdmin,
		IsServiceUser: true,
		Issued:        types.UserIssuedAPI,
		PATs: map[string]*types.PersonalAccessToken{
			"pat-1": {
				ID:          "pat-1",
				UserID:      "service-user-1",
				Name:        "service-user-1",
				HashedToken: "hashedToken",
				CreatedAt:   time.Now(),
			},
		},
	}
	account.Users[userId] = &types.User{
		Id:            "service-user-2",
		Role:          types.UserRoleUser,
		IsServiceUser: true,
		Issued:        types.UserIssuedAPI,
		PATs: map[string]*types.PersonalAccessToken{
			"pat-2": {
				ID:          "pat-2",
				UserID:      userId,
				Name:        userId,
				HashedToken: "hashedToken",
				CreatedAt:   time.Now(),
			},
		},
	}

	err = manager.Store.SaveAccount(context.Background(), account)
	if err != nil {
		t.Fatal(err)
	}

	err = manager.DeleteAccount(context.Background(), account.Id, userId)
	if err != nil {
		t.Fatal(err)
	}

	getAccount, err := manager.Store.GetAccount(context.Background(), account.Id)
	if err == nil {
		t.Fatal(fmt.Errorf("expected to get an error when trying to get deleted account, got %v", getAccount))
	}

	pats, err := manager.Store.GetUserPATs(context.Background(), store.LockingStrengthNone, "service-user-1")
	require.NoError(t, err)
	assert.Len(t, pats, 0)

	pats, err = manager.Store.GetUserPATs(context.Background(), store.LockingStrengthNone, userId)
	require.NoError(t, err)
	assert.Len(t, pats, 0)
}

func TestAccountManager_DeleteAccount_RunsDeletionHooks(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	ownerID := "account_creator"
	account, err := createAccount(manager, "test_account", ownerID, "")
	require.NoError(t, err)

	// Each hook records its call and checks the account is still in the store, which is
	// the point of running before deletion: a hook must be able to read what it cleans up.
	var calls []string
	hook := func(name string) nbAccount.DeletionHook {
		return func(ctx context.Context, accountID string) error {
			calls = append(calls, name+":"+accountID)
			_, err := manager.Store.GetAccount(ctx, accountID)
			assert.NoError(t, err, "account should still exist while hook %s runs", name)
			return nil
		}
	}
	manager.AddAccountDeletionHook(hook("first"))
	manager.AddAccountDeletionHook(hook("second"))

	require.NoError(t, manager.DeleteAccount(context.Background(), account.Id, ownerID))

	assert.Equal(t, []string{"first:" + account.Id, "second:" + account.Id}, calls,
		"hooks should run once each, in registration order, with the deleted account's ID")
	_, err = manager.Store.GetAccount(context.Background(), account.Id)
	assert.Error(t, err, "account should be deleted after the hooks succeed")
}

func TestAccountManager_DeleteAccount_DeletionHookErrorAbortsDeletion(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	ownerID := "account_creator"
	account, err := createAccount(manager, "test_account", ownerID, "")
	require.NoError(t, err)

	manager.AddAccountDeletionHook(func(context.Context, string) error {
		return status.Errorf(status.PreconditionFailed, "teardown refused")
	})
	secondCalled := false
	manager.AddAccountDeletionHook(func(context.Context, string) error {
		secondCalled = true
		return nil
	})

	err = manager.DeleteAccount(context.Background(), account.Id, ownerID)
	require.Error(t, err)

	// The hook's status type has to survive the wrapping, since the HTTP layer maps it
	// to the response code.
	sErr, ok := status.FromError(err)
	require.True(t, ok, "error should carry the hook's status error, got %v", err)
	assert.Equal(t, status.PreconditionFailed, sErr.Type(), "status type should be the hook's")
	assert.False(t, secondCalled, "hooks after a failing one should not run")

	_, err = manager.Store.GetAccount(context.Background(), account.Id)
	assert.NoError(t, err, "account should survive a failing hook")
	_, err = manager.Store.GetUserByUserID(context.Background(), store.LockingStrengthNone, ownerID)
	assert.NoError(t, err, "account owner should survive a failing hook")
}

func TestAccountManager_AddAccountDeletionHook_RejectsNil(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	assert.PanicsWithValue(t, "nil account deletion hook", func() {
		manager.AddAccountDeletionHook(nil)
	}, "registering a nil hook should panic instead of breaking a later deletion")
}

func TestAccountManager_DeleteAccount_DeletionHooksSkippedWithoutPermission(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	ownerID := "account_creator"
	account, err := createAccount(manager, "test_account", ownerID, "")
	require.NoError(t, err)

	adminID := "regular_admin"
	account.Users[adminID] = types.NewAdminUser(adminID)
	require.NoError(t, manager.Store.SaveAccount(context.Background(), account))

	called := false
	manager.AddAccountDeletionHook(func(context.Context, string) error {
		called = true
		return nil
	})

	err = manager.DeleteAccount(context.Background(), account.Id, adminID)
	require.Error(t, err, "only the owner may delete the account")
	assert.False(t, called, "hooks should not run for a caller who may not delete the account")
}

func BenchmarkTest_GetAccountWithclaims(b *testing.B) {
	claims := auth.UserAuth{
		Domain:         "example.com",
		UserId:         "pvt-domain-user",
		DomainCategory: types.PrivateCategory,
	}

	publicClaims := auth.UserAuth{
		Domain:         "test.com",
		UserId:         "public-domain-user",
		DomainCategory: types.PublicCategory,
	}

	am, _, _ := createManagerWithNetworkMapStore(b)
	id, err := am.getAccountIDWithAuthorizationClaims(context.Background(), claims)
	if err != nil {
		b.Fatal(err)
	}

	pid, err := am.getAccountIDWithAuthorizationClaims(context.Background(), publicClaims)
	if err != nil {
		b.Fatal(err)
	}

	users := genUsers("priv", 100)

	acc, err := am.Store.GetAccount(context.Background(), id)
	if err != nil {
		b.Fatal(err)
	}
	acc.Users = users

	err = am.Store.SaveAccount(context.Background(), acc)
	if err != nil {
		b.Fatal(err)
	}

	userP := genUsers("pub", 100)

	pacc, err := am.Store.GetAccount(context.Background(), pid)
	if err != nil {
		b.Fatal(err)
	}

	pacc.Users = userP

	err = am.Store.SaveAccount(context.Background(), pacc)
	if err != nil {
		b.Fatal(err)
	}

	b.Run("public without account ID", func(b *testing.B) {
		// b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, err := am.getAccountIDWithAuthorizationClaims(context.Background(), publicClaims)
			if err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("private without account ID", func(b *testing.B) {
		// b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, err := am.getAccountIDWithAuthorizationClaims(context.Background(), claims)
			if err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("private with account ID", func(b *testing.B) {
		claims.AccountId = id
		// b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, err := am.getAccountIDWithAuthorizationClaims(context.Background(), claims)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}

func genUsers(p string, n int) map[string]*types.User {
	users := map[string]*types.User{}
	now := time.Now()
	for i := 0; i < n; i++ {
		users[fmt.Sprintf("%s-%d", p, i)] = &types.User{
			Id:         fmt.Sprintf("%s-%d", p, i),
			Role:       types.UserRoleAdmin,
			LastLogin:  util.ToPtr(now),
			CreatedAt:  now,
			Issued:     "api",
			AutoGroups: []string{"one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"},
		}
	}
	return users
}

func TestAccountManager_AddPeer(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	userID := "testingUser"
	account, err := createAccount(manager, "test_account", userID, "netbird.cloud")
	if err != nil {
		t.Fatal(err)
	}

	serial := account.Network.CurrentSerial() // should be 0

	setupKey, err := manager.CreateSetupKey(context.Background(), account.Id, "test-key", types.SetupKeyReusable, time.Hour, nil, 999, userID, false, false)
	if err != nil {
		t.Fatal("error creating setup key")
		return
	}

	if account.Network.Serial != 0 {
		t.Errorf("expecting account network to have an initial Serial=0")
		return
	}

	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
		return
	}
	expectedPeerKey := key.PublicKey().String()

	peer, _, _, _, err := manager.AddPeer(context.Background(), "", setupKey.Key, "", &nbpeer.Peer{
		Key:  expectedPeerKey,
		Meta: nbpeer.PeerSystemMeta{Hostname: expectedPeerKey},
	}, false)
	if err != nil {
		t.Errorf("expecting peer to be added, got failure %v", err)
		return
	}

	account, err = manager.Store.GetAccount(context.Background(), account.Id)
	if err != nil {
		t.Fatal(err)
		return
	}

	if peer.Key != expectedPeerKey {
		t.Errorf("expecting just added peer to have key = %s, got %s", expectedPeerKey, peer.Key)
	}

	if !account.Network.Net.Contains(peer.IP.AsSlice()) {
		t.Errorf("expecting just added peer's IP %s to be in a network range %s", peer.IP.String(), account.Network.Net.String())
	}

	if account.Network.CurrentSerial() != 1 {
		t.Errorf("expecting Network Serial=%d to be incremented by 1 and be equal to %d when adding new peer to account", serial, account.Network.CurrentSerial())
	}
	ev := getEvent(t, account.Id, manager, activity.PeerAddedWithSetupKey)

	assert.NotNil(t, ev)
	assert.Equal(t, account.Id, ev.AccountID)
	assert.Equal(t, peer.Name, ev.Meta["name"])
	assert.Equal(t, peer.FQDN(account.Domain), ev.Meta["fqdn"])
	assert.Equal(t, setupKey.Id, ev.InitiatorID)
	assert.Equal(t, peer.ID, ev.TargetID)
	assert.Equal(t, peer.IP.String(), fmt.Sprint(ev.Meta["ip"]))
}

func TestAccountManager_AddPeerWithUserID(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	account, err := manager.GetOrCreateAccountByUser(context.Background(), auth.UserAuth{UserId: userID, Domain: "netbird.cloud"})
	if err != nil {
		t.Fatal(err)
	}

	serial := account.Network.CurrentSerial() // should be 0

	if account.Network.Serial != 0 {
		t.Errorf("expecting account network to have an initial Serial=0")
		return
	}

	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
		return
	}
	expectedPeerKey := key.PublicKey().String()
	expectedUserID := userID

	peer, _, _, _, err := manager.AddPeer(context.Background(), "", "", userID, &nbpeer.Peer{
		Key:  expectedPeerKey,
		Meta: nbpeer.PeerSystemMeta{Hostname: expectedPeerKey},
	}, false)
	if err != nil {
		t.Errorf("expecting peer to be added, got failure %v, account users: %v", err, account.CreatedBy)
		return
	}

	account, err = manager.Store.GetAccount(context.Background(), account.Id)
	if err != nil {
		t.Fatal(err)
		return
	}

	if peer.Key != expectedPeerKey {
		t.Errorf("expecting just added peer to have key = %s, got %s", expectedPeerKey, peer.Key)
	}

	if !account.Network.Net.Contains(peer.IP.AsSlice()) {
		t.Errorf("expecting just added peer's IP %s to be in a network range %s", peer.IP.String(), account.Network.Net.String())
	}

	if peer.UserID != expectedUserID {
		t.Errorf("expecting just added peer to have UserID = %s, got %s", expectedUserID, peer.UserID)
	}

	if account.Network.CurrentSerial() != 1 {
		t.Errorf("expecting Network Serial=%d to be incremented by 1 and be equal to %d when adding new peer to account", serial, account.Network.CurrentSerial())
	}

	ev := getEvent(t, account.Id, manager, activity.PeerAddedByUser)

	assert.NotNil(t, ev)
	assert.Equal(t, account.Id, ev.AccountID)
	assert.Equal(t, peer.Name, ev.Meta["name"])
	assert.Equal(t, peer.FQDN(account.Domain), ev.Meta["fqdn"])
	assert.Equal(t, userID, ev.InitiatorID)
	assert.Equal(t, peer.ID, ev.TargetID)
	assert.Equal(t, peer.IP.String(), fmt.Sprint(ev.Meta["ip"]))
}

func TestAccountManager_NetworkUpdates_SaveGroup(t *testing.T) {
	runPeerUpdateTest(t, func(t *testing.T) {
		testAccountManager_NetworkUpdates_SaveGroup(t)
	})
}

func testAccountManager_NetworkUpdates_SaveGroup(t *testing.T) {
	manager, updateManager, account, peer1, peer2, peer3 := setupNetworkMapTest(t)

	group := types.Group{
		ID:    "groupA",
		Name:  "GroupA",
		Peers: []string{},
	}
	if err := manager.CreateGroup(context.Background(), account.Id, userID, &group); err != nil {
		t.Errorf("save group: %v", err)
		return
	}

	_, err := manager.SavePolicy(context.Background(), account.Id, userID, &types.Policy{
		Enabled: true,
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

	updMsg := updateManager.CreateChannel(context.Background(), peer1.ID)
	defer updateManager.CloseChannel(context.Background(), peer1.ID)

	settleAffectedUpdates(updMsg)

	wg := sync.WaitGroup{}
	wg.Add(1)
	go func() {
		defer wg.Done()

		message := <-updMsg
		networkMap := message.Update.GetNetworkMap()
		if len(networkMap.RemotePeers) != 2 {
			t.Errorf("mismatch peers count: 2 expected, got %v", len(networkMap.RemotePeers))
		}
	}()

	group.Peers = []string{peer1.ID, peer2.ID, peer3.ID}
	if err := manager.UpdateGroup(context.Background(), account.Id, userID, &group); err != nil {
		t.Errorf("save group: %v", err)
		return
	}

	wg.Wait()
}

func TestAccountManager_NetworkUpdates_DeletePolicy(t *testing.T) {
	runPeerUpdateTest(t, func(t *testing.T) {
		testAccountManager_NetworkUpdates_DeletePolicy(t)
	})
}

func testAccountManager_NetworkUpdates_DeletePolicy(t *testing.T) {
	manager, updateManager, account, peer1, _, _ := setupNetworkMapTest(t)

	updMsg := updateManager.CreateChannel(context.Background(), peer1.ID)
	defer updateManager.CloseChannel(context.Background(), peer1.ID)

	settleAffectedUpdates(updMsg)

	wg := sync.WaitGroup{}
	wg.Add(1)
	go func() {
		defer wg.Done()

		message := <-updMsg
		networkMap := message.Update.GetNetworkMap()
		if len(networkMap.RemotePeers) != 0 {
			t.Errorf("mismatch peers count: 0 expected, got %v", len(networkMap.RemotePeers))
		}
	}()

	if err := manager.DeletePolicy(context.Background(), account.Id, account.Policies[0].ID, userID); err != nil {
		t.Errorf("delete default rule: %v", err)
		return
	}

	wg.Wait()
}

func TestAccountManager_NetworkUpdates_SavePolicy(t *testing.T) {
	runPeerUpdateTest(t, func(t *testing.T) {
		testAccountManager_NetworkUpdates_SavePolicy(t)
	})
}

func testAccountManager_NetworkUpdates_SavePolicy(t *testing.T) {
	manager, updateManager, account, peer1, peer2, _ := setupNetworkMapTest(t)

	group := types.Group{
		AccountID: account.Id,
		ID:        "groupA",
		Name:      "GroupA",
		Peers:     []string{peer1.ID, peer2.ID},
	}
	if err := manager.CreateGroup(context.Background(), account.Id, userID, &group); err != nil {
		t.Errorf("save group: %v", err)
		return
	}

	updMsg := updateManager.CreateChannel(context.Background(), peer1.ID)
	defer updateManager.CloseChannel(context.Background(), peer1.ID)

	settleAffectedUpdates(updMsg)

	wg := sync.WaitGroup{}
	wg.Add(1)
	go func() {
		defer wg.Done()

		message := <-updMsg
		networkMap := message.Update.GetNetworkMap()
		if len(networkMap.RemotePeers) != 2 {
			t.Errorf("mismatch peers count: 2 expected, got %v", len(networkMap.RemotePeers))
		}
	}()

	_, err := manager.SavePolicy(context.Background(), account.Id, userID, &types.Policy{
		Enabled: true,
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
	if err != nil {
		t.Errorf("delete default rule: %v", err)
		return
	}

	wg.Wait()
}

func TestAccountManager_NetworkUpdates_DeletePeer(t *testing.T) {
	runPeerUpdateTest(t, func(t *testing.T) {
		testAccountManager_NetworkUpdates_DeletePeer(t)
	})
}

func testAccountManager_NetworkUpdates_DeletePeer(t *testing.T) {
	manager, updateManager, account, peer1, _, peer3 := setupNetworkMapTest(t)

	group := types.Group{
		ID:    "groupA",
		Name:  "GroupA",
		Peers: []string{peer1.ID, peer3.ID},
	}
	if err := manager.CreateGroup(context.Background(), account.Id, userID, &group); err != nil {
		t.Errorf("save group: %v", err)
		return
	}

	_, err := manager.SavePolicy(context.Background(), account.Id, userID, &types.Policy{
		Enabled: true,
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
	if err != nil {
		t.Errorf("save policy: %v", err)
		return
	}

	// We need to sleep to wait for the buffer peer update
	time.Sleep(300 * time.Millisecond)

	updMsg := updateManager.CreateChannel(context.Background(), peer1.ID)
	defer updateManager.CloseChannel(context.Background(), peer1.ID)

	settleAffectedUpdates(updMsg)

	wg := sync.WaitGroup{}
	wg.Add(1)
	go func() {
		defer wg.Done()

		message := <-updMsg
		networkMap := message.Update.GetNetworkMap()
		if len(networkMap.RemotePeers) != 1 {
			t.Errorf("mismatch peers count: 1 expected, got %v", len(networkMap.RemotePeers))
		}
	}()

	if err := manager.DeletePeer(context.Background(), account.Id, peer3.ID, userID); err != nil {
		t.Errorf("delete peer: %v", err)
		return
	}

	wg.Wait()
}

func TestAccountManager_NetworkUpdates_DeleteGroup(t *testing.T) {
	runPeerUpdateTest(t, func(t *testing.T) {
		testAccountManager_NetworkUpdates_DeleteGroup(t)
	})
}

func testAccountManager_NetworkUpdates_DeleteGroup(t *testing.T) {
	manager, updateManager, account, peer1, peer2, peer3 := setupNetworkMapTest(t)

	updMsg := updateManager.CreateChannel(context.Background(), peer1.ID)
	defer updateManager.CloseChannel(context.Background(), peer1.ID)

	err := manager.CreateGroup(context.Background(), account.Id, userID, &types.Group{
		ID:    "groupA",
		Name:  "GroupA",
		Peers: []string{peer1.ID, peer2.ID, peer3.ID},
	})

	require.NoError(t, err, "failed to save group")

	if err := manager.DeletePolicy(context.Background(), account.Id, account.Policies[0].ID, userID); err != nil {
		t.Errorf("delete default rule: %v", err)
		return
	}

	policy, err := manager.SavePolicy(context.Background(), account.Id, userID, &types.Policy{
		Enabled: true,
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
	if err != nil {
		t.Errorf("save policy: %v", err)
		return
	}

	for drained := false; !drained; {
		select {
		case <-updMsg:
		default:
			drained = true
		}
	}

	settleAffectedUpdates(updMsg)

	wg := sync.WaitGroup{}
	wg.Add(1)
	go func() {
		defer wg.Done()

		message := <-updMsg
		networkMap := message.Update.GetNetworkMap()
		if len(networkMap.RemotePeers) != 0 {
			t.Errorf("mismatch peers count: 0 expected, got %v", len(networkMap.RemotePeers))
		}
	}()

	// clean policy is pre requirement for delete group
	if err := manager.DeletePolicy(context.Background(), account.Id, policy.ID, userID); err != nil {
		t.Errorf("delete default rule: %v", err)
		return
	}

	if err := manager.DeleteGroup(context.Background(), account.Id, userID, "groupA"); err != nil {
		t.Errorf("delete group: %v", err)
		return
	}

	wg.Wait()
}

func TestAccountManager_DeletePeer(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	account, err := createAccount(manager, "test_account", userID, "netbird.cloud")
	if err != nil {
		t.Fatal(err)
	}

	setupKey, err := manager.CreateSetupKey(context.Background(), account.Id, "test-key", types.SetupKeyReusable, time.Hour, nil, 999, userID, false, false)
	if err != nil {
		t.Fatal("error creating setup key")
		return
	}

	key, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatal(err)
		return
	}

	peerKey := key.PublicKey().String()

	peer, _, _, _, err := manager.AddPeer(context.Background(), "", setupKey.Key, "", &nbpeer.Peer{
		Key:  peerKey,
		Meta: nbpeer.PeerSystemMeta{Hostname: peerKey},
	}, false)
	if err != nil {
		t.Errorf("expecting peer to be added, got failure %v", err)
		return
	}

	err = manager.DeletePeer(context.Background(), account.Id, peer.ID, userID)
	if err != nil {
		return
	}

	account, err = manager.Store.GetAccount(context.Background(), account.Id)
	if err != nil {
		t.Fatal(err)
		return
	}

	if account.Network.CurrentSerial() != 2 {
		t.Errorf("expecting Network Serial=%d to be incremented and be equal to 2 after adding and deleting a peer", account.Network.CurrentSerial())
	}

	ev := getEvent(t, account.Id, manager, activity.PeerRemovedByUser)

	assert.NotNil(t, ev)
	assert.Equal(t, account.Id, ev.AccountID)
	assert.Equal(t, peer.Name, ev.Meta["name"])
	assert.Equal(t, peer.FQDN(account.Domain), ev.Meta["fqdn"])
	assert.Equal(t, userID, ev.InitiatorID)
	assert.Equal(t, peer.ID, ev.TargetID)
	assert.Equal(t, peer.IP.String(), fmt.Sprint(ev.Meta["ip"]))
}

type deletionRecorder struct {
	peerliveness.Controller
	mu                sync.Mutex
	deletedPeers      []string
	forgottenAccounts []string
}

func (r *deletionRecorder) ForgetPeer(peerID string) {
	r.mu.Lock()
	r.deletedPeers = append(r.deletedPeers, peerID)
	r.mu.Unlock()
	r.Controller.ForgetPeer(peerID)
}

func (r *deletionRecorder) ForgetAccount(accountID string) {
	r.mu.Lock()
	r.forgottenAccounts = append(r.forgottenAccounts, accountID)
	r.mu.Unlock()
	r.Controller.ForgetAccount(accountID)
}

func TestAccountManager_DeletePeer_ForgetsPeerConnection(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)
	recorder := &deletionRecorder{Controller: manager.peerLiveness}
	manager.peerLiveness = recorder

	account, err := createAccount(manager, "test_account", userID, "netbird.cloud")
	require.NoError(t, err)
	setupKey, err := manager.CreateSetupKey(context.Background(), account.Id, "test-key", types.SetupKeyReusable, time.Hour, nil, 999, userID, false, false)
	require.NoError(t, err)
	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	peerKey := key.PublicKey().String()
	peer, _, _, _, err := manager.AddPeer(context.Background(), "", setupKey.Key, "", &nbpeer.Peer{Key: peerKey, Meta: nbpeer.PeerSystemMeta{Hostname: peerKey}}, false)
	require.NoError(t, err)
	require.NoError(t, manager.MarkPeerConnected(context.Background(), peerKey, account.Id, time.Now().UTC().UnixNano(), nil))

	require.NoError(t, manager.DeletePeer(context.Background(), account.Id, peer.ID, userID))

	assert.Equal(t, []string{peer.ID}, recorder.deletedPeers)
	var remaining int64
	require.NoError(t, manager.Store.(*store.SqlStore).GetDB().Model(&nbpeer.Connection{}).Where("peer_id = ?", peer.ID).Count(&remaining).Error)
	assert.Zero(t, remaining, "the connection record goes with the peer")
}

func TestDeletePeers_ForgetsPeerConnectionOnlyAfterCommit(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)
	recorder := &deletionRecorder{Controller: manager.peerLiveness}
	manager.peerLiveness = recorder

	account, err := createAccount(manager, "test_account", userID, "netbird.cloud")
	require.NoError(t, err)
	setupKey, err := manager.CreateSetupKey(context.Background(), account.Id, "test-key", types.SetupKeyReusable, time.Hour, nil, 999, userID, false, false)
	require.NoError(t, err)
	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	peer, _, _, _, err := manager.AddPeer(context.Background(), "", setupKey.Key, "", &nbpeer.Peer{Key: key.PublicKey().String(), Meta: nbpeer.PeerSystemMeta{Hostname: "forget"}}, false)
	require.NoError(t, err)
	settings, err := manager.Store.GetAccountSettings(context.Background(), store.LockingStrengthNone, account.Id)
	require.NoError(t, err)

	var afterCommit []func()
	err = manager.Store.ExecuteInTransaction(context.Background(), func(transaction store.Store) error {
		afterCommit, err = deletePeers(context.Background(), manager, transaction, account.Id, userID, []*nbpeer.Peer{peer}, settings)
		require.NoError(t, err)
		return errors.New("rollback")
	})
	require.Error(t, err)
	assert.Empty(t, recorder.deletedPeers, "a rolled back deletion must not forget the peer")

	err = manager.Store.ExecuteInTransaction(context.Background(), func(transaction store.Store) error {
		afterCommit, err = deletePeers(context.Background(), manager, transaction, account.Id, userID, []*nbpeer.Peer{peer}, settings)
		return err
	})
	require.NoError(t, err)
	assert.Empty(t, recorder.deletedPeers, "the peer is forgotten once the callbacks run")
	for _, fn := range afterCommit {
		fn()
	}
	assert.Equal(t, []string{peer.ID}, recorder.deletedPeers)
}

func TestAccountManager_DeleteAccount_ForgetsLivenessRegistry(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)
	recorder := &deletionRecorder{Controller: manager.peerLiveness}
	manager.peerLiveness = recorder

	account, err := createAccount(manager, "test_account", userID, "")
	require.NoError(t, err)

	require.NoError(t, manager.DeleteAccount(context.Background(), account.Id, userID))

	assert.Equal(t, []string{account.Id}, recorder.forgottenAccounts)
}

func getEvent(t *testing.T, accountID string, manager nbAccount.Manager, eventType activity.Activity) *activity.Event {
	t.Helper()
	for {
		select {
		case <-time.After(time.Second):
			t.Fatal("no PeerAddedWithSetupKey event was generated")
		default:
			events, err := manager.GetEvents(context.Background(), accountID, userID)
			if err != nil {
				t.Fatal(err)
			}
			for _, event := range events {
				if event.Activity == eventType {
					return event
				}
			}
		}
	}
}

func TestGetUsersFromAccount(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	users := map[string]*types.User{"1": {Id: "1", Role: types.UserRoleOwner}, "2": {Id: "2", Role: "user"}, "3": {Id: "3", Role: "user"}}
	accountId := "test_account_id"

	account, err := createAccount(manager, accountId, users["1"].Id, "")
	if err != nil {
		t.Fatal(err)
	}

	// add a user to the account
	for _, user := range users {
		account.Users[user.Id] = user
	}

	userInfos, err := manager.GetUsersFromAccount(context.Background(), accountId, "1")
	if err != nil {
		t.Fatal(err)
	}

	for _, userInfo := range userInfos {
		id := userInfo.ID
		assert.Equal(t, userInfo.ID, users[id].Id)
		assert.Equal(t, userInfo.Role, string(users[id].Role))
		assert.Equal(t, userInfo.Name, "")
		assert.Equal(t, userInfo.Email, "")
	}
}

func TestFileStore_GetRoutesByPrefix(t *testing.T) {
	_, prefix, err := route.ParseNetwork("192.168.64.0/24")
	if err != nil {
		t.Fatal(err)
	}
	account := &types.Account{
		Routes: map[route.ID]*route.Route{
			"route-1": {
				ID:          "route-1",
				Network:     prefix,
				NetID:       "network-1",
				Description: "network-1",
				Peer:        "peer-1",
				NetworkType: 0,
				Masquerade:  false,
				Metric:      999,
				Enabled:     true,
			},
			"route-2": {
				ID:          "route-2",
				Network:     prefix,
				NetID:       "network-1",
				Description: "network-1",
				Peer:        "peer-2",
				NetworkType: 0,
				Masquerade:  false,
				Metric:      999,
				Enabled:     true,
			},
		},
	}

	routes := account.GetRoutesByPrefixOrDomains(prefix, nil)

	assert.Len(t, routes, 2)
	routeIDs := make(map[route.ID]struct{}, 2)
	for _, r := range routes {
		routeIDs[r.ID] = struct{}{}
	}
	assert.Contains(t, routeIDs, route.ID("route-1"))
	assert.Contains(t, routeIDs, route.ID("route-2"))
}

func TestAccount_Copy(t *testing.T) {
	account := &types.Account{
		Id:                     "account1",
		CreatedBy:              "tester",
		CreatedAt:              time.Now().UTC(),
		Domain:                 "test.com",
		DomainCategory:         "public",
		IsDomainPrimaryAccount: true,
		SetupKeys: map[string]*types.SetupKey{
			"setup1": {
				Id:         "setup1",
				AutoGroups: []string{"group1"},
			},
		},
		Network: &types.Network{
			Identifier: "net1",
		},
		Peers: map[string]*nbpeer.Peer{
			"peer1": {
				Key: "key1",
				Status: &nbpeer.PeerStatus{
					LastSeen:     time.Now(),
					Connected:    true,
					LoginExpired: false,
				},
			},
		},
		Users: map[string]*types.User{
			"user1": {
				Id:         "user1",
				Role:       types.UserRoleAdmin,
				AutoGroups: []string{"group1"},
				PATs: map[string]*types.PersonalAccessToken{
					"pat1": {
						ID:             "pat1",
						Name:           "First PAT",
						HashedToken:    "SoMeHaShEdToKeN",
						ExpirationDate: util.ToPtr(time.Now().UTC().AddDate(0, 0, 7)),
						CreatedBy:      "user1",
						CreatedAt:      time.Now().UTC(),
						LastUsed:       util.ToPtr(time.Now().UTC()),
					},
				},
			},
		},
		Groups: map[string]*types.Group{
			"group1": {
				ID:         "group1",
				Peers:      []string{"peer1"},
				Resources:  []types.Resource{},
				GroupPeers: []types.GroupPeer{},
			},
		},
		Policies: []*types.Policy{
			{
				ID:                  "policy1",
				Enabled:             true,
				Rules:               make([]*types.PolicyRule, 0),
				SourcePostureChecks: make([]string, 0),
			},
		},
		Routes: map[route.ID]*route.Route{
			"route1": {
				ID:                  "route1",
				PeerGroups:          []string{},
				Groups:              []string{"group1"},
				AccessControlGroups: []string{},
			},
		},
		NameServerGroups: map[string]*nbdns.NameServerGroup{
			"nsGroup1": {
				ID:          "nsGroup1",
				Domains:     []string{},
				Groups:      []string{},
				NameServers: []nbdns.NameServer{},
			},
		},
		DNSSettings: types.DNSSettings{DisabledManagementGroups: []string{}},
		PostureChecks: []*posture.Checks{
			{
				ID: "posture Checks1",
			},
		},
		Settings: &types.Settings{},
		Networks: []*networkTypes.Network{
			{
				ID: "network1",
			},
		},
		NetworkRouters: []*routerTypes.NetworkRouter{
			{
				ID:         "router1",
				NetworkID:  "network1",
				PeerGroups: []string{"group1"},
				Masquerade: false,
				Metric:     0,
			},
		},
		NetworkResources: []*resourceTypes.NetworkResource{
			{
				ID:        "resource1",
				NetworkID: "network1",
				Name:      "resource",
				Type:      "Subnet",
				Address:   "172.12.6.1/24",
			},
		},
		Services: []*service.Service{
			{
				ID:        "service1",
				Name:      "test-service",
				AccountID: "account1",
				Targets:   []*service.Target{},
			},
		},
		Domains: []*domain.Domain{
			{
				ID:        "domain1",
				Domain:    "test.com",
				AccountID: "account1",
			},
		},
		PostureValidation: map[string]map[string]bool{"1": {"1": true}},
	}
	err := hasNilField(account)
	if err != nil {
		t.Fatal(err)
	}
	accountCopy := account.Copy()
	accBytes, err := json.Marshal(account)
	if err != nil {
		t.Fatal(err)
	}
	account.Peers["peer1"].Status.Connected = false // we change original object to confirm that copy won't change
	accCopyBytes, err := json.Marshal(accountCopy)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, string(accBytes), string(accCopyBytes), "account copy returned a different value than expected")
}

// hasNilField validates pointers, maps and slices if they are nil
// TODO: make it check nested fields too
func hasNilField(x interface{}) error {
	rv := reflect.ValueOf(x)
	rv = rv.Elem()
	for i := 0; i < rv.NumField(); i++ {
		// skip gorm internal fields
		if json, ok := rv.Type().Field(i).Tag.Lookup("json"); ok && json == "-" {
			continue
		}
		if f := rv.Field(i); f.IsValid() {
			k := f.Kind()
			switch k {
			case reflect.Pointer:
				if f.IsNil() {
					return fmt.Errorf("field %s is nil", f.String())
				}
			case reflect.Map, reflect.Slice:
				if f.Len() == 0 || f.IsNil() {
					return fmt.Errorf("field %s is nil", f.String())
				}
			}
		}
	}
	return nil
}

func TestDefaultAccountManager_DefaultAccountSettings(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")

	settings, err := manager.Store.GetAccountSettings(context.Background(), store.LockingStrengthNone, accountID)
	require.NoError(t, err, "unable to get account settings")

	assert.NotNil(t, settings)
	assert.Equal(t, settings.PeerLoginExpirationEnabled, true)
	assert.Equal(t, settings.PeerLoginExpiration, 24*time.Hour)
}

func TestDefaultAccountManager_UpdatePeer_PeerLoginExpiration(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	_, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err, "unable to generate WireGuard key")
	peer, _, _, _, err := manager.AddPeer(context.Background(), "", "", userID, &nbpeer.Peer{
		Key:                    key.PublicKey().String(),
		Meta:                   nbpeer.PeerSystemMeta{Hostname: "test-peer"},
		LoginExpirationEnabled: true,
	}, false)
	require.NoError(t, err, "unable to add peer")

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to get the account")

	err = manager.MarkPeerConnected(context.Background(), key.PublicKey().String(), accountID, time.Now().UTC().UnixNano(), nil)
	require.NoError(t, err, "unable to mark peer connected")

	_, err = manager.UpdateAccountSettings(context.Background(), accountID, userID, &types.Settings{
		PeerLoginExpiration:        time.Hour,
		PeerLoginExpirationEnabled: true,
		Extra:                      &types.ExtraSettings{},
	})
	require.NoError(t, err, "expecting to update account settings successfully but got error")

	wg := &sync.WaitGroup{}
	wg.Add(2)
	manager.peerLoginExpiry = &MockScheduler{
		CancelFunc: func(ctx context.Context, IDs []string) {
			wg.Done()
		},
		ScheduleFunc: func(ctx context.Context, in time.Duration, ID string, job func() (nextRunIn time.Duration, reschedule bool)) {
			wg.Done()
		},
	}

	// disable expiration first
	update := peer.Copy()
	update.LoginExpirationEnabled = false
	_, err = manager.UpdatePeer(context.Background(), accountID, userID, update)
	require.NoError(t, err, "unable to update peer")
	// enabling expiration should trigger the routine
	update.LoginExpirationEnabled = true
	_, err = manager.UpdatePeer(context.Background(), accountID, userID, update)
	require.NoError(t, err, "unable to update peer")

	failed := waitTimeout(wg, time.Second)
	if failed {
		t.Fatal("timeout while waiting for test to finish")
	}
}

func TestDefaultAccountManager_MarkPeerConnected_PeerLoginExpiration(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err, "unable to generate WireGuard key")
	_, _, _, _, err = manager.AddPeer(context.Background(), "", "", userID, &nbpeer.Peer{
		Key:                    key.PublicKey().String(),
		Meta:                   nbpeer.PeerSystemMeta{Hostname: "test-peer"},
		LoginExpirationEnabled: true,
	}, false)
	require.NoError(t, err, "unable to add peer")
	_, err = manager.UpdateAccountSettings(context.Background(), accountID, userID, &types.Settings{
		PeerLoginExpiration:        time.Hour,
		PeerLoginExpirationEnabled: true,
		Extra:                      &types.ExtraSettings{},
	})
	require.NoError(t, err, "expecting to update account settings successfully but got error")

	wg := &sync.WaitGroup{}
	wg.Add(1)
	manager.peerLoginExpiry = &MockScheduler{
		ScheduleFunc: func(ctx context.Context, in time.Duration, ID string, job func() (nextRunIn time.Duration, reschedule bool)) {
			wg.Done()
		},
	}

	accountID, err = manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to get the account")

	// when we mark peer as connected, the peer login expiration routine should trigger
	err = manager.MarkPeerConnected(context.Background(), key.PublicKey().String(), accountID, time.Now().UTC().UnixNano(), nil)
	require.NoError(t, err, "unable to mark peer connected")

	failed := waitTimeout(wg, time.Second)
	if failed {
		t.Fatal("timeout while waiting for test to finish")
	}
}

func TestDefaultAccountManager_SchedulePeerLoginExpiration_IncludesOfflinePeers(t *testing.T) {
	manager, updateManager, _ := createManagerWithNetworkMapStore(t)

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")

	connectedKey, offlineKey := addExpiringPeers(t, manager)
	_, err = manager.UpdateAccountSettings(context.Background(), accountID, userID, &types.Settings{
		PeerLoginExpiration:        time.Hour,
		PeerLoginExpirationEnabled: true,
		Extra:                      &types.ExtraSettings{},
	})
	require.NoError(t, err, "expecting to update account settings successfully but got error")
	manager.peerLoginExpiry.CancelAll(context.Background())

	// The connected peer logged in just now, so a job computed from connected peers alone
	// would be armed for an hour. The offline peer's login expires in two seconds; a
	// reconnect of that peer must not have to wait for the connected peer's tick.
	now := time.Now().UTC()
	setPeerLogin(t, manager, accountID, connectedKey, true, now)
	setPeerLogin(t, manager, accountID, offlineKey, false, now.Add(-time.Hour+2*time.Second))

	offlinePeer, err := manager.Store.GetPeerByPeerPubKey(context.Background(), store.LockingStrengthNone, offlineKey)
	require.NoError(t, err)
	updateManager.CreateChannel(context.Background(), offlinePeer.ID)

	manager.peerLoginExpiry = NewDefaultScheduler()
	t.Cleanup(func() { manager.peerLoginExpiry.CancelAll(context.Background()) })
	manager.schedulePeerLoginExpiration(context.Background(), accountID)

	// The flag is committed per peer before the disconnect fans out, so wait for both.
	require.Eventually(t, func() bool {
		peer, err := manager.Store.GetPeerByPeerPubKey(context.Background(), store.LockingStrengthNone, offlineKey)
		return err == nil && peer.Status.LoginExpired && !updateManager.HasChannel(offlinePeer.ID)
	}, 10*time.Second, 100*time.Millisecond, "offline peer should be expired and disconnected at its own deadline")

	connectedPeer, err := manager.Store.GetPeerByPeerPubKey(context.Background(), store.LockingStrengthNone, connectedKey)
	require.NoError(t, err)
	assert.False(t, connectedPeer.Status.LoginExpired, "connected peer with a fresh login must not expire")
}

func TestDefaultAccountManager_SchedulePeerLoginExpiration_DetachesRequestContext(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")
	connectedKey, _ := addExpiringPeers(t, manager)
	setPeerLogin(t, manager, accountID, connectedKey, true, time.Now().UTC())

	scheduled := make(chan context.Context, 1)
	manager.peerLoginExpiry = &MockScheduler{
		IsSchedulerRunningFunc: func(string) bool { return false },
		ScheduleFunc: func(ctx context.Context, _ time.Duration, _ string, _ func() (time.Duration, bool)) {
			scheduled <- ctx
		},
	}

	requestCtx, cancel := context.WithCancel(context.Background())
	manager.schedulePeerLoginExpiration(requestCtx, accountID)
	cancel()

	select {
	case jobCtx := <-scheduled:
		assert.NoError(t, jobCtx.Err(), "the expiration job must outlive the request that armed it")
	case <-time.After(time.Second):
		t.Fatal("timeout while waiting for the job to be scheduled")
	}
}

func TestDefaultAccountManager_ExpireAndUpdatePeers_SkipsPeerThatLoggedInAgain(t *testing.T) {
	manager, updateManager, _ := createManagerWithNetworkMapStore(t)

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")

	reloggedKey, staleKey := addExpiringPeers(t, manager)
	_, err = manager.UpdateAccountSettings(context.Background(), accountID, userID, &types.Settings{
		PeerLoginExpiration:        time.Hour,
		PeerLoginExpirationEnabled: true,
		Extra:                      &types.ExtraSettings{},
	})
	require.NoError(t, err, "expecting to update account settings successfully but got error")
	manager.peerLoginExpiry.CancelAll(context.Background())

	expiredLogin := time.Now().UTC().Add(-2 * time.Hour)
	setPeerLogin(t, manager, accountID, reloggedKey, true, expiredLogin)
	setPeerLogin(t, manager, accountID, staleKey, true, expiredLogin)

	expiredPeers, err := manager.getExpiredPeers(context.Background(), accountID)
	require.NoError(t, err)
	require.Len(t, expiredPeers, 2, "both peers should be due for expiration")

	// The job holds the candidate list while one peer completes a fresh login, which
	// moves its deadline into the future and must win over the stale candidate entry.
	setPeerLogin(t, manager, accountID, reloggedKey, true, time.Now().UTC())

	reloggedPeer, err := manager.Store.GetPeerByPeerPubKey(context.Background(), store.LockingStrengthNone, reloggedKey)
	require.NoError(t, err)
	stalePeer, err := manager.Store.GetPeerByPeerPubKey(context.Background(), store.LockingStrengthNone, staleKey)
	require.NoError(t, err)
	updateManager.CreateChannel(context.Background(), reloggedPeer.ID)
	updateManager.CreateChannel(context.Background(), stalePeer.ID)

	err = manager.expireAndUpdatePeers(context.Background(), accountID, expiredPeers, peerExpirationSessionExpired)
	require.NoError(t, err)

	reloggedPeer, err = manager.Store.GetPeerByPeerPubKey(context.Background(), store.LockingStrengthNone, reloggedKey)
	require.NoError(t, err)
	assert.False(t, reloggedPeer.Status.LoginExpired, "a peer that logged in again must not be flagged from the stale candidate list")
	assert.True(t, reloggedPeer.Status.Connected, "the re-logged peer must keep its connected status")
	assert.True(t, updateManager.HasChannel(reloggedPeer.ID), "the re-logged peer's update channel must stay open")

	stalePeer, err = manager.Store.GetPeerByPeerPubKey(context.Background(), store.LockingStrengthNone, staleKey)
	require.NoError(t, err)
	assert.True(t, stalePeer.Status.LoginExpired, "a peer that is still due must be flagged")
	assert.False(t, updateManager.HasChannel(stalePeer.ID), "the expired peer's update channel must be closed")
}

func TestDefaultAccountManager_ExpirePeerIfStillDue_ReleasesConnection(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)
	ctx := context.Background()

	accountID, err := manager.GetAccountIDByUserID(ctx, auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")
	_, key := addExpiringPeers(t, manager)
	setPeerLogin(t, manager, accountID, key, false, time.Now().UTC().Add(-2*time.Hour))

	session := time.Now().UnixNano()
	require.NoError(t, manager.MarkPeerConnected(ctx, key, accountID, session, nil))
	peer, err := manager.Store.GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, key)
	require.NoError(t, err)
	require.True(t, peer.Status.Connected, "the peer reads as connected after its stream registered")

	settings := &types.Settings{PeerLoginExpiration: time.Hour, PeerLoginExpirationEnabled: true}
	expired, err := manager.expirePeerIfStillDue(ctx, accountID, peer.ID, settings, peerExpirationSessionExpired)
	require.NoError(t, err)
	require.NotNil(t, expired, "the peer is due for expiration")

	peer, err = manager.Store.GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, key)
	require.NoError(t, err)
	assert.True(t, peer.Status.LoginExpired)
	assert.False(t, peer.Status.Connected, "login expiry releases the connection")
	assert.Equal(t, session+1, peer.Status.SessionStartedAt, "the released session can no longer be re-registered")
	assert.WithinDuration(t, time.Now().UTC(), peer.Status.LastSeen.UTC(), time.Minute, "a held connection is stamped on release")
}

type afterTransactionStore struct {
	store.Store
	after func()
}

func (s *afterTransactionStore) ExecuteInTransaction(ctx context.Context, f func(store.Store) error) error {
	err := s.Store.ExecuteInTransaction(ctx, f)
	if err == nil {
		s.after()
	}
	return err
}

func TestDefaultAccountManager_ExpirePeerIfStillDue_KeepsSessionConnectedAfterCommit(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)
	ctx := context.Background()

	accountID, err := manager.GetAccountIDByUserID(ctx, auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")
	_, key := addExpiringPeers(t, manager)
	setPeerLogin(t, manager, accountID, key, false, time.Now().UTC().Add(-2*time.Hour))

	session := time.Now().UnixNano()
	require.NoError(t, manager.MarkPeerConnected(ctx, key, accountID, session, nil))
	peer, err := manager.Store.GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, key)
	require.NoError(t, err)

	newer := session + 1_000_000
	original := manager.Store
	manager.Store = &afterTransactionStore{Store: original, after: func() {
		applied, err := manager.peerLiveness.Connect(ctx, accountID, peer.ID, newer)
		require.NoError(t, err)
		require.True(t, applied)
	}}
	t.Cleanup(func() { manager.Store = original })

	settings := &types.Settings{PeerLoginExpiration: time.Hour, PeerLoginExpirationEnabled: true}
	expired, err := manager.expirePeerIfStillDue(ctx, accountID, peer.ID, settings, peerExpirationSessionExpired)
	require.NoError(t, err)
	require.NotNil(t, expired)

	peer, err = original.GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, key)
	require.NoError(t, err)
	assert.True(t, peer.Status.LoginExpired)
	assert.True(t, peer.Status.Connected, "a session established after the commit is not released")
	assert.Equal(t, newer, peer.Status.SessionStartedAt)
}

// addExpiringPeers registers two SSO peers with login expiration enabled and returns their public keys.
func addExpiringPeers(t *testing.T, manager *DefaultAccountManager) (string, string) {
	t.Helper()
	keys := make([]string, 0, 2)
	for _, hostname := range []string{"connected-peer", "offline-peer"} {
		key, err := wgtypes.GenerateKey()
		require.NoError(t, err, "unable to generate WireGuard key")
		_, _, _, _, err = manager.AddPeer(context.Background(), "", "", userID, &nbpeer.Peer{
			Key:                    key.PublicKey().String(),
			Meta:                   nbpeer.PeerSystemMeta{Hostname: hostname},
			LoginExpirationEnabled: true,
		}, false)
		require.NoError(t, err, "unable to add peer")
		keys = append(keys, key.PublicKey().String())
	}
	return keys[0], keys[1]
}

func setPeerLogin(t *testing.T, manager *DefaultAccountManager, accountID, peerKey string, connected bool, lastLogin time.Time) {
	t.Helper()
	peer, err := manager.Store.GetPeerByPeerPubKey(context.Background(), store.LockingStrengthNone, peerKey)
	require.NoError(t, err)
	peer.LastLogin = &lastLogin
	require.NoError(t, manager.Store.SavePeer(context.Background(), accountID, peer))
	if !connected {
		_, err = manager.Store.ReleasePeerConnection(context.Background(), accountID, peer.ID, peer.Status.SessionStartedAt)
		require.NoError(t, err)
		return
	}
	_, err = manager.Store.ConnectPeer(context.Background(), accountID, peer.ID, manager.peerLiveness.InstanceID(), time.Now().UnixNano())
	require.NoError(t, err)
}

func TestDefaultAccountManager_MarkPeerDisconnected_SchedulesInactivityExpiration(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err, "unable to generate WireGuard key")
	peerPubKey := key.PublicKey().String()

	_, _, _, _, err = manager.AddPeer(context.Background(), "", "", userID, &nbpeer.Peer{
		Key:                         peerPubKey,
		Meta:                        nbpeer.PeerSystemMeta{Hostname: "test-peer"},
		InactivityExpirationEnabled: true,
	}, false)
	require.NoError(t, err, "unable to add peer")

	_, err = manager.UpdateAccountSettings(context.Background(), accountID, userID, &types.Settings{
		PeerLoginExpiration:             time.Hour,
		PeerLoginExpirationEnabled:      true,
		PeerInactivityExpiration:        time.Hour,
		PeerInactivityExpirationEnabled: true,
		Extra:                           &types.ExtraSettings{},
	})
	require.NoError(t, err, "expecting to update account settings successfully but got error")

	// Establish a session so the matching-token disconnect is actually applied.
	streamStartTime := time.Now().UTC()
	err = manager.MarkPeerConnected(context.Background(), peerPubKey, accountID, streamStartTime.UnixNano(), nil)
	require.NoError(t, err, "unable to mark peer connected")

	// Install the mock only now, so the assertion observes the disconnect, not
	// the earlier connect.
	scheduled := make(chan struct{}, 1)
	manager.peerInactivityExpiry = &MockScheduler{
		CancelFunc: func(ctx context.Context, IDs []string) {},
		ScheduleFunc: func(ctx context.Context, in time.Duration, ID string, job func() (nextRunIn time.Duration, reschedule bool)) {
			select {
			case scheduled <- struct{}{}:
			default:
			}
		},
	}

	err = manager.MarkPeerDisconnected(context.Background(), peerPubKey, accountID, streamStartTime.UnixNano())
	require.NoError(t, err, "unable to mark peer disconnected")

	select {
	case <-scheduled:
		// expected: disconnect re-armed the inactivity expiry timer
	case <-time.After(time.Second):
		t.Fatal("expected inactivity expiration to be rescheduled when an eligible peer disconnects")
	}
}

func TestDefaultAccountManager_PeerConnect_KeepsScheduledInactivityExpiration(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err, "unable to generate WireGuard key")
	peerPubKey := key.PublicKey().String()

	_, _, _, _, err = manager.AddPeer(context.Background(), "", "", userID, &nbpeer.Peer{
		Key:                         peerPubKey,
		Meta:                        nbpeer.PeerSystemMeta{Hostname: "test-peer"},
		InactivityExpirationEnabled: true,
	}, false)
	require.NoError(t, err, "unable to add peer")

	_, err = manager.UpdateAccountSettings(context.Background(), accountID, userID, &types.Settings{
		PeerLoginExpiration:             time.Hour,
		PeerLoginExpirationEnabled:      true,
		PeerInactivityExpiration:        time.Hour,
		PeerInactivityExpirationEnabled: true,
		Extra:                           &types.ExtraSettings{},
	})
	require.NoError(t, err, "expecting to update account settings successfully but got error")

	// The account already has an inactivity job scheduled. A connecting peer
	// cannot expire, so connect must leave that job alone instead of cancelling
	// it and re-scanning every peer of the account. Cancel runs synchronously,
	// so counting it observes the decision deterministically.
	var cancels atomic.Int32
	manager.peerInactivityExpiry = &MockScheduler{
		IsSchedulerRunningFunc: func(ID string) bool { return ID == accountID },
		CancelFunc:             func(ctx context.Context, IDs []string) { cancels.Add(1) },
		ScheduleFunc: func(ctx context.Context, in time.Duration, ID string, job func() (nextRunIn time.Duration, reschedule bool)) {
		},
	}

	streamStartTime := time.Now().UTC()
	err = manager.MarkPeerConnected(context.Background(), peerPubKey, accountID, streamStartTime.UnixNano(), nil)
	require.NoError(t, err, "unable to mark peer connected")
	assert.Zero(t, cancels.Load(), "connect must not cancel a scheduled inactivity job")

	// A disconnect still cancels and re-arms: the running job may be finishing
	// its last run without having seen this peer as disconnected.
	err = manager.MarkPeerDisconnected(context.Background(), peerPubKey, accountID, streamStartTime.UnixNano())
	require.NoError(t, err, "unable to mark peer disconnected")
	assert.Equal(t, int32(1), cancels.Load(), "disconnect must cancel and re-arm the inactivity job")
}

func TestDefaultAccountManager_MarkPeerDisconnected_SkipsInactivityExpirationWhenDisabled(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err, "unable to generate WireGuard key")
	peerPubKey := key.PublicKey().String()

	_, _, _, _, err = manager.AddPeer(context.Background(), "", "", userID, &nbpeer.Peer{
		Key:                         peerPubKey,
		Meta:                        nbpeer.PeerSystemMeta{Hostname: "test-peer"},
		InactivityExpirationEnabled: true,
	}, false)
	require.NoError(t, err, "unable to add peer")

	// Peer is eligible (SSO + inactivity enabled) but the account-level setting
	// stays disabled, so disconnect must not schedule anything.
	_, err = manager.UpdateAccountSettings(context.Background(), accountID, userID, &types.Settings{
		PeerLoginExpiration:             time.Hour,
		PeerLoginExpirationEnabled:      true,
		PeerInactivityExpiration:        time.Hour,
		PeerInactivityExpirationEnabled: false,
		Extra:                           &types.ExtraSettings{},
	})
	require.NoError(t, err, "expecting to update account settings successfully but got error")

	streamStartTime := time.Now().UTC()
	err = manager.MarkPeerConnected(context.Background(), peerPubKey, accountID, streamStartTime.UnixNano(), nil)
	require.NoError(t, err, "unable to mark peer connected")

	scheduled := make(chan struct{}, 1)
	manager.peerInactivityExpiry = &MockScheduler{
		CancelFunc: func(ctx context.Context, IDs []string) {},
		ScheduleFunc: func(ctx context.Context, in time.Duration, ID string, job func() (nextRunIn time.Duration, reschedule bool)) {
			select {
			case scheduled <- struct{}{}:
			default:
			}
		},
	}

	err = manager.MarkPeerDisconnected(context.Background(), peerPubKey, accountID, streamStartTime.UnixNano())
	require.NoError(t, err, "unable to mark peer disconnected")

	select {
	case <-scheduled:
		t.Fatal("inactivity expiration must not be scheduled while the account-level setting is disabled")
	case <-time.After(200 * time.Millisecond):
		// expected: nothing scheduled
	}
}

func TestDefaultAccountManager_OnPeerDisconnected_LastSeenCheck(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err, "unable to generate WireGuard key")
	peerPubKey := key.PublicKey().String()

	_, _, _, _, err = manager.AddPeer(context.Background(), "", "", userID, &nbpeer.Peer{
		Key:  peerPubKey,
		Meta: nbpeer.PeerSystemMeta{Hostname: "test-peer"},
	}, false)
	require.NoError(t, err, "unable to add peer")

	t.Run("disconnect peer when session token matches", func(t *testing.T) {
		streamStartTime := time.Now().UTC()
		err = manager.MarkPeerConnected(context.Background(), peerPubKey, accountID, streamStartTime.UnixNano(), nil)
		require.NoError(t, err, "unable to mark peer connected")

		peer, err := manager.Store.GetPeerByPeerPubKey(context.Background(), store.LockingStrengthNone, peerPubKey)
		require.NoError(t, err, "unable to get peer")
		require.True(t, peer.Status.Connected, "peer should be connected")
		require.Equal(t, streamStartTime.UnixNano(), peer.Status.SessionStartedAt,
			"SessionStartedAt should equal the token we passed in")

		err = manager.OnPeerDisconnected(context.Background(), accountID, peerPubKey, streamStartTime)
		require.NoError(t, err)

		peer, err = manager.Store.GetPeerByPeerPubKey(context.Background(), store.LockingStrengthNone, peerPubKey)
		require.NoError(t, err)
		require.False(t, peer.Status.Connected, "peer should be disconnected")
		require.Equal(t, streamStartTime.UnixNano()+1, peer.Status.SessionStartedAt, "SessionStartedAt advances past the ended session")
	})

	t.Run("skip disconnect when stored session is newer (zombie stream protection)", func(t *testing.T) {
		// Newer stream wins on connect (sets SessionStartedAt = now ns).
		streamStartTime := time.Now().UTC()
		err = manager.MarkPeerConnected(context.Background(), peerPubKey, accountID, streamStartTime.UnixNano(), nil)
		require.NoError(t, err, "unable to mark peer connected")

		peer, err := manager.Store.GetPeerByPeerPubKey(context.Background(), store.LockingStrengthNone, peerPubKey)
		require.NoError(t, err)
		require.True(t, peer.Status.Connected, "peer should be connected")

		// Older stream tries to mark disconnect with its own (older) session token —
		// fencing kicks in and the write is dropped.
		staleStreamStartTime := streamStartTime.Add(-1 * time.Hour)

		err = manager.OnPeerDisconnected(context.Background(), accountID, peerPubKey, staleStreamStartTime)
		require.NoError(t, err)

		peer, err = manager.Store.GetPeerByPeerPubKey(context.Background(), store.LockingStrengthNone, peerPubKey)
		require.NoError(t, err)
		require.True(t, peer.Status.Connected,
			"peer should remain connected because the stored session is newer than the disconnect token")
		require.Equal(t, streamStartTime.UnixNano(), peer.Status.SessionStartedAt,
			"SessionStartedAt should still hold the winning stream's token")
	})

	t.Run("skip stale connect when stored session is newer (blocked goroutine protection)", func(t *testing.T) {
		node2SyncTime := time.Now().UTC()
		err = manager.MarkPeerConnected(context.Background(), peerPubKey, accountID, node2SyncTime.UnixNano(), nil)
		require.NoError(t, err, "node 2 should connect peer")

		peer, err := manager.Store.GetPeerByPeerPubKey(context.Background(), store.LockingStrengthNone, peerPubKey)
		require.NoError(t, err)
		require.True(t, peer.Status.Connected, "peer should be connected")
		require.Equal(t, node2SyncTime.UnixNano(), peer.Status.SessionStartedAt,
			"SessionStartedAt should equal node2SyncTime token")

		node1StaleSyncTime := node2SyncTime.Add(-1 * time.Minute)
		err = manager.MarkPeerConnected(context.Background(), peerPubKey, accountID, node1StaleSyncTime.UnixNano(), nil)
		require.NoError(t, err, "stale connect should not return error")

		peer, err = manager.Store.GetPeerByPeerPubKey(context.Background(), store.LockingStrengthNone, peerPubKey)
		require.NoError(t, err)
		require.True(t, peer.Status.Connected, "peer should still be connected")
		require.Equal(t, node2SyncTime.UnixNano(), peer.Status.SessionStartedAt,
			"SessionStartedAt should NOT be overwritten by stale token from blocked goroutine")
	})
}

// TestDefaultAccountManager_MarkPeerConnected_ConcurrentRace exercises the
// fencing protocol under contention: many goroutines race to mark the
// same peer connected with distinct session tokens at the same time.
// The contract is that the highest token always wins and is what remains
// in the store, regardless of execution order.
func TestDefaultAccountManager_MarkPeerConnected_ConcurrentRace(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to get account")

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err, "unable to generate WireGuard key")
	peerPubKey := key.PublicKey().String()

	_, _, _, _, err = manager.AddPeer(context.Background(), "", "", userID, &nbpeer.Peer{
		Key:  peerPubKey,
		Meta: nbpeer.PeerSystemMeta{Hostname: "race-peer"},
	}, false)
	require.NoError(t, err, "unable to add peer")

	const workers = 16
	base := time.Now().UTC().UnixNano()
	tokens := make([]int64, workers)
	for i := range tokens {
		// Spread tokens by 1ms so the comparison is unambiguous; the
		// largest is index workers-1.
		tokens[i] = base + int64(i)*int64(time.Millisecond)
	}
	expected := tokens[workers-1]

	var ready sync.WaitGroup
	ready.Add(workers)
	var start sync.WaitGroup
	start.Add(1)
	var done sync.WaitGroup
	done.Add(workers)

	// require.* calls t.FailNow which is documented as unsafe from
	// non-test goroutines (it calls runtime.Goexit on the wrong stack and
	// races with the WaitGroup). Collect errors here and assert from the
	// main goroutine after done.Wait().
	errs := make(chan error, workers)

	for i := 0; i < workers; i++ {
		token := tokens[i]
		go func() {
			defer done.Done()
			ready.Done()
			start.Wait()
			errs <- manager.MarkPeerConnected(context.Background(), peerPubKey, accountID, token, nil)
		}()
	}

	ready.Wait()
	start.Done()
	done.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err, "MarkPeerConnected must not error under contention")
	}

	peer, err := manager.Store.GetPeerByPeerPubKey(context.Background(), store.LockingStrengthNone, peerPubKey)
	require.NoError(t, err)
	require.True(t, peer.Status.Connected, "peer should be connected after the race")
	require.Equal(t, expected, peer.Status.SessionStartedAt,
		"the largest token must win regardless of execution order")
}

func TestDefaultAccountManager_UpdateAccountSettings_PeerLoginExpiration(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	_, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err, "unable to generate WireGuard key")
	_, _, _, _, err = manager.AddPeer(context.Background(), "", "", userID, &nbpeer.Peer{
		Key:                    key.PublicKey().String(),
		Meta:                   nbpeer.PeerSystemMeta{Hostname: "test-peer"},
		LoginExpirationEnabled: true,
	}, false)
	require.NoError(t, err, "unable to add peer")

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to get the account")

	account, err := manager.Store.GetAccount(context.Background(), accountID)
	require.NoError(t, err, "unable to get the account")

	err = manager.MarkPeerConnected(context.Background(), key.PublicKey().String(), accountID, time.Now().UTC().UnixNano(), nil)
	require.NoError(t, err, "unable to mark peer connected")

	wg := &sync.WaitGroup{}
	wg.Add(2)
	manager.peerLoginExpiry = &MockScheduler{
		CancelFunc: func(ctx context.Context, IDs []string) {
			wg.Done()
		},
		ScheduleFunc: func(ctx context.Context, in time.Duration, ID string, job func() (nextRunIn time.Duration, reschedule bool)) {
			wg.Done()
		},
	}
	// enabling PeerLoginExpirationEnabled should trigger the expiration job
	_, err = manager.UpdateAccountSettings(context.Background(), account.Id, userID, &types.Settings{
		PeerLoginExpiration:        time.Hour,
		PeerLoginExpirationEnabled: true,
		Extra:                      &types.ExtraSettings{},
	})
	require.NoError(t, err, "expecting to update account settings successfully but got error")

	failed := waitTimeout(wg, time.Second)
	if failed {
		t.Fatal("timeout while waiting for test to finish")
	}
	wg.Add(1)

	// disabling PeerLoginExpirationEnabled should trigger cancel
	_, err = manager.UpdateAccountSettings(context.Background(), account.Id, userID, &types.Settings{
		PeerLoginExpiration:        time.Hour,
		PeerLoginExpirationEnabled: false,
		Extra:                      &types.ExtraSettings{},
	})
	require.NoError(t, err, "expecting to update account settings successfully but got error")
	failed = waitTimeout(wg, time.Second)
	if failed {
		t.Fatal("timeout while waiting for test to finish")
	}
}

func TestDefaultAccountManager_UpdateAccountSettings(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")

	updatedSettings, err := manager.UpdateAccountSettings(context.Background(), accountID, userID, &types.Settings{
		PeerLoginExpiration:        time.Hour,
		PeerLoginExpirationEnabled: false,
		Extra:                      &types.ExtraSettings{},
	})
	require.NoError(t, err, "expecting to update account settings successfully but got error")
	assert.False(t, updatedSettings.PeerLoginExpirationEnabled)
	assert.Equal(t, updatedSettings.PeerLoginExpiration, time.Hour)

	settings, err := manager.Store.GetAccountSettings(context.Background(), store.LockingStrengthNone, accountID)
	require.NoError(t, err, "unable to get account settings")

	assert.False(t, settings.PeerLoginExpirationEnabled)
	assert.Equal(t, settings.PeerLoginExpiration, time.Hour)

	_, err = manager.UpdateAccountSettings(context.Background(), accountID, userID, &types.Settings{
		PeerLoginExpiration:        time.Second,
		PeerLoginExpirationEnabled: false,
		Extra:                      &types.ExtraSettings{},
	})
	require.Error(t, err, "expecting to fail when providing PeerLoginExpiration less than one hour")

	_, err = manager.UpdateAccountSettings(context.Background(), accountID, userID, &types.Settings{
		PeerLoginExpiration:        time.Hour * 24 * 181,
		PeerLoginExpirationEnabled: false,
		Extra:                      &types.ExtraSettings{},
	})
	require.Error(t, err, "expecting to fail when providing PeerLoginExpiration more than 180 days")
}

func TestDefaultAccountManager_UpdateAccountSettings_PQMLKEMMode(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)
	ctx := context.Background()

	accountID, err := manager.GetAccountIDByUserID(ctx, auth.UserAuth{UserId: userID})
	require.NoError(t, err)

	update := func(mode types.PQMLKEMMode) error {
		_, err := manager.UpdateAccountSettings(ctx, accountID, userID, &types.Settings{
			PeerLoginExpiration: time.Hour,
			Extra:               &types.ExtraSettings{},
			PQMLKEMMode:         mode,
		})
		return err
	}
	storedMode := func() types.PQMLKEMMode {
		account, err := manager.Store.GetAccount(ctx, accountID)
		require.NoError(t, err)
		return account.Settings.PQMLKEMMode
	}

	require.NoError(t, update(types.PQMLKEMModeStrict))
	assert.Equal(t, types.PQMLKEMModeStrict, storedMode())

	require.NoError(t, update(""))
	assert.Equal(t, types.PQMLKEMModeStrict, storedMode(), "an omitted mode must keep the current one")

	err = update("bogus")
	require.Error(t, err)
	sErr, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.InvalidArgument, sErr.Type())
	assert.Equal(t, types.PQMLKEMModeStrict, storedMode(), "a rejected mode must not be stored")

	require.NoError(t, update(types.PQMLKEMModeOff))
	assert.Equal(t, types.PQMLKEMModeOff, storedMode())

	var modeEvents []*activity.Event
	require.Eventually(t, func() bool {
		events, err := manager.GetEvents(ctx, accountID, userID)
		require.NoError(t, err)
		modeEvents = modeEvents[:0]
		for _, event := range events {
			if event.Activity == activity.AccountPQMLKEMModeUpdated {
				modeEvents = append(modeEvents, event)
			}
		}
		return len(modeEvents) >= 2
	}, time.Second, 10*time.Millisecond)
	require.Len(t, modeEvents, 2, "only the two real mode changes are recorded")
	slices.SortFunc(modeEvents, func(a, b *activity.Event) int { return a.Timestamp.Compare(b.Timestamp) })
	assert.Equal(t, types.PQMLKEMModeOff, modeEvents[0].Meta["old_mode"])
	assert.Equal(t, types.PQMLKEMModeStrict, modeEvents[0].Meta["new_mode"])
	assert.Equal(t, types.PQMLKEMModeStrict, modeEvents[1].Meta["old_mode"])
	assert.Equal(t, types.PQMLKEMModeOff, modeEvents[1].Meta["new_mode"])
}

func TestDefaultAccountManager_UpdateAccountSettings_PeerLoginSelectAccount(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)
	ctx := context.Background()

	accountID, err := manager.GetAccountIDByUserID(ctx, auth.UserAuth{UserId: userID})
	require.NoError(t, err)

	update := func(enabled bool) {
		_, err := manager.UpdateAccountSettings(ctx, accountID, userID, &types.Settings{
			PeerLoginExpiration:           time.Hour,
			Extra:                         &types.ExtraSettings{},
			PeerLoginSelectAccountEnabled: enabled,
		})
		require.NoError(t, err)
	}
	stored := func() bool {
		settings, err := manager.Store.GetAccountSettings(ctx, store.LockingStrengthNone, accountID)
		require.NoError(t, err)
		return settings.PeerLoginSelectAccountEnabled
	}

	// Called from require.Eventually conditions, which run outside the test goroutine,
	// so a lookup error makes the poll retry instead of failing the test there.
	selectAccountEvents := func() ([]*activity.Event, error) {
		events, err := manager.GetEvents(ctx, accountID, userID)
		if err != nil {
			return nil, err
		}
		var found []*activity.Event
		for _, event := range events {
			if event.Activity == activity.AccountPeerLoginSelectAccountEnabled ||
				event.Activity == activity.AccountPeerLoginSelectAccountDisabled {
				found = append(found, event)
			}
		}
		return found, nil
	}

	update(true)
	assert.True(t, stored(), "the enabled setting must be stored")
	// Events are saved asynchronously and stamped when saved, so wait for the enable
	// event before disabling to keep the two timestamps in order.
	require.Eventually(t, func() bool {
		found, err := selectAccountEvents()
		return err == nil && len(found) >= 1
	}, time.Second, 10*time.Millisecond)
	update(true)
	update(false)
	assert.False(t, stored(), "the disabled setting must be stored")

	var events []*activity.Event
	require.Eventually(t, func() bool {
		found, err := selectAccountEvents()
		events = found
		return err == nil && len(events) >= 2
	}, time.Second, 10*time.Millisecond)
	require.Len(t, events, 2, "only the two real changes are recorded, not the repeated enable")
	slices.SortFunc(events, func(a, b *activity.Event) int { return a.Timestamp.Compare(b.Timestamp) })
	assert.Equal(t, activity.AccountPeerLoginSelectAccountEnabled, events[0].Activity, "first event")
	assert.Equal(t, activity.AccountPeerLoginSelectAccountDisabled, events[1].Activity, "second event")
}

func TestDefaultAccountManager_UpdateAccountSettings_OmittedExtraSkipsIntegration(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")

	ctrl := gomock.NewController(t)
	settingsMock := settings.NewMockManager(ctrl)
	settingsMock.EXPECT().
		GetExtraSettings(gomock.Any(), gomock.Any()).
		Return(&types.ExtraSettings{}, nil).
		AnyTimes()
	settingsMock.EXPECT().
		GetSettings(gomock.Any(), gomock.Any(), gomock.Any()).
		Return(&types.Settings{Extra: &types.ExtraSettings{
			FlowEnabled:             true,
			UserEmailMappingEnabled: true,
		}}, nil).
		AnyTimes()
	var calls []*types.ExtraSettings
	settingsMock.EXPECT().
		UpdateExtraSettings(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		DoAndReturn(func(_ context.Context, _, _ string, extra *types.ExtraSettings) (bool, error) {
			calls = append(calls, extra)
			return false, nil
		}).
		AnyTimes()
	manager.settingsManager = settingsMock

	returned, err := manager.UpdateAccountSettings(context.Background(), accountID, userID, &types.Settings{
		PeerLoginExpiration:        time.Hour,
		PeerLoginExpirationEnabled: false,
	})
	require.NoError(t, err)
	assert.Empty(t, calls, "integration extra settings must not be written when the update omits extra")
	require.NotNil(t, returned.Extra, "returned settings must carry extra")
	assert.True(t, returned.Extra.FlowEnabled, "returned settings must report the integration flow state")
	assert.True(t, returned.Extra.UserEmailMappingEnabled, "returned settings must report the integration email mapping state")

	_, err = manager.UpdateAccountSettings(context.Background(), accountID, userID, &types.Settings{
		PeerLoginExpiration:        time.Hour,
		PeerLoginExpirationEnabled: false,
		Extra:                      &types.ExtraSettings{FlowEnabled: true},
	})
	require.NoError(t, err)
	require.Len(t, calls, 1, "integration extra settings must be written when the update supplies extra")
	assert.True(t, calls[0].FlowEnabled)
}

func TestDefaultAccountManager_UpdateAccountSettings_PeerApproval(t *testing.T) {
	manager, _, account, peer1, peer2, peer3 := setupNetworkMapTest(t)

	accountID := account.Id
	userID := account.Users[account.CreatedBy].Id
	ctx := context.Background()

	newSettings := account.Settings.Copy()
	newSettings.Extra = &types.ExtraSettings{
		PeerApprovalEnabled: true,
	}
	_, err := manager.UpdateAccountSettings(ctx, accountID, userID, newSettings)
	require.NoError(t, err)

	peer1.Status.RequiresApproval = true
	peer2.Status.RequiresApproval = true
	peer3.Status.RequiresApproval = false

	require.NoError(t, manager.Store.SavePeer(ctx, accountID, peer1))
	require.NoError(t, manager.Store.SavePeer(ctx, accountID, peer2))
	require.NoError(t, manager.Store.SavePeer(ctx, accountID, peer3))

	newSettings = account.Settings.Copy()
	newSettings.Extra = &types.ExtraSettings{
		PeerApprovalEnabled: false,
	}
	_, err = manager.UpdateAccountSettings(ctx, accountID, userID, newSettings)
	require.NoError(t, err)

	accountPeers, err := manager.Store.GetAccountPeers(ctx, store.LockingStrengthNone, accountID, "", "", "")
	require.NoError(t, err)

	for _, peer := range accountPeers {
		assert.False(t, peer.Status.RequiresApproval, "peer %s should not require approval after disabling peer approval", peer.ID)
	}
}

func TestDefaultAccountManager_UpdateAccountSettings_DNSDomainConflict(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")

	ctx := context.Background()
	err = manager.Store.CreateZone(ctx, &zones.Zone{
		ID:                 "test-zone-id",
		AccountID:          accountID,
		Name:               "Test Zone",
		Domain:             "custom.example.com",
		Enabled:            true,
		EnableSearchDomain: false,
		DistributionGroups: []string{},
	})
	require.NoError(t, err, "unable to create custom DNS zone")

	_, err = manager.UpdateAccountSettings(ctx, accountID, userID, &types.Settings{
		DNSDomain:                  "custom.example.com",
		PeerLoginExpiration:        time.Hour,
		PeerLoginExpirationEnabled: false,
		Extra:                      &types.ExtraSettings{},
	})
	require.Error(t, err, "expecting to fail when DNS domain conflicts with custom zone")
	assert.Contains(t, err.Error(), "conflicts with existing custom DNS zone")
}

func TestAccount_GetExpiredPeers(t *testing.T) {
	type test struct {
		name          string
		peers         map[string]*nbpeer.Peer
		expectedPeers map[string]struct{}
	}
	testCases := []test{
		{
			name: "Peers with login expiration disabled, no expired peers",
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					LoginExpirationEnabled: false,
				},
				"peer-2": {
					LoginExpirationEnabled: false,
				},
			},
			expectedPeers: map[string]struct{}{},
		},
		{
			name: "Two peers expired",
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					ID:                     "peer-1",
					LoginExpirationEnabled: true,
					Status: &nbpeer.PeerStatus{
						LastSeen:     time.Now().UTC(),
						Connected:    true,
						LoginExpired: false,
					},
					LastLogin: util.ToPtr(time.Now().UTC().Add(-30 * time.Minute)),
					UserID:    userID,
				},
				"peer-2": {
					ID:                     "peer-2",
					LoginExpirationEnabled: true,
					Status: &nbpeer.PeerStatus{
						LastSeen:     time.Now().UTC(),
						Connected:    true,
						LoginExpired: false,
					},
					LastLogin: util.ToPtr(time.Now().UTC().Add(-2 * time.Hour)),
					UserID:    userID,
				},

				"peer-3": {
					ID:                     "peer-3",
					LoginExpirationEnabled: true,
					Status: &nbpeer.PeerStatus{
						LastSeen:     time.Now().UTC(),
						Connected:    true,
						LoginExpired: false,
					},
					LastLogin: util.ToPtr(time.Now().UTC().Add(-1 * time.Hour)),
					UserID:    userID,
				},
			},
			expectedPeers: map[string]struct{}{
				"peer-2": {},
				"peer-3": {},
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			account := &types.Account{
				Peers: testCase.peers,
				Settings: &types.Settings{
					PeerLoginExpirationEnabled: true,
					PeerLoginExpiration:        time.Hour,
				},
			}

			expiredPeers := account.GetExpiredPeers()
			assert.Len(t, expiredPeers, len(testCase.expectedPeers))
			for _, peer := range expiredPeers {
				if _, ok := testCase.expectedPeers[peer.ID]; !ok {
					t.Fatalf("expected to have peer %s expired", peer.ID)
				}
			}
		})
	}
}

func TestGetExpiredPeers_SkipsAlreadyExpired(t *testing.T) {
	ctx := context.Background()

	testStore, cleanUp, err := store.NewTestStoreFromSQL(ctx, "testdata/store_with_expired_peers.sql", t.TempDir())
	t.Cleanup(cleanUp)
	require.NoError(t, err)

	accountID := "bf1c8084-ba50-4ce7-9439-34653001fc3b"

	// Verify the already-expired peer is excluded at the store level
	peers, err := testStore.GetAccountPeersWithExpiration(ctx, store.LockingStrengthNone, accountID)
	require.NoError(t, err)

	for _, peer := range peers {
		assert.NotEqual(t, "cg05lnblo1hkg2j514p0", peer.ID, "already expired peer should be excluded by the store query")
		assert.False(t, peer.Status.LoginExpired, "returned peers should not already be marked as login expired")
	}

	// Only the non-expired peer with expiration enabled should be returned
	require.Len(t, peers, 1)
	assert.Equal(t, "notexpired01", peers[0].ID)
}

func TestAccount_GetInactivePeers(t *testing.T) {
	type test struct {
		name          string
		peers         map[string]*nbpeer.Peer
		expectedPeers map[string]struct{}
	}
	testCases := []test{
		{
			name: "Peers with inactivity expiration disabled, no expired peers",
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					InactivityExpirationEnabled: false,
				},
				"peer-2": {
					InactivityExpirationEnabled: false,
				},
			},
			expectedPeers: map[string]struct{}{},
		},
		{
			name: "Two peers expired",
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					ID:                          "peer-1",
					InactivityExpirationEnabled: true,
					Status: &nbpeer.PeerStatus{
						LastSeen:     time.Now().UTC().Add(-45 * time.Second),
						Connected:    false,
						LoginExpired: false,
					},
					LastLogin: util.ToPtr(time.Now().UTC().Add(-30 * time.Minute)),
					UserID:    userID,
				},
				"peer-2": {
					ID:                          "peer-2",
					InactivityExpirationEnabled: true,
					Status: &nbpeer.PeerStatus{
						LastSeen:     time.Now().UTC().Add(-45 * time.Second),
						Connected:    false,
						LoginExpired: false,
					},
					LastLogin: util.ToPtr(time.Now().UTC().Add(-2 * time.Hour)),
					UserID:    userID,
				},
				"peer-3": {
					ID:                          "peer-3",
					InactivityExpirationEnabled: true,
					Status: &nbpeer.PeerStatus{
						LastSeen:     time.Now().UTC(),
						Connected:    true,
						LoginExpired: false,
					},
					LastLogin: util.ToPtr(time.Now().UTC().Add(-1 * time.Hour)),
					UserID:    userID,
				},
			},
			expectedPeers: map[string]struct{}{
				"peer-1": {},
				"peer-2": {},
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			account := &types.Account{
				Peers: testCase.peers,
				Settings: &types.Settings{
					PeerInactivityExpirationEnabled: true,
					PeerInactivityExpiration:        time.Second,
				},
			}

			expiredPeers := account.GetInactivePeers()
			assert.Len(t, expiredPeers, len(testCase.expectedPeers))
			for _, peer := range expiredPeers {
				if _, ok := testCase.expectedPeers[peer.ID]; !ok {
					t.Fatalf("expected to have peer %s expired", peer.ID)
				}
			}
		})
	}
}

func TestAccount_GetPeersWithExpiration(t *testing.T) {
	type test struct {
		name          string
		peers         map[string]*nbpeer.Peer
		expectedPeers map[string]struct{}
	}

	testCases := []test{
		{
			name:          "No account peers, no peers with expiration",
			peers:         map[string]*nbpeer.Peer{},
			expectedPeers: map[string]struct{}{},
		},
		{
			name: "Peers with login expiration disabled, no peers with expiration",
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					LoginExpirationEnabled: false,
					UserID:                 userID,
				},
				"peer-2": {
					LoginExpirationEnabled: false,
					UserID:                 userID,
				},
			},
			expectedPeers: map[string]struct{}{},
		},
		{
			name: "Peers with login expiration enabled, return peers with expiration",
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					ID:                     "peer-1",
					LoginExpirationEnabled: true,
					UserID:                 userID,
				},
				"peer-2": {
					LoginExpirationEnabled: false,
					UserID:                 userID,
				},
			},
			expectedPeers: map[string]struct{}{
				"peer-1": {},
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			account := &types.Account{
				Peers: testCase.peers,
			}

			actual := account.GetPeersWithExpiration()
			assert.Len(t, actual, len(testCase.expectedPeers))
			if len(testCase.expectedPeers) > 0 {
				for k := range testCase.expectedPeers {
					contains := false
					for _, peer := range actual {
						if k == peer.ID {
							contains = true
						}
					}
					assert.True(t, contains)
				}
			}
		})
	}
}

func TestAccount_GetPeersWithInactivity(t *testing.T) {
	type test struct {
		name          string
		peers         map[string]*nbpeer.Peer
		expectedPeers map[string]struct{}
	}

	testCases := []test{
		{
			name:          "No account peers, no peers with expiration",
			peers:         map[string]*nbpeer.Peer{},
			expectedPeers: map[string]struct{}{},
		},
		{
			name: "Peers with login expiration disabled, no peers with expiration",
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					InactivityExpirationEnabled: false,
					UserID:                      userID,
				},
				"peer-2": {
					InactivityExpirationEnabled: false,
					UserID:                      userID,
				},
			},
			expectedPeers: map[string]struct{}{},
		},
		{
			name: "Peers with login expiration enabled, return peers with expiration",
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					ID:                          "peer-1",
					InactivityExpirationEnabled: true,
					UserID:                      userID,
				},
				"peer-2": {
					InactivityExpirationEnabled: false,
					UserID:                      userID,
				},
			},
			expectedPeers: map[string]struct{}{
				"peer-1": {},
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			account := &types.Account{
				Peers: testCase.peers,
			}

			actual := account.GetPeersWithInactivity()
			assert.Len(t, actual, len(testCase.expectedPeers))
			if len(testCase.expectedPeers) > 0 {
				for k := range testCase.expectedPeers {
					contains := false
					for _, peer := range actual {
						if k == peer.ID {
							contains = true
						}
					}
					assert.True(t, contains)
				}
			}
		})
	}
}

func TestAccount_GetNextPeerExpiration(t *testing.T) {
	type test struct {
		name                   string
		peers                  map[string]*nbpeer.Peer
		expiration             time.Duration
		expirationEnabled      bool
		expectedNextRun        bool
		expectedNextExpiration time.Duration
	}

	expectedNextExpiration := time.Minute
	testCases := []test{
		{
			name:                   "No peers, no expiration",
			peers:                  map[string]*nbpeer.Peer{},
			expiration:             time.Second,
			expirationEnabled:      false,
			expectedNextRun:        false,
			expectedNextExpiration: time.Duration(0),
		},
		{
			name: "Offline peer with expiration, return expiration",
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					Status: &nbpeer.PeerStatus{
						Connected: false,
					},
					LoginExpirationEnabled: true,
					UserID:                 userID,
				},
				"peer-2": {
					Status: &nbpeer.PeerStatus{
						Connected: true,
					},
					LoginExpirationEnabled: false,
					UserID:                 userID,
				},
			},
			expiration:             time.Second,
			expirationEnabled:      false,
			expectedNextRun:        true,
			expectedNextExpiration: time.Second,
		},
		{
			name: "Offline peer with the earliest deadline defines the next run",
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					Status: &nbpeer.PeerStatus{
						Connected: true,
					},
					LoginExpirationEnabled: true,
					LastLogin:              util.ToPtr(time.Now().UTC()),
					UserID:                 userID,
				},
				"peer-2": {
					Status: &nbpeer.PeerStatus{
						Connected: false,
					},
					LoginExpirationEnabled: true,
					LastLogin:              util.ToPtr(time.Now().UTC().Add(-50 * time.Minute)),
					UserID:                 userID,
				},
			},
			expiration:             time.Hour,
			expirationEnabled:      true,
			expectedNextRun:        true,
			expectedNextExpiration: 10 * time.Minute,
		},
		{
			name: "Connected peers with disabled expiration, no expiration",
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					Status: &nbpeer.PeerStatus{
						Connected: true,
					},
					LoginExpirationEnabled: false,
					UserID:                 userID,
				},
				"peer-2": {
					Status: &nbpeer.PeerStatus{
						Connected: true,
					},
					LoginExpirationEnabled: false,
					UserID:                 userID,
				},
			},
			expiration:             time.Second,
			expirationEnabled:      false,
			expectedNextRun:        false,
			expectedNextExpiration: time.Duration(0),
		},
		{
			name: "Expired peers, no expiration",
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					Status: &nbpeer.PeerStatus{
						Connected:    true,
						LoginExpired: true,
					},
					LoginExpirationEnabled: true,
					UserID:                 userID,
				},
				"peer-2": {
					Status: &nbpeer.PeerStatus{
						Connected:    true,
						LoginExpired: true,
					},
					LoginExpirationEnabled: true,
					UserID:                 userID,
				},
			},
			expiration:             time.Second,
			expirationEnabled:      false,
			expectedNextRun:        false,
			expectedNextExpiration: time.Duration(0),
		},
		{
			name: "To be expired peer, return expiration",
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					Status: &nbpeer.PeerStatus{
						Connected:    true,
						LoginExpired: false,
					},
					LoginExpirationEnabled: true,
					LastLogin:              util.ToPtr(time.Now().UTC()),
					UserID:                 userID,
				},
				"peer-2": {
					Status: &nbpeer.PeerStatus{
						Connected:    true,
						LoginExpired: true,
					},
					LoginExpirationEnabled: true,
					UserID:                 userID,
				},
			},
			expiration:             time.Minute,
			expirationEnabled:      false,
			expectedNextRun:        true,
			expectedNextExpiration: expectedNextExpiration,
		},
		{
			name: "Peers added with setup keys, no expiration",
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					Status: &nbpeer.PeerStatus{
						Connected:    true,
						LoginExpired: false,
					},
					LoginExpirationEnabled: true,
				},
				"peer-2": {
					Status: &nbpeer.PeerStatus{
						Connected:    true,
						LoginExpired: false,
					},
					LoginExpirationEnabled: true,
				},
			},
			expiration:             time.Second,
			expirationEnabled:      false,
			expectedNextRun:        false,
			expectedNextExpiration: time.Duration(0),
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			account := &types.Account{
				Peers:    testCase.peers,
				Settings: &types.Settings{PeerLoginExpiration: testCase.expiration, PeerLoginExpirationEnabled: testCase.expirationEnabled},
			}

			expiration, ok := account.GetNextPeerExpiration()
			assert.Equal(t, ok, testCase.expectedNextRun)
			if testCase.expectedNextRun {
				assert.True(t, expiration >= 0 && expiration <= testCase.expectedNextExpiration)
			} else {
				assert.Equal(t, expiration, testCase.expectedNextExpiration)
			}
		})
	}
}

func TestAccount_GetNextInactivePeerExpiration(t *testing.T) {
	type test struct {
		name                   string
		peers                  map[string]*nbpeer.Peer
		expiration             time.Duration
		expirationEnabled      bool
		expectedNextRun        bool
		expectedNextExpiration time.Duration
	}

	expectedNextExpiration := time.Minute
	testCases := []test{
		{
			name:                   "No peers, no expiration",
			peers:                  map[string]*nbpeer.Peer{},
			expiration:             time.Second,
			expirationEnabled:      false,
			expectedNextRun:        false,
			expectedNextExpiration: time.Duration(0),
		},
		{
			name: "No connected peers, no expiration",
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					Status: &nbpeer.PeerStatus{
						Connected: false,
					},
					InactivityExpirationEnabled: false,
					UserID:                      userID,
				},
				"peer-2": {
					Status: &nbpeer.PeerStatus{
						Connected: false,
					},
					InactivityExpirationEnabled: false,
					UserID:                      userID,
				},
			},
			expiration:             time.Second,
			expirationEnabled:      false,
			expectedNextRun:        false,
			expectedNextExpiration: time.Duration(0),
		},
		{
			name: "Connected peers with disabled expiration, no expiration",
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					Status: &nbpeer.PeerStatus{
						Connected: true,
					},
					InactivityExpirationEnabled: false,
					UserID:                      userID,
				},
				"peer-2": {
					Status: &nbpeer.PeerStatus{
						Connected: true,
					},
					InactivityExpirationEnabled: false,
					UserID:                      userID,
				},
			},
			expiration:             time.Second,
			expirationEnabled:      false,
			expectedNextRun:        false,
			expectedNextExpiration: time.Duration(0),
		},
		{
			name: "Expired peers, no expiration",
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					Status: &nbpeer.PeerStatus{
						Connected:    true,
						LoginExpired: true,
					},
					InactivityExpirationEnabled: true,
					UserID:                      userID,
				},
				"peer-2": {
					Status: &nbpeer.PeerStatus{
						Connected:    true,
						LoginExpired: true,
					},
					InactivityExpirationEnabled: true,
					UserID:                      userID,
				},
			},
			expiration:             time.Second,
			expirationEnabled:      false,
			expectedNextRun:        false,
			expectedNextExpiration: time.Duration(0),
		},
		{
			name: "To be expired peer, return expiration",
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					Status: &nbpeer.PeerStatus{
						Connected:    false,
						LoginExpired: false,
						LastSeen:     time.Now().Add(-1 * time.Second),
					},
					InactivityExpirationEnabled: true,
					LastLogin:                   util.ToPtr(time.Now().UTC()),
					UserID:                      userID,
				},
				"peer-2": {
					Status: &nbpeer.PeerStatus{
						Connected:    true,
						LoginExpired: true,
					},
					InactivityExpirationEnabled: true,
					UserID:                      userID,
				},
			},
			expiration:             time.Minute,
			expirationEnabled:      false,
			expectedNextRun:        true,
			expectedNextExpiration: expectedNextExpiration,
		},
		{
			name: "Peers added with setup keys, no expiration",
			peers: map[string]*nbpeer.Peer{
				"peer-1": {
					Status: &nbpeer.PeerStatus{
						Connected:    true,
						LoginExpired: false,
					},
					InactivityExpirationEnabled: true,
				},
				"peer-2": {
					Status: &nbpeer.PeerStatus{
						Connected:    true,
						LoginExpired: false,
					},
					InactivityExpirationEnabled: true,
				},
			},
			expiration:             time.Second,
			expirationEnabled:      false,
			expectedNextRun:        false,
			expectedNextExpiration: time.Duration(0),
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			account := &types.Account{
				Peers:    testCase.peers,
				Settings: &types.Settings{PeerInactivityExpiration: testCase.expiration, PeerInactivityExpirationEnabled: testCase.expirationEnabled},
			}

			expiration, ok := account.GetNextInactivePeerExpiration()
			assert.Equal(t, testCase.expectedNextRun, ok)
			if testCase.expectedNextRun {
				assert.True(t, expiration >= 0 && expiration <= testCase.expectedNextExpiration)
			} else {
				assert.Equal(t, expiration, testCase.expectedNextExpiration)
			}
		})
	}
}

func TestAccount_SetJWTGroups(t *testing.T) {
	t.Setenv("NETBIRD_STORE_ENGINE", "postgres")
	manager, _, _ := createManagerWithNetworkMapStore(t)

	// create a new account
	account := &types.Account{
		Id: "accountID",
		Peers: map[string]*nbpeer.Peer{
			"peer1": {
				ID:       "peer1",
				Key:      "key1",
				UserID:   "user1",
				IP:       netip.AddrFrom4([4]byte{1, 1, 1, 1}),
				IPv6:     netip.MustParseAddr("fd00::1"),
				DNSLabel: "peer1.domain.test",
			},
			"peer2": {
				ID:       "peer2",
				Key:      "key2",
				UserID:   "user1",
				IP:       netip.AddrFrom4([4]byte{2, 2, 2, 2}),
				IPv6:     netip.MustParseAddr("fd00::2"),
				DNSLabel: "peer2.domain.test",
			},
			"peer3": {
				ID:       "peer3",
				Key:      "key3",
				UserID:   "user1",
				IP:       netip.AddrFrom4([4]byte{3, 3, 3, 3}),
				IPv6:     netip.MustParseAddr("fd00::3"),
				DNSLabel: "peer3.domain.test",
			},
			"peer4": {
				ID:       "peer4",
				Key:      "key4",
				UserID:   "user2",
				IP:       netip.AddrFrom4([4]byte{4, 4, 4, 4}),
				IPv6:     netip.MustParseAddr("fd00::4"),
				DNSLabel: "peer4.domain.test",
			},
			"peer5": {
				ID:       "peer5",
				Key:      "key5",
				UserID:   "user2",
				IP:       netip.AddrFrom4([4]byte{5, 5, 5, 5}),
				IPv6:     netip.MustParseAddr("fd00::5"),
				DNSLabel: "peer5.domain.test",
			},
		},
		Groups: map[string]*types.Group{
			"group1": {ID: "group1", Name: "group1", Issued: types.GroupIssuedAPI, Peers: []string{}},
		},
		Settings: &types.Settings{GroupsPropagationEnabled: true, JWTGroupsEnabled: true, JWTGroupsClaimName: "groups"},
		Users: map[string]*types.User{
			"user1": {Id: "user1", AccountID: "accountID", CreatedAt: time.Now()},
			"user2": {Id: "user2", AccountID: "accountID", CreatedAt: time.Now()},
		},
	}

	assert.NoError(t, manager.Store.SaveAccount(context.Background(), account), "unable to save account")

	t.Run("skip sync for token auth type", func(t *testing.T) {
		claims := auth.UserAuth{
			UserId:    "user1",
			AccountId: "accountID",
			Groups:    []string{"group3"},
			IsPAT:     true,
		}
		err := manager.SyncUserJWTGroups(context.Background(), claims)
		assert.NoError(t, err, "unable to sync jwt groups")

		user, err := manager.Store.GetUserByUserID(context.Background(), store.LockingStrengthNone, "user1")
		assert.NoError(t, err, "unable to get user")
		assert.Len(t, user.AutoGroups, 0, "JWT groups should not be synced")
	})

	t.Run("empty jwt groups", func(t *testing.T) {
		claims := auth.UserAuth{
			UserId:    "user1",
			AccountId: "accountID",
			Groups:    []string{},
		}
		err := manager.SyncUserJWTGroups(context.Background(), claims)
		assert.NoError(t, err, "unable to sync jwt groups")

		user, err := manager.Store.GetUserByUserID(context.Background(), store.LockingStrengthNone, "user1")
		assert.NoError(t, err, "unable to get user")
		assert.Empty(t, user.AutoGroups, "auto groups must be empty")
	})

	t.Run("jwt match existing api group", func(t *testing.T) {
		claims := auth.UserAuth{
			UserId:    "user1",
			AccountId: "accountID",
			Groups:    []string{"group1"},
		}
		err := manager.SyncUserJWTGroups(context.Background(), claims)
		assert.NoError(t, err, "unable to sync jwt groups")

		user, err := manager.Store.GetUserByUserID(context.Background(), store.LockingStrengthNone, "user1")
		assert.NoError(t, err, "unable to get user")
		assert.Len(t, user.AutoGroups, 0)

		group1, err := manager.Store.GetGroupByID(context.Background(), store.LockingStrengthNone, "accountID", "group1")
		assert.NoError(t, err, "unable to get group")
		assert.Equal(t, group1.Issued, types.GroupIssuedAPI, "group should be api issued")
	})

	t.Run("jwt match existing api group in user auto groups", func(t *testing.T) {
		account.Users["user1"].AutoGroups = []string{"group1"}
		assert.NoError(t, manager.Store.SaveUser(context.Background(), account.Users["user1"]))

		claims := auth.UserAuth{
			UserId:    "user1",
			AccountId: "accountID",
			Groups:    []string{"group1"},
		}
		err := manager.SyncUserJWTGroups(context.Background(), claims)
		assert.NoError(t, err, "unable to sync jwt groups")

		user, err := manager.Store.GetUserByUserID(context.Background(), store.LockingStrengthNone, "user1")
		assert.NoError(t, err, "unable to get user")
		assert.Len(t, user.AutoGroups, 1)

		group1, err := manager.Store.GetGroupByID(context.Background(), store.LockingStrengthNone, "accountID", "group1")
		assert.NoError(t, err, "unable to get group")
		assert.Equal(t, group1.Issued, types.GroupIssuedAPI, "group should be api issued")
	})

	t.Run("add jwt group", func(t *testing.T) {
		claims := auth.UserAuth{
			UserId:    "user1",
			AccountId: "accountID",
			Groups:    []string{"group1", "group2"},
		}
		err := manager.SyncUserJWTGroups(context.Background(), claims)
		assert.NoError(t, err, "unable to sync jwt groups")

		user, err := manager.Store.GetUserByUserID(context.Background(), store.LockingStrengthNone, "user1")
		assert.NoError(t, err, "unable to get user")
		assert.Len(t, user.AutoGroups, 2, "groups count should not be change")
	})

	t.Run("existed group not update", func(t *testing.T) {
		claims := auth.UserAuth{
			UserId:    "user1",
			AccountId: "accountID",
			Groups:    []string{"group2"},
		}
		err := manager.SyncUserJWTGroups(context.Background(), claims)
		assert.NoError(t, err, "unable to sync jwt groups")

		user, err := manager.Store.GetUserByUserID(context.Background(), store.LockingStrengthNone, "user1")
		assert.NoError(t, err, "unable to get user")
		assert.Len(t, user.AutoGroups, 2, "groups count should not be change")
	})

	t.Run("add new group", func(t *testing.T) {
		claims := auth.UserAuth{
			UserId:    "user2",
			AccountId: "accountID",
			Groups:    []string{"group1", "group3"},
		}
		err := manager.SyncUserJWTGroups(context.Background(), claims)
		assert.NoError(t, err, "unable to sync jwt groups")

		groups, err := manager.Store.GetAccountGroups(context.Background(), store.LockingStrengthNone, "accountID")
		assert.NoError(t, err)
		assert.Len(t, groups, 3, "new group3 should be added")

		user, err := manager.Store.GetUserByUserID(context.Background(), store.LockingStrengthNone, "user2")
		assert.NoError(t, err, "unable to get user")
		assert.Len(t, user.AutoGroups, 1, "new group should be added")

		var newJWTGroup *types.Group
		for _, g := range groups {
			if g.Name == "group3" {
				newJWTGroup = g
				break
			}
		}
		require.NotNil(t, newJWTGroup, "JIT-created JWT group not found")
		assert.NotEqual(t, "", newJWTGroup.PublicID, "JIT-created JWT group must have a non-empty PublicID")
	})

	t.Run("remove all JWT groups when list is empty", func(t *testing.T) {
		claims := auth.UserAuth{
			UserId:    "user1",
			AccountId: "accountID",
			Groups:    []string{},
		}
		err := manager.SyncUserJWTGroups(context.Background(), claims)
		assert.NoError(t, err, "unable to sync jwt groups")

		user, err := manager.Store.GetUserByUserID(context.Background(), store.LockingStrengthNone, "user1")
		assert.NoError(t, err, "unable to get user")
		assert.Len(t, user.AutoGroups, 1, "only non-JWT groups should remain")
		assert.Contains(t, user.AutoGroups, "group1", "group1 should still be present")
	})

	t.Run("remove all JWT groups when claim does not exist", func(t *testing.T) {
		claims := auth.UserAuth{
			UserId:    "user2",
			AccountId: "accountID",
			Groups:    []string{},
		}
		err := manager.SyncUserJWTGroups(context.Background(), claims)
		assert.NoError(t, err, "unable to sync jwt groups")

		user, err := manager.Store.GetUserByUserID(context.Background(), store.LockingStrengthNone, "user2")
		assert.NoError(t, err, "unable to get user")
		assert.Len(t, user.AutoGroups, 0, "all JWT groups should be removed")
	})
}

func TestAccount_UserGroupsAddToPeers(t *testing.T) {
	account := &types.Account{
		Peers: map[string]*nbpeer.Peer{
			"peer1": {ID: "peer1", Key: "key1", UserID: "user1"},
			"peer2": {ID: "peer2", Key: "key2", UserID: "user1"},
			"peer3": {ID: "peer3", Key: "key3", UserID: "user1"},
			"peer4": {ID: "peer4", Key: "key4", UserID: "user2"},
			"peer5": {ID: "peer5", Key: "key5", UserID: "user2"},
		},
		Groups: map[string]*types.Group{
			"group1": {ID: "group1", Name: "group1", Issued: types.GroupIssuedAPI, Peers: []string{}},
			"group2": {ID: "group2", Name: "group2", Issued: types.GroupIssuedAPI, Peers: []string{}},
			"group3": {ID: "group3", Name: "group3", Issued: types.GroupIssuedAPI, Peers: []string{}},
		},
		Users: map[string]*types.User{"user1": {Id: "user1"}, "user2": {Id: "user2"}},
	}

	t.Run("add groups", func(t *testing.T) {
		account.UserGroupsAddToPeers("user1", "group1", "group2")
		assert.ElementsMatch(t, account.Groups["group1"].Peers, []string{"peer1", "peer2", "peer3"}, "group1 contains users peers")
		assert.ElementsMatch(t, account.Groups["group2"].Peers, []string{"peer1", "peer2", "peer3"}, "group2 contains users peers")
	})

	t.Run("add same groups", func(t *testing.T) {
		account.UserGroupsAddToPeers("user1", "group1", "group2")
		assert.Len(t, account.Groups["group1"].Peers, 3, "peers amount in group1 didn't change")
		assert.Len(t, account.Groups["group2"].Peers, 3, "peers amount in group2 didn't change")
	})

	t.Run("add second user peers", func(t *testing.T) {
		account.UserGroupsAddToPeers("user2", "group2")
		assert.ElementsMatch(t, account.Groups["group2"].Peers,
			[]string{"peer1", "peer2", "peer3", "peer4", "peer5"}, "group2 contains first and second user peers")
	})
}

func TestAccount_UserGroupsRemoveFromPeers(t *testing.T) {
	account := &types.Account{
		Peers: map[string]*nbpeer.Peer{
			"peer1": {ID: "peer1", Key: "key1", UserID: "user1"},
			"peer2": {ID: "peer2", Key: "key2", UserID: "user1"},
			"peer3": {ID: "peer3", Key: "key3", UserID: "user1"},
			"peer4": {ID: "peer4", Key: "key4", UserID: "user2"},
			"peer5": {ID: "peer5", Key: "key5", UserID: "user2"},
		},
		Groups: map[string]*types.Group{
			"group1": {ID: "group1", Name: "group1", Issued: types.GroupIssuedAPI, Peers: []string{"peer1", "peer2", "peer3"}},
			"group2": {ID: "group2", Name: "group2", Issued: types.GroupIssuedAPI, Peers: []string{"peer1", "peer2", "peer3", "peer4", "peer5"}},
			"group3": {ID: "group3", Name: "group3", Issued: types.GroupIssuedAPI, Peers: []string{"peer4", "peer5"}},
		},
		Users: map[string]*types.User{"user1": {Id: "user1"}, "user2": {Id: "user2"}},
	}

	t.Run("remove groups", func(t *testing.T) {
		account.UserGroupsRemoveFromPeers("user1", "group1", "group2")
		assert.Empty(t, account.Groups["group1"].Peers, "remove all peers from group1")
		assert.ElementsMatch(t, account.Groups["group2"].Peers, []string{"peer4", "peer5"}, "group2 contains only second users peers")
	})

	t.Run("remove group with no peers", func(t *testing.T) {
		account.UserGroupsRemoveFromPeers("user1", "group3")
		assert.Len(t, account.Groups["group3"].Peers, 2, "peers amount should not change")
	})
}

// type TB interface {
//	Cleanup(func())
//	Helper()
//	TempDir() string
//	Errorf(format string, args ...interface{})
//	Fatalf(format string, args ...interface{})
// }

// createManagerWithNetworkMapStore builds a manager whose network map controller
// reads the twin (nmdata) store, the production path on sqlite and postgres.
func createManagerWithNetworkMapStore(t testing.TB) (*DefaultAccountManager, *update_channel.PeersUpdateManager, *networkmapdb.NetworkMapDBStoreImpl) {
	t.Helper()

	if engine := os.Getenv("NETBIRD_STORE_ENGINE"); engine != "" && !strings.EqualFold(engine, string(types.SqliteStoreEngine)) {
		t.Skipf("network map store test needs the sqlite engine, got %s", engine)
	}

	dataDir := t.TempDir()
	store, err := createStoreAt(t, dataDir)
	require.NoError(t, err)

	nmapStoreConfig, err := networkmapdb.NewNetworkMapDBStoreConfig().
		WithKind(types.SqliteStoreEngine).
		WithSqliteDataDir(dataDir).
		Finish()
	require.NoError(t, err)

	nmdataStore, err := networkmapdbfactory.NewNetworkMapDBStore(context.Background(), nmapStoreConfig, MockIntegratedValidator{}, newSettingsMockManager(t), nil, nil)
	require.NoError(t, err)
	sqliteStore, ok := nmdataStore.Store.(*networkmap_sqlite.SqliteStore)
	require.True(t, ok, "network map store is %T, want *networkmap_sqlite.SqliteStore", nmdataStore.Store)
	t.Cleanup(func() { assert.NoError(t, sqliteStore.Db.Close()) })

	manager, updateManager, err := buildTestManager(t, store, nmdataStore)
	require.NoError(t, err)
	return manager, updateManager, nmdataStore
}

func newSettingsMockManager(t testing.TB) *settings.MockManager {
	t.Helper()

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	settingsMockManager := settings.NewMockManager(ctrl)
	settingsMockManager.EXPECT().
		GetExtraSettings(gomock.Any(), gomock.Any()).
		Return(&types.ExtraSettings{}, nil).
		AnyTimes()
	settingsMockManager.EXPECT().
		UpdateExtraSettings(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		Return(false, nil).
		AnyTimes()
	return settingsMockManager
}

func buildTestManager(t testing.TB, store store.Store, nmdataStore *networkmapdb.NetworkMapDBStoreImpl) (*DefaultAccountManager, *update_channel.PeersUpdateManager, error) {
	t.Helper()

	eventStore := &activity.InMemoryEventStore{}

	// Everything built here watches this context; cancelling it on cleanup stops
	// the metrics flushers, caches and controllers instead of leaking them for
	// the rest of the package run.
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	metrics, err := telemetry.NewDefaultAppMetrics(ctx)
	if err != nil {
		return nil, nil, err
	}

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	settingsMockManager := newSettingsMockManager(t)

	permissionsManager := permissions.NewManager(store)
	peerLiveness := peerlivenesstest.NewStarted(t, store)
	peersManager := peers.NewManager(store, permissionsManager, peerLiveness)

	proxyManager := proxy.NewMockManager(ctrl)
	proxyManager.EXPECT().
		CleanupStale(gomock.Any(), gomock.Any()).
		Return(nil).
		AnyTimes()

	// The go-cache janitor only stops via a GC finalizer and would outlive synctest bubbles.
	cacheStore, err := cache.NewStore(ctx, 100*time.Millisecond, 0, 100)
	if err != nil {
		return nil, nil, err
	}

	updateManager := update_channel.NewPeersUpdateManager(metrics)
	requestBuffer := NewAccountRequestBuffer(ctx, store)

	peerValidator := MockIntegratedValidator{}
	networkMapController := controller.NewController(ctx, store, metrics, updateManager, requestBuffer, peerValidator, settingsMockManager, "netbird.cloud", ephemeral_manager.NewEphemeralManager(store, peers.NewManager(store, permissionsManager, peerLiveness)), &config.Config{}, nmdataStore)
	manager, err := BuildManager(ctx, &config.Config{}, store, networkMapController, job.NewJobManager(nil, store, peersManager), nil, "", eventStore, nil, false, peerValidator, metrics, settingsMockManager, permissionsManager, false, cacheStore, peerLiveness)
	if err != nil {
		return nil, nil, err
	}
	proxyGrpcServer := nbgrpc.NewProxyServiceServer(nil, nil, nil, nbgrpc.ProxyOIDCConfig{}, peersManager, nil, nil, proxyManager, nil)
	t.Cleanup(proxyGrpcServer.Close)
	proxyController, err := proxymanager.NewGRPCController(proxyGrpcServer, noop.Meter{})
	if err != nil {
		return nil, nil, err
	}
	manager.SetServiceManager(reverseproxymanager.NewManager(store, manager, permissionsManager, proxyController, proxyManager, nil))

	return manager, updateManager, nil
}

// peerNetworkMap returns the network map the controller computes for peerID in
// its account.
func peerNetworkMap(ctx context.Context, am *DefaultAccountManager, peerID string) (*types.NetworkMap, error) {
	accountID, err := am.Store.GetAccountIDByPeerID(ctx, store.LockingStrengthNone, peerID)
	if err != nil {
		return nil, err
	}
	networkMap, _, _, err := am.networkMapController.GetValidatedPeerWithMap(ctx, false, accountID, peerID)
	return networkMap, err
}

func createStoreAt(t testing.TB, dataDir string) (*store.SqlStore, error) {
	t.Helper()
	store, cleanUp, err := store.NewTestStoreFromSQL(context.Background(), "", dataDir)
	if err != nil {
		return nil, err
	}
	t.Cleanup(cleanUp)

	return store, nil
}

func waitTimeout(wg *sync.WaitGroup, timeout time.Duration) bool {
	c := make(chan struct{})
	go func() {
		defer close(c)
		wg.Wait()
	}()
	select {
	case <-c:
		return false
	case <-time.After(timeout):
		return true
	}
}

func setupNetworkMapTest(t *testing.T) (*DefaultAccountManager, *update_channel.PeersUpdateManager, *types.Account, *nbpeer.Peer, *nbpeer.Peer, *nbpeer.Peer) {
	t.Helper()

	manager, updateManager, _ := createManagerWithNetworkMapStore(t)

	account := newAccountWithId(context.Background(), "test_account", userID, "", "", "", false)
	account.Network.Net = net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(16, 32)}
	if err := manager.Store.SaveAccount(context.Background(), account); err != nil {
		t.Fatal(err)
	}

	setupKey, err := manager.CreateSetupKey(context.Background(), account.Id, "test-key", types.SetupKeyReusable, time.Hour, nil, 999, userID, false, false)
	if err != nil {
		t.Fatal("error creating setup key")
	}

	getPeer := func(manager *DefaultAccountManager, setupKey *types.SetupKey) *nbpeer.Peer {
		key, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		expectedPeerKey := key.PublicKey().String()

		peer, _, _, _, err := manager.AddPeer(context.Background(), "", setupKey.Key, "", &nbpeer.Peer{
			Key:  expectedPeerKey,
			Meta: nbpeer.PeerSystemMeta{Hostname: expectedPeerKey},
			Status: &nbpeer.PeerStatus{
				Connected: true,
				LastSeen:  time.Now().UTC(),
			},
		}, false)
		if err != nil {
			t.Fatalf("expecting peer to be added, got failure %v", err)
		}

		return peer
	}

	peer1 := getPeer(manager, setupKey)
	peer2 := getPeer(manager, setupKey)
	peer3 := getPeer(manager, setupKey)

	return manager, updateManager, account, peer1, peer2, peer3
}

// peerUpdateTimeout bounds how long peerShouldReceiveUpdate and its outer
// wrappers wait for an expected update message. Sized for slow CI runners
// (FreeBSD, loaded sqlite) where the channel publish can take
// seconds. Only runs down on failure; passing tests return immediately
// when the channel delivers.
const peerUpdateTimeout = 5 * time.Second

// peerUpdateSettleTime bounds how far settleAffectedUpdates advances the fake clock. It must exceed
// the account request and peer update buffer intervals.
const peerUpdateSettleTime = time.Second

// runPeerUpdateTest runs f inside synctest.Test, so the peer update helpers observe every background
// goroutine of the test, and lets the updates still in flight when f returns finish before the bubble
// ends, since the bubble's clock stops with it.
func runPeerUpdateTest(t *testing.T, f func(t *testing.T)) {
	synctest.Test(t, func(t *testing.T) {
		defer settleAffectedUpdates()
		f(t)
	})
}

// settleAffectedUpdates runs the synctest bubble's fake clock past every update buffer interval until
// all goroutines are blocked, then discards the updates already delivered to chans, so the next
// assertion only observes updates from the action under test. It must be called inside synctest.Test.
func settleAffectedUpdates(chans ...<-chan *network_map.UpdateMessage) {
	time.Sleep(peerUpdateSettleTime)
	synctest.Wait()
	for _, ch := range chans {
		for len(ch) > 0 {
			<-ch
		}
	}
}

func drainPeerUpdates(ch <-chan *network_map.UpdateMessage) {
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		case <-time.After(200 * time.Millisecond):
			return
		}
	}
}

// step runs f as one named stage of a test inside synctest.Test, which forbids t.Run, and names the
// stage when it fails the test. Stages share t, so a fatal failure ends the remaining stages as well.
func step(t *testing.T, name string, f func(t *testing.T)) {
	t.Helper()
	failedBefore := t.Failed()
	defer func() {
		if !failedBefore && t.Failed() {
			t.Logf("step %q failed", name)
		}
	}()
	f(t)
}

func peerShouldNotReceiveUpdate(t *testing.T, updateMessage <-chan *network_map.UpdateMessage) {
	t.Helper()
	select {
	case msg := <-updateMessage:
		t.Errorf("Unexpected message received: %+v", msg)
	case <-time.After(500 * time.Millisecond):
		return
	}
}

func peerShouldReceiveUpdate(t *testing.T, updateMessage <-chan *network_map.UpdateMessage) {
	t.Helper()

	select {
	case msg := <-updateMessage:
		if msg == nil {
			t.Errorf("Received nil update message, expected valid message")
		}
	case <-time.After(peerUpdateTimeout):
		t.Error("Timed out waiting for update message")
	}
}

func BenchmarkSyncAndMarkPeer(b *testing.B) {
	b.Setenv("NB_GET_ACCOUNT_BUFFER_INTERVAL", "0")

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
		{"Small", 50, 5, 1, 5, 3, 24},
		{"Medium", 500, 100, 7, 22, 10, 135},
		{"Large", 5000, 200, 65, 110, 60, 320},
		{"Small single", 50, 10, 1, 4, 3, 80},
		{"Medium single", 500, 10, 7, 13, 10, 43},
		{"Large 5", 5000, 15, 65, 80, 60, 220},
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
				_, _, _, _, err := manager.SyncPeer(context.Background(), types.PeerSync{WireGuardPubKey: account.Peers["peer-1"].Key, Meta: nbpeer.PeerSystemMeta{Hostname: strconv.Itoa(i)}, RealIP: net.IP{1, 1, 1, 1}}, account.Id)
				assert.NoError(b, err)
				err = manager.MarkPeerConnected(context.Background(), account.Peers["peer-1"].Key, account.Id, time.Now().UTC().UnixNano(), nil)
				assert.NoError(b, err)
			}

			duration := time.Since(start)
			msPerOp := float64(duration.Nanoseconds()) / float64(b.N) / 1e6
			b.ReportMetric(msPerOp, "ms/op")

			maxExpected := bc.maxMsPerOpLocal
			if os.Getenv("CI") == "true" {
				maxExpected = bc.maxMsPerOpCICD
				testing_tools.EvaluateBenchmarkResults(b, bc.name, time.Since(start), "sync", "syncAndMark")
			}

			if msPerOp > maxExpected {
				b.Logf("Benchmark %s: too slow (%.2f ms/op, max %.2f ms/op)", bc.name, msPerOp, maxExpected)
			}
		})
	}
}

func BenchmarkLoginPeer_ExistingPeer(b *testing.B) {
	b.Setenv("NB_GET_ACCOUNT_BUFFER_INTERVAL", "0")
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
		{"Small", 50, 5, 2, 10, 3, 35},
		{"Medium", 500, 100, 5, 40, 20, 140},
		{"Large", 5000, 200, 60, 100, 120, 320},
		{"Small single", 50, 10, 2, 10, 5, 40},
		{"Medium single", 500, 10, 5, 40, 10, 60},
		{"Large 5", 5000, 15, 60, 100, 60, 180},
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
				_, _, _, _, err := manager.LoginPeer(context.Background(), types.PeerLogin{
					WireGuardPubKey: account.Peers["peer-1"].Key,
					SSHKey:          "someKey",
					Meta:            nbpeer.PeerSystemMeta{Hostname: strconv.Itoa(i)},
					UserID:          "regular_user",
					SetupKey:        "",
					ConnectionIP:    net.IP{1, 1, 1, 1},
				})
				assert.NoError(b, err)
			}

			duration := time.Since(start)
			msPerOp := float64(duration.Nanoseconds()) / float64(b.N) / 1e6
			b.ReportMetric(msPerOp, "ms/op")

			maxExpected := bc.maxMsPerOpLocal
			if os.Getenv("CI") == "true" {
				maxExpected = bc.maxMsPerOpCICD
				testing_tools.EvaluateBenchmarkResults(b, bc.name, time.Since(start), "login", "existingPeer")
			}

			if msPerOp > maxExpected {
				b.Logf("Benchmark %s: too slow (%.2f ms/op, max %.2f ms/op)", bc.name, msPerOp, maxExpected)
			}
		})
	}
}

func BenchmarkLoginPeer_NewPeer(b *testing.B) {
	b.Setenv("NB_GET_ACCOUNT_BUFFER_INTERVAL", "0")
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
		{"Small", 50, 5, 7, 20, 5, 80},
		{"Medium", 500, 100, 5, 40, 30, 140},
		{"Large", 5000, 200, 80, 120, 140, 390},
		{"Small single", 50, 10, 7, 20, 6, 80},
		{"Medium single", 500, 10, 5, 40, 15, 85},
		{"Large 5", 5000, 15, 80, 120, 80, 200},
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
				_, _, _, _, err := manager.LoginPeer(context.Background(), types.PeerLogin{
					WireGuardPubKey: "some-new-key" + strconv.Itoa(i),
					SSHKey:          "someKey",
					Meta:            nbpeer.PeerSystemMeta{Hostname: strconv.Itoa(i)},
					UserID:          "regular_user",
					SetupKey:        "",
					ConnectionIP:    net.IP{1, 1, 1, 1},
				})
				assert.NoError(b, err)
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

func TestMain(m *testing.M) {
	exitCode := m.Run()

	if exitCode == 0 && os.Getenv("CI") == "true" {
		runID := os.Getenv("GITHUB_RUN_ID")
		storeEngine := os.Getenv("NETBIRD_STORE_ENGINE")
		err := push.New("http://localhost:9091", "account_manager_benchmark").
			Collector(testing_tools.BenchmarkDuration).
			Grouping("ci_run", runID).
			Grouping("store_engine", storeEngine).
			Push()
		if err != nil {
			log.Printf("Failed to push metrics: %v", err)
		} else {
			time.Sleep(1 * time.Minute)
			_ = push.New("http://localhost:9091", "account_manager_benchmark").
				Grouping("ci_run", runID).
				Grouping("store_engine", storeEngine).
				Delete()
		}
	}

	os.Exit(exitCode)
}

func Test_GetCreateAccountByPrivateDomain(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	ctx := context.Background()
	initiatorId := "test-user"
	domain := "example.com"

	account, created, err := manager.GetOrCreateAccountByPrivateDomain(ctx, initiatorId, domain)
	assert.NoError(t, err)

	assert.True(t, created)
	assert.False(t, account.IsDomainPrimaryAccount)
	assert.Equal(t, domain, account.Domain)
	assert.Equal(t, types.PrivateCategory, account.DomainCategory)
	assert.Equal(t, initiatorId, account.CreatedBy)
	assert.Equal(t, 1, len(account.Groups))
	assert.Equal(t, 0, len(account.Users))
	assert.Equal(t, 0, len(account.SetupKeys))

	// should return a new account because the previous one is not primary
	account2, created2, err := manager.GetOrCreateAccountByPrivateDomain(ctx, initiatorId, domain)
	assert.NoError(t, err)

	assert.True(t, created2)
	assert.False(t, account2.IsDomainPrimaryAccount)
	assert.Equal(t, domain, account2.Domain)
	assert.Equal(t, types.PrivateCategory, account2.DomainCategory)
	assert.Equal(t, initiatorId, account2.CreatedBy)
	assert.Equal(t, 1, len(account2.Groups))
	assert.Equal(t, 0, len(account2.Users))
	assert.Equal(t, 0, len(account2.SetupKeys))

	err = manager.UpdateToPrimaryAccount(ctx, account.Id)
	assert.NoError(t, err)
	account, err = manager.Store.GetAccount(ctx, account.Id)
	assert.NoError(t, err)
	assert.True(t, account.IsDomainPrimaryAccount)

	err = manager.UpdateToPrimaryAccount(ctx, account2.Id)
	assert.Error(t, err, "should not be able to update a second account to primary")
}

func Test_UpdateToPrimaryAccount(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	ctx := context.Background()
	initiatorId := "test-user"
	domain := "example.com"

	account, created, err := manager.GetOrCreateAccountByPrivateDomain(ctx, initiatorId, domain)
	assert.NoError(t, err)
	assert.True(t, created)
	assert.False(t, account.IsDomainPrimaryAccount)
	assert.Equal(t, domain, account.Domain)

	err = manager.UpdateToPrimaryAccount(ctx, account.Id)
	assert.NoError(t, err)
	account, err = manager.Store.GetAccount(ctx, account.Id)
	assert.NoError(t, err)
	assert.True(t, account.IsDomainPrimaryAccount)

	account2, created2, err := manager.GetOrCreateAccountByPrivateDomain(ctx, initiatorId, domain)
	assert.NoError(t, err)
	assert.False(t, created2)
	assert.True(t, account.IsDomainPrimaryAccount)
	assert.Equal(t, account.Id, account2.Id)
}

func TestDefaultAccountManager_FillMissingEmailAndName(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	ctx := context.Background()
	account, err := manager.GetOrCreateAccountByUser(ctx, auth.UserAuth{UserId: "owner"})
	require.NoError(t, err)
	require.NoError(t, manager.Store.SaveUsers(ctx, []*types.User{
		{Id: "named", AccountID: account.Id, Role: types.UserRoleUser, Name: "Stored"},
		{Id: "unlinked", AccountID: account.Id, Role: types.UserRoleUser},
		{Id: "unknown", AccountID: account.Id, Role: types.UserRoleUser},
	}))

	manager.idpManager = &idp.MockIDP{
		GetAllAccountsFunc: func(context.Context) (map[string][]*idp.UserData, error) {
			return map[string][]*idp.UserData{
				account.Id: {
					{ID: "owner", Email: "owner@example.com", Name: "Owner"},
					{ID: "named", Email: "named@example.com", Name: "IdP"},
				},
				// Users the IdP holds no account ID for are matched to their account through the store.
				idp.UnsetAccountID: {{ID: "unlinked", Email: "unlinked@example.com", Name: "Unlinked"}},
			}, nil
		},
	}

	t.Setenv(envDisableIdPUserBackfill, "true")
	require.NoError(t, manager.fillMissingEmailAndName(ctx))
	owner, err := manager.Store.GetUserByUserID(ctx, store.LockingStrengthNone, "owner")
	require.NoError(t, err)
	assert.Empty(t, owner.Email, "the backfill must not run when disabled")

	// An invalid value is logged and leaves the backfill on.
	logs := new(logtest.Hook)
	hooks := log.StandardLogger().ReplaceHooks(log.LevelHooks{log.WarnLevel: {logs}})
	t.Cleanup(func() { log.StandardLogger().ReplaceHooks(hooks) })
	t.Setenv(envDisableIdPUserBackfill, "not-a-bool")
	require.NoError(t, manager.fillMissingEmailAndName(ctx))
	assert.True(t, slices.ContainsFunc(logs.AllEntries(), func(e *log.Entry) bool {
		return strings.Contains(e.Message, envDisableIdPUserBackfill)
	}), "an invalid %s value must be logged", envDisableIdPUserBackfill)

	tests := []struct{ id, email, name string }{
		{"owner", "owner@example.com", "Owner"},
		{"named", "named@example.com", "Stored"}, // a stored name is kept
		{"unlinked", "unlinked@example.com", "Unlinked"},
		{"unknown", "", ""}, // not in the IdP
	}
	for _, tt := range tests {
		user, err := manager.Store.GetUserByUserID(ctx, store.LockingStrengthNone, tt.id)
		require.NoError(t, err)
		assert.Equal(t, tt.email, user.Email, "email of user %s", tt.id)
		assert.Equal(t, tt.name, user.Name, "name of user %s", tt.id)
	}
}

func TestDefaultAccountManager_FillMissingEmailAndNameContinuesAfterFailure(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	ctx := context.Background()
	account, err := manager.GetOrCreateAccountByUser(ctx, auth.UserAuth{UserId: "owner"})
	require.NoError(t, err)
	require.NoError(t, manager.Store.SaveUsers(ctx, []*types.User{
		{Id: "failing", AccountID: account.Id, Role: types.UserRoleUser},
	}))
	manager.Store = &failingFillStore{Store: manager.Store, userID: "failing"}

	// The failing user comes first, so the owner is only filled if the loop carries on.
	manager.idpManager = &idp.MockIDP{
		GetAllAccountsFunc: func(context.Context) (map[string][]*idp.UserData, error) {
			return map[string][]*idp.UserData{
				account.Id: {
					{ID: "failing", Email: "failing@example.com", Name: "Failing"},
					{ID: "owner", Email: "owner@example.com", Name: "Owner"},
				},
			}, nil
		},
	}
	err = manager.fillMissingEmailAndName(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "fill user failing", "the failed user must be reported")

	owner, err := manager.Store.GetUserByUserID(ctx, store.LockingStrengthNone, "owner")
	require.NoError(t, err)
	assert.Equal(t, "owner@example.com", owner.Email, "users after a failed one must still be filled")
}

func TestDefaultAccountManager_AccountIDWrittenToIdPOnFirstLogin(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	var writes []string
	failWrites := false
	manager.idpManager = &idp.MockIDP{
		UpdateUserAppMetadataFunc: func(_ context.Context, userID string, appMetadata idp.AppMetadata) error {
			if failWrites {
				return errors.New("idp unavailable")
			}
			writes = append(writes, userID+"/"+appMetadata.WTAccountID)
			return nil
		},
	}

	ctx := context.Background()
	// A token without the account ID claim, as issued before the IdP metadata has it.
	login := func(userID string) auth.UserAuth {
		return auth.UserAuth{UserId: userID, Domain: "company.com", DomainCategory: types.PrivateCategory}
	}

	accountID, _, err := manager.GetAccountIDFromUserAuth(ctx, login("owner"))
	require.NoError(t, err)
	assert.Equal(t, []string{"owner/" + accountID}, writes, "the first login of a new user must write the account ID")

	// Once the dashboard login is recorded, tokens still without the claim don't write again.
	_, err = manager.GetUserFromUserAuth(ctx, auth.UserAuth{UserId: "owner", AccountId: accountID, LastLogin: time.Now().UTC()})
	require.NoError(t, err)
	_, _, err = manager.GetAccountIDFromUserAuth(ctx, login("owner"))
	require.NoError(t, err)
	assert.Len(t, writes, 1, "a user who logged in before must not be written again")

	// A user provisioned before their first login, as by an integration sync, is written on it.
	require.NoError(t, manager.Store.SaveUsers(ctx, []*types.User{
		{Id: "synced", AccountID: accountID, Role: types.UserRoleUser},
		{Id: "invited", AccountID: accountID, Role: types.UserRoleUser},
	}))
	_, _, err = manager.GetAccountIDFromUserAuth(ctx, login("synced"))
	require.NoError(t, err)
	assert.Equal(t, []string{"owner/" + accountID, "synced/" + accountID}, writes, "a provisioned user must be written on their first login")

	// A token that already carries the account ID needs no write.
	invited := login("invited")
	invited.AccountId = accountID
	_, _, err = manager.GetAccountIDFromUserAuth(ctx, invited)
	require.NoError(t, err)
	assert.Len(t, writes, 2, "a token with the account ID must not cause a write")

	// A failed write fails the request before the login is recorded, so the next one retries.
	// It also leaves the invite pending, so the retry is the one that redeems it.
	require.NoError(t, manager.Store.SaveUsers(ctx, []*types.User{{Id: "retry", AccountID: accountID, Role: types.UserRoleUser, InvitePending: true}}))
	invitePending := func() bool {
		user, err := manager.Store.GetUserByUserID(ctx, store.LockingStrengthNone, "retry")
		require.NoError(t, err)
		return user.InvitePending
	}
	failWrites = true
	_, _, err = manager.GetAccountIDFromUserAuth(ctx, login("retry"))
	require.Error(t, err, "a failed write must fail the request")
	assert.True(t, invitePending(), "a failed request must not redeem the invite")
	failWrites = false
	_, _, err = manager.GetAccountIDFromUserAuth(ctx, login("retry"))
	require.NoError(t, err)
	assert.Equal(t, "retry/"+accountID, writes[len(writes)-1], "the next request must retry the write")
	assert.False(t, invitePending(), "the successful retry must redeem the invite")
}

func TestDefaultAccountManager_FillMissingEmailAndNameSkipsIdPWithoutGaps(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	ctx := context.Background()
	_, err := manager.GetOrCreateAccountByUser(ctx, auth.UserAuth{UserId: "owner", Email: "owner@example.com", Name: "Owner"})
	require.NoError(t, err)

	exports := 0
	manager.idpManager = &idp.MockIDP{
		GetAllAccountsFunc: func(context.Context) (map[string][]*idp.UserData, error) {
			exports++
			return map[string][]*idp.UserData{}, nil
		},
	}

	require.NoError(t, manager.fillMissingEmailAndName(ctx))
	assert.Zero(t, exports, "the IdP must not be asked when every user has an email and a name")
}

// failingFillStore fails FillUserEmailAndName for one user and passes everything else through.
type failingFillStore struct {
	store.Store
	userID string
}

func (s *failingFillStore) FillUserEmailAndName(ctx context.Context, accountID, userID, email, name string) error {
	if userID == s.userID {
		return errors.New("update failed")
	}
	return s.Store.FillUserEmailAndName(ctx, accountID, userID, email, name)
}

func TestDefaultAccountManager_LoginFillsEmailAndNameFromIdP(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	var lookups []string
	manager.idpManager = &idp.MockIDP{
		GetUserDataByIDFunc: func(_ context.Context, userID string, _ idp.AppMetadata) (*idp.UserData, error) {
			lookups = append(lookups, userID)
			if userID == "idp-down" {
				return nil, errors.New("idp unavailable")
			}
			return &idp.UserData{ID: userID, Email: userID + "@idp.example", Name: "IdP " + userID}, nil
		},
	}

	ctx := context.Background()
	public := func(userAuth auth.UserAuth) auth.UserAuth {
		userAuth.Domain, userAuth.DomainCategory = "gmail.com", types.PublicCategory
		return userAuth
	}
	private := func(userAuth auth.UserAuth) auth.UserAuth {
		userAuth.Domain, userAuth.DomainCategory = "company.com", types.PrivateCategory
		return userAuth
	}

	tests := []struct {
		userAuth    auth.UserAuth
		email, name string
	}{
		{public(auth.UserAuth{UserId: "public-user"}), "public-user@idp.example", "IdP public-user"},
		{private(auth.UserAuth{UserId: "private-user"}), "private-user@idp.example", "IdP private-user"},
		{private(auth.UserAuth{UserId: "domain-user", Name: "Token"}), "domain-user@idp.example", "Token"},
		{public(auth.UserAuth{UserId: "token-user", Email: "token@example.com", Name: "Token"}), "token@example.com", "Token"},
		{public(auth.UserAuth{UserId: "idp-down"}), "", ""},
	}
	for _, tt := range tests {
		_, err := manager.getAccountIDWithAuthorizationClaims(ctx, tt.userAuth)
		require.NoError(t, err, "login of user %s", tt.userAuth.UserId)

		user, err := manager.Store.GetUserByUserID(ctx, store.LockingStrengthNone, tt.userAuth.UserId)
		require.NoError(t, err)
		assert.Equal(t, tt.email, user.Email, "email of user %s", tt.userAuth.UserId)
		assert.Equal(t, tt.name, user.Name, "name of user %s", tt.userAuth.UserId)
	}

	assert.Equal(t, []string{"public-user", "private-user", "domain-user", "idp-down"}, lookups,
		"only new users whose token lacks email or name must be looked up")

	_, err := manager.getAccountIDWithAuthorizationClaims(ctx, public(auth.UserAuth{UserId: "public-user"}))
	require.NoError(t, err)
	assert.Len(t, lookups, 4, "a returning user must not be looked up")
}

func TestPropagateUserGroupMemberships(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	ctx := context.Background()
	initiatorId := "test-user"
	domain := "example.com"

	account, err := manager.GetOrCreateAccountByUser(ctx, auth.UserAuth{UserId: initiatorId, Domain: domain})
	require.NoError(t, err)

	peer1 := &nbpeer.Peer{
		ID:        "peer1",
		AccountID: account.Id,
		Key:       "key1",
		UserID:    initiatorId,
		IP:        netip.AddrFrom4([4]byte{1, 1, 1, 1}),
		IPv6:      netip.MustParseAddr("fd00::1"),
		DNSLabel:  "peer1.domain.test",
	}
	err = manager.Store.AddPeerToAccount(ctx, peer1)
	require.NoError(t, err)

	peer2 := &nbpeer.Peer{
		ID:        "peer2",
		AccountID: account.Id,
		Key:       "key2",
		UserID:    initiatorId,
		IP:        netip.AddrFrom4([4]byte{2, 2, 2, 2}),
		IPv6:      netip.MustParseAddr("fd00::2"),
		DNSLabel:  "peer2.domain.test",
	}
	err = manager.Store.AddPeerToAccount(ctx, peer2)
	require.NoError(t, err)

	t.Run("should skip propagation when the user has no groups", func(t *testing.T) {
		groupsUpdated, groupChangesAffectPeers, err := manager.propagateUserGroupMemberships(ctx, manager.Store, account.Id)
		require.NoError(t, err)
		assert.False(t, groupsUpdated)
		assert.False(t, groupChangesAffectPeers)
	})

	t.Run("should update membership but no account peers update for unused groups", func(t *testing.T) {
		group1 := &types.Group{ID: "group1", Name: "Group 1", AccountID: account.Id}
		require.NoError(t, manager.Store.CreateGroup(ctx, group1))

		user, err := manager.Store.GetUserByUserID(ctx, store.LockingStrengthNone, initiatorId)
		require.NoError(t, err)

		user.AutoGroups = append(user.AutoGroups, group1.ID)
		require.NoError(t, manager.Store.SaveUser(ctx, user))

		groupsUpdated, groupChangesAffectPeers, err := manager.propagateUserGroupMemberships(ctx, manager.Store, account.Id)
		require.NoError(t, err)
		assert.True(t, groupsUpdated)
		assert.False(t, groupChangesAffectPeers)

		group, err := manager.Store.GetGroupByID(ctx, store.LockingStrengthNone, account.Id, group1.ID)
		require.NoError(t, err)
		assert.Len(t, group.Peers, 2)
		assert.Contains(t, group.Peers, "peer1")
		assert.Contains(t, group.Peers, "peer2")
	})

	t.Run("should update membership and account peers for used groups", func(t *testing.T) {
		group2 := &types.Group{ID: "group2", Name: "Group 2", AccountID: account.Id}
		require.NoError(t, manager.Store.CreateGroup(ctx, group2))

		user, err := manager.Store.GetUserByUserID(ctx, store.LockingStrengthNone, initiatorId)
		require.NoError(t, err)

		user.AutoGroups = append(user.AutoGroups, group2.ID)
		require.NoError(t, manager.Store.SaveUser(ctx, user))

		_, err = manager.SavePolicy(context.Background(), account.Id, initiatorId, &types.Policy{
			Name:      "Group1 Policy",
			AccountID: account.Id,
			Enabled:   true,
			Rules: []*types.PolicyRule{
				{
					Enabled:       true,
					Sources:       []string{"group1"},
					Destinations:  []string{"group2"},
					Bidirectional: true,
					Action:        types.PolicyTrafficActionAccept,
				},
			},
		}, true)
		require.NoError(t, err)

		groupsUpdated, groupChangesAffectPeers, err := manager.propagateUserGroupMemberships(ctx, manager.Store, account.Id)
		require.NoError(t, err)
		assert.True(t, groupsUpdated)
		assert.True(t, groupChangesAffectPeers)

		groups, err := manager.Store.GetGroupsByIDs(ctx, store.LockingStrengthNone, account.Id, []string{"group1", "group2"})
		require.NoError(t, err)
		for _, group := range groups {
			assert.Len(t, group.Peers, 2)
			assert.Contains(t, group.Peers, "peer1")
			assert.Contains(t, group.Peers, "peer2")
		}
	})

	t.Run("should not update membership or account peers when no changes", func(t *testing.T) {
		groupsUpdated, groupChangesAffectPeers, err := manager.propagateUserGroupMemberships(ctx, manager.Store, account.Id)
		require.NoError(t, err)
		assert.False(t, groupsUpdated)
		assert.False(t, groupChangesAffectPeers)
	})

	t.Run("should not remove peers when groups are removed from user", func(t *testing.T) {
		user, err := manager.Store.GetUserByUserID(ctx, store.LockingStrengthNone, initiatorId)
		require.NoError(t, err)

		user.AutoGroups = []string{"group1"}
		require.NoError(t, manager.Store.SaveUser(ctx, user))

		groupsUpdated, groupChangesAffectPeers, err := manager.propagateUserGroupMemberships(ctx, manager.Store, account.Id)
		require.NoError(t, err)
		assert.False(t, groupsUpdated)
		assert.False(t, groupChangesAffectPeers)

		groups, err := manager.Store.GetGroupsByIDs(ctx, store.LockingStrengthNone, account.Id, []string{"group1", "group2"})
		require.NoError(t, err)
		for _, group := range groups {
			assert.Len(t, group.Peers, 2)
			assert.Contains(t, group.Peers, "peer1")
			assert.Contains(t, group.Peers, "peer2")
		}
	})
}

func TestDefaultAccountManager_GetAccountOnboarding(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	account, err := manager.GetOrCreateAccountByUser(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err)

	t.Run("should return account onboarding when onboarding exist", func(t *testing.T) {
		onboarding, err := manager.GetAccountOnboarding(context.Background(), account.Id, userID)
		require.NoError(t, err)
		require.NotNil(t, onboarding)
		assert.Equal(t, account.Id, onboarding.AccountID)
		assert.Equal(t, true, onboarding.OnboardingFlowPending)
		assert.Equal(t, true, onboarding.SignupFormPending)
		if onboarding.UpdatedAt.IsZero() {
			t.Errorf("Onboarding was not retrieved from the store")
		}
	})

	t.Run("should return account onboarding when onboard don't exist", func(t *testing.T) {
		account.Id = "with-zero-onboarding"
		account.Onboarding = types.AccountOnboarding{}
		err = manager.Store.SaveAccount(context.Background(), account)
		require.NoError(t, err)
		onboarding, err := manager.GetAccountOnboarding(context.Background(), account.Id, userID)
		require.NoError(t, err)
		require.NotNil(t, onboarding)
		_, err = manager.Store.GetAccountOnboarding(context.Background(), account.Id)
		require.Error(t, err, "should return error when onboarding is not set")
	})
}

func TestDefaultAccountManager_UpdateAccountOnboarding(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	account, err := manager.GetOrCreateAccountByUser(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err)

	onboarding := &types.AccountOnboarding{
		OnboardingFlowPending: true,
		SignupFormPending:     true,
	}

	t.Run("update onboarding with no change", func(t *testing.T) {
		updated, err := manager.UpdateAccountOnboarding(context.Background(), account.Id, userID, onboarding)
		require.NoError(t, err)
		assert.Equal(t, onboarding.OnboardingFlowPending, updated.OnboardingFlowPending)
		assert.Equal(t, onboarding.SignupFormPending, updated.SignupFormPending)
		if updated.UpdatedAt.IsZero() {
			t.Errorf("Onboarding was updated in the store")
		}
	})

	onboarding.OnboardingFlowPending = false
	onboarding.SignupFormPending = false

	t.Run("update onboarding", func(t *testing.T) {
		updated, err := manager.UpdateAccountOnboarding(context.Background(), account.Id, userID, onboarding)
		require.NoError(t, err)
		require.NotNil(t, updated)
		assert.Equal(t, onboarding.OnboardingFlowPending, updated.OnboardingFlowPending)
		assert.Equal(t, onboarding.SignupFormPending, updated.SignupFormPending)
	})

	t.Run("update onboarding with no onboarding", func(t *testing.T) {
		_, err = manager.UpdateAccountOnboarding(context.Background(), account.Id, userID, nil)
		require.NoError(t, err)
	})
}

func TestDefaultAccountManager_UpdatePeerIP(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")

	key1, err := wgtypes.GenerateKey()
	require.NoError(t, err, "unable to generate WireGuard key")
	key2, err := wgtypes.GenerateKey()
	require.NoError(t, err, "unable to generate WireGuard key")

	peer1, _, _, _, err := manager.AddPeer(context.Background(), "", "", userID, &nbpeer.Peer{
		Key:  key1.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "test-peer-1"},
	}, false)
	require.NoError(t, err, "unable to add peer1")

	peer2, _, _, _, err := manager.AddPeer(context.Background(), "", "", userID, &nbpeer.Peer{
		Key:  key2.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "test-peer-2"},
	}, false)
	require.NoError(t, err, "unable to add peer2")

	t.Run("update peer IP successfully", func(t *testing.T) {
		account, err := manager.Store.GetAccount(context.Background(), accountID)
		require.NoError(t, err, "unable to get account")

		newIP, err := types.AllocatePeerIP(netip.MustParsePrefix(account.Network.Net.String()), []netip.Addr{peer1.IP, peer2.IP})
		require.NoError(t, err, "unable to allocate new IP")

		err = manager.UpdatePeerIP(context.Background(), accountID, userID, peer1.ID, newIP)
		require.NoError(t, err, "unable to update peer IP")

		updatedPeer, err := manager.GetPeer(context.Background(), accountID, peer1.ID, userID)
		require.NoError(t, err, "unable to get updated peer")
		assert.Equal(t, newIP.String(), updatedPeer.IP.String(), "peer IP should be updated")
	})

	t.Run("update peer IP with same IP should be no-op", func(t *testing.T) {
		currentAddr := netip.MustParseAddr(peer1.IP.String())
		err := manager.UpdatePeerIP(context.Background(), accountID, userID, peer1.ID, currentAddr)
		require.NoError(t, err, "updating with same IP should not error")
	})

	t.Run("update peer IP with collision should fail", func(t *testing.T) {
		peer2Addr := netip.MustParseAddr(peer2.IP.String())
		err := manager.UpdatePeerIP(context.Background(), accountID, userID, peer1.ID, peer2Addr)
		require.Error(t, err, "should fail when IP is already assigned")
		assert.Contains(t, err.Error(), "already assigned", "error should mention IP collision")
	})

	t.Run("update peer IP outside network range should fail", func(t *testing.T) {
		invalidAddr := netip.MustParseAddr("192.168.1.100")
		err := manager.UpdatePeerIP(context.Background(), accountID, userID, peer1.ID, invalidAddr)
		require.Error(t, err, "should fail when IP is outside network range")
		assert.Contains(t, err.Error(), "not within the account network range", "error should mention network range")
	})

	t.Run("update peer IP to reserved address should fail", func(t *testing.T) {
		account, err := manager.Store.GetAccount(context.Background(), accountID)
		require.NoError(t, err, "unable to get account")

		network := account.Network.Net
		broadcast := make(net.IP, len(network.IP.To4()))
		for i := range broadcast {
			broadcast[i] = network.IP.To4()[i] | ^network.Mask[i]
		}
		broadcastIP, ok := netip.AddrFromSlice(broadcast)
		require.True(t, ok, "unable to parse broadcast IP")
		networkIP, ok := netip.AddrFromSlice(network.IP.To4())
		require.True(t, ok, "unable to parse network IP")

		for _, reserved := range []netip.Addr{networkIP, broadcastIP.Prev(), broadcastIP} {
			err = manager.UpdatePeerIP(context.Background(), accountID, userID, peer1.ID, reserved)
			require.Error(t, err, "should fail for reserved IP %s", reserved)
			assert.Contains(t, err.Error(), "is reserved", "error should mention reserved IP")
		}
	})

	t.Run("update peer IP with invalid peer ID should fail", func(t *testing.T) {
		newAddr := netip.MustParseAddr("100.64.0.101")
		err := manager.UpdatePeerIP(context.Background(), accountID, userID, "invalid-peer-id", newAddr)
		require.Error(t, err, "should fail with invalid peer ID")
	})
}

func TestDefaultAccountManager_UpdatePeerIP_ReloadsTargetingServices(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	ctx := context.Background()
	accountID, err := manager.GetAccountIDByUserID(ctx, auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err, "unable to generate WireGuard key")
	peer, _, _, _, err := manager.AddPeer(ctx, "", "", userID, &nbpeer.Peer{
		Key:  key.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "proxied-peer"},
	}, false)
	require.NoError(t, err, "unable to add peer")

	account, err := manager.Store.GetAccount(ctx, accountID)
	require.NoError(t, err, "unable to get account")
	network := netip.MustParsePrefix(account.Network.Net.String())

	t.Run("targeted peer reloads services", func(t *testing.T) {
		serviceManager := service.NewMockManager(gomock.NewController(t))
		manager.SetServiceManager(serviceManager)
		serviceManager.EXPECT().GetServiceIDByTargetID(gomock.Any(), accountID, peer.ID).Return("svc-1", nil)
		serviceManager.EXPECT().ReloadAllServicesForAccount(gomock.Any(), accountID).Return(nil)

		current, err := manager.Store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peer.ID)
		require.NoError(t, err)
		newIP, err := types.AllocatePeerIP(network, []netip.Addr{current.IP})
		require.NoError(t, err)
		require.NoError(t, manager.UpdatePeerIP(ctx, accountID, userID, peer.ID, newIP))
	})

	t.Run("untargeted peer skips reload", func(t *testing.T) {
		serviceManager := service.NewMockManager(gomock.NewController(t))
		manager.SetServiceManager(serviceManager)
		serviceManager.EXPECT().GetServiceIDByTargetID(gomock.Any(), accountID, peer.ID).Return("", nil)

		current, err := manager.Store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peer.ID)
		require.NoError(t, err)
		newIP, err := types.AllocatePeerIP(network, []netip.Addr{current.IP})
		require.NoError(t, err)
		require.NoError(t, manager.UpdatePeerIP(ctx, accountID, userID, peer.ID, newIP))
	})

	t.Run("lookup failure reloads services", func(t *testing.T) {
		serviceManager := service.NewMockManager(gomock.NewController(t))
		manager.SetServiceManager(serviceManager)
		serviceManager.EXPECT().GetServiceIDByTargetID(gomock.Any(), accountID, peer.ID).Return("", errors.New("store unavailable"))
		serviceManager.EXPECT().ReloadAllServicesForAccount(gomock.Any(), accountID).Return(nil)

		current, err := manager.Store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peer.ID)
		require.NoError(t, err)
		newIP, err := types.AllocatePeerIP(network, []netip.Addr{current.IP})
		require.NoError(t, err)
		require.NoError(t, manager.UpdatePeerIP(ctx, accountID, userID, peer.ID, newIP))
	})

	t.Run("request cancellation does not abort the reload", func(t *testing.T) {
		serviceManager := service.NewMockManager(gomock.NewController(t))
		manager.SetServiceManager(serviceManager)
		reqCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		var reloadErr error
		serviceManager.EXPECT().GetServiceIDByTargetID(gomock.Any(), accountID, peer.ID).Return("svc-1", nil)
		serviceManager.EXPECT().ReloadAllServicesForAccount(gomock.Any(), accountID).DoAndReturn(func(reloadCtx context.Context, _ string) error {
			cancel()
			reloadErr = reloadCtx.Err()
			return nil
		})

		current, err := manager.Store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peer.ID)
		require.NoError(t, err)
		newIP, err := types.AllocatePeerIP(network, []netip.Addr{current.IP})
		require.NoError(t, err)
		_ = manager.UpdatePeerIP(reqCtx, accountID, userID, peer.ID, newIP)
		require.NoError(t, reloadErr, "reload must not inherit the request cancellation")
	})

	t.Run("network map notification failure still reloads services", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		serviceManager := service.NewMockManager(ctrl)
		manager.SetServiceManager(serviceManager)
		serviceManager.EXPECT().GetServiceIDByTargetID(gomock.Any(), accountID, peer.ID).Return("svc-1", nil)
		serviceManager.EXPECT().ReloadAllServicesForAccount(gomock.Any(), accountID).Return(nil)

		originalController := manager.networkMapController
		t.Cleanup(func() { manager.networkMapController = originalController })
		networkMapController := network_map.NewMockController(ctrl)
		networkMapController.EXPECT().GetDNSDomain(gomock.Any()).Return("netbird.cloud").AnyTimes()
		networkMapController.EXPECT().OnPeersUpdated(gomock.Any(), accountID, []string{peer.ID}, gomock.Any()).Return(errors.New("notify failed"))
		manager.networkMapController = networkMapController

		current, err := manager.Store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peer.ID)
		require.NoError(t, err)
		newIP, err := types.AllocatePeerIP(network, []netip.Addr{current.IP})
		require.NoError(t, err)
		require.Error(t, manager.UpdatePeerIP(ctx, accountID, userID, peer.ID, newIP))
	})
}

func TestAddNewUserToDomainAccountWithApproval(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	// Create a domain-based account with user approval enabled
	existingAccountID := "existing-account"
	account := newAccountWithId(context.Background(), existingAccountID, "owner-user", "example.com", "", "", false)
	account.Settings.Extra = &types.ExtraSettings{
		UserApprovalRequired: true,
	}
	err := manager.Store.SaveAccount(context.Background(), account)
	require.NoError(t, err)

	// Set the account as domain primary account
	account.IsDomainPrimaryAccount = true
	account.DomainCategory = types.PrivateCategory
	err = manager.Store.SaveAccount(context.Background(), account)
	require.NoError(t, err)

	// Test adding new user to existing account with approval required
	newUserID := "new-user-id"
	userAuth := auth.UserAuth{
		UserId:         newUserID,
		Domain:         "example.com",
		DomainCategory: types.PrivateCategory,
	}

	acc, err := manager.Store.GetAccount(context.Background(), existingAccountID)
	require.NoError(t, err)
	require.True(t, acc.IsDomainPrimaryAccount, "Account should be primary for the domain")
	require.Equal(t, "example.com", acc.Domain, "Account domain should match")

	returnedAccountID, err := manager.getAccountIDWithAuthorizationClaims(context.Background(), userAuth)
	require.NoError(t, err)
	require.Equal(t, existingAccountID, returnedAccountID)

	// Verify user was created with pending approval
	user, err := manager.Store.GetUserByUserID(context.Background(), store.LockingStrengthNone, newUserID)
	require.NoError(t, err)
	assert.True(t, user.Blocked, "User should be blocked when approval is required")
	assert.True(t, user.PendingApproval, "User should be pending approval")
	assert.Equal(t, existingAccountID, user.AccountID)
}

func TestAddNewUserToDomainAccountWithoutApproval(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	// Create a domain-based account without user approval
	ownerUserAuth := auth.UserAuth{
		UserId:         "owner-user",
		Domain:         "example.com",
		DomainCategory: types.PrivateCategory,
	}
	existingAccountID, err := manager.getAccountIDWithAuthorizationClaims(context.Background(), ownerUserAuth)
	require.NoError(t, err)

	// Modify the account to disable user approval
	account, err := manager.Store.GetAccount(context.Background(), existingAccountID)
	require.NoError(t, err)
	account.Settings.Extra = &types.ExtraSettings{
		UserApprovalRequired: false,
	}
	err = manager.Store.SaveAccount(context.Background(), account)
	require.NoError(t, err)

	// Test adding new user to existing account without approval required
	newUserID := "new-user-id"
	userAuth := auth.UserAuth{
		UserId:         newUserID,
		Domain:         "example.com",
		DomainCategory: types.PrivateCategory,
	}

	returnedAccountID, err := manager.getAccountIDWithAuthorizationClaims(context.Background(), userAuth)
	require.NoError(t, err)
	require.Equal(t, existingAccountID, returnedAccountID)

	// Verify user was created without pending approval
	user, err := manager.Store.GetUserByUserID(context.Background(), store.LockingStrengthNone, newUserID)
	require.NoError(t, err)
	assert.False(t, user.Blocked, "User should not be blocked when approval is not required")
	assert.False(t, user.PendingApproval, "User should not be pending approval")
	assert.Equal(t, existingAccountID, user.AccountID)
}

// TestDefaultAccountManager_UpdateAccountSettings_NetworkRangeChange verifies that
// changing NetworkRange via UpdateAccountSettings does not deadlock.
// The deadlock occurs because ReloadAllServicesForAccount is called inside a DB
// transaction but uses the main store connection, which blocks on the transaction lock.
func TestDefaultAccountManager_UpdateAccountSettings_NetworkRangeChange(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err)

	ctx := context.Background()

	// Use a channel to detect if the call completes or hangs
	done := make(chan error, 1)
	go func() {
		_, err := manager.UpdateAccountSettings(ctx, accountID, userID, &types.Settings{
			PeerLoginExpiration:        time.Hour,
			PeerLoginExpirationEnabled: true,
			NetworkRange:               netip.MustParsePrefix("10.100.0.0/16"),
			Extra:                      &types.ExtraSettings{},
		})
		done <- err
	}()

	select {
	case err := <-done:
		require.NoError(t, err, "UpdateAccountSettings should complete without error")
	case <-time.After(10 * time.Second):
		t.Fatal("UpdateAccountSettings deadlocked when changing NetworkRange")
	}
}

func TestDefaultAccountManager_UpdateAccountSettings_NetworkRangeChangeReloadsDetached(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: userID})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serviceManager := service.NewMockManager(gomock.NewController(t))
	manager.SetServiceManager(serviceManager)
	var reloadErr error
	serviceManager.EXPECT().ReloadAllServicesForAccount(gomock.Any(), accountID).DoAndReturn(func(reloadCtx context.Context, _ string) error {
		cancel()
		reloadErr = reloadCtx.Err()
		return nil
	})

	_, _ = manager.UpdateAccountSettings(ctx, accountID, userID, &types.Settings{
		PeerLoginExpiration:        time.Hour,
		PeerLoginExpirationEnabled: true,
		NetworkRange:               netip.MustParsePrefix("10.100.0.0/16"),
		Extra:                      &types.ExtraSettings{},
	})
	require.NoError(t, reloadErr, "reload must not inherit the request cancellation")
}

// TestDefaultAccountManager_UpdateAccountSettings_NetworkRangePreserved guards against
// peer IP reallocation when a settings update carries the network range that is already
// in use. Legacy accounts have Settings.NetworkRange unset in the DB while network.Net
// holds the actual allocated overlay; the dashboard backfills the GET response from
// network.Net and echoes the value back on PUT, so the diff must be against the
// effective range to avoid renumbering every peer on an unrelated settings change.
func TestDefaultAccountManager_UpdateAccountSettings_NetworkRangePreserved(t *testing.T) {
	manager, _, account, peer1, peer2, peer3 := setupNetworkMapTest(t)
	ctx := context.Background()

	settings, err := manager.Store.GetAccountSettings(ctx, store.LockingStrengthNone, account.Id)
	require.NoError(t, err)
	require.False(t, settings.NetworkRange.IsValid(), "precondition: new accounts leave Settings.NetworkRange unset")

	network, err := manager.Store.GetAccountNetwork(ctx, store.LockingStrengthNone, account.Id)
	require.NoError(t, err)
	require.NotNil(t, network.Net.IP, "precondition: network.Net should be allocated")
	addr, ok := netip.AddrFromSlice(network.Net.IP)
	require.True(t, ok)
	ones, _ := network.Net.Mask.Size()
	effective := netip.PrefixFrom(addr.Unmap(), ones)
	require.True(t, effective.IsValid())

	before := map[string]netip.Addr{peer1.ID: peer1.IP, peer2.ID: peer2.IP, peer3.ID: peer3.IP}

	// Round-trip the effective range as if the dashboard echoed back the GET-backfilled value.
	_, err = manager.UpdateAccountSettings(ctx, account.Id, userID, &types.Settings{
		PeerLoginExpirationEnabled: true,
		PeerLoginExpiration:        types.DefaultPeerLoginExpiration,
		NetworkRange:               effective,
		Extra:                      &types.ExtraSettings{},
	})
	require.NoError(t, err)

	peers, err := manager.Store.GetAccountPeers(ctx, store.LockingStrengthNone, account.Id, "", "", "")
	require.NoError(t, err)
	require.Len(t, peers, len(before))
	for _, p := range peers {
		assert.Equal(t, before[p.ID], p.IP, "peer %s IP should not change when range matches effective", p.ID)
	}

	// Carrying the same range with host bits set must also be a no-op once canonicalized.
	hostBitsForm := netip.PrefixFrom(peer1.IP, ones)
	require.NotEqual(t, effective, hostBitsForm, "precondition: host-bit form should differ before masking")
	_, err = manager.UpdateAccountSettings(ctx, account.Id, userID, &types.Settings{
		PeerLoginExpirationEnabled: true,
		PeerLoginExpiration:        types.DefaultPeerLoginExpiration,
		NetworkRange:               hostBitsForm,
		Extra:                      &types.ExtraSettings{},
	})
	require.NoError(t, err)

	peers, err = manager.Store.GetAccountPeers(ctx, store.LockingStrengthNone, account.Id, "", "", "")
	require.NoError(t, err)
	for _, p := range peers {
		assert.Equal(t, before[p.ID], p.IP, "peer %s IP should not change for host-bit-set equivalent range", p.ID)
	}

	// Omitting NetworkRange (invalid prefix) must also be a no-op.
	_, err = manager.UpdateAccountSettings(ctx, account.Id, userID, &types.Settings{
		PeerLoginExpirationEnabled: true,
		PeerLoginExpiration:        types.DefaultPeerLoginExpiration,
		Extra:                      &types.ExtraSettings{},
	})
	require.NoError(t, err)

	peers, err = manager.Store.GetAccountPeers(ctx, store.LockingStrengthNone, account.Id, "", "", "")
	require.NoError(t, err)
	for _, p := range peers {
		assert.Equal(t, before[p.ID], p.IP, "peer %s IP should not change when NetworkRange omitted", p.ID)
	}

	// Sanity: an actually different range still triggers reallocation.
	newRange := netip.MustParsePrefix("100.60.0.0/16")
	_, err = manager.UpdateAccountSettings(ctx, account.Id, userID, &types.Settings{
		PeerLoginExpirationEnabled: true,
		PeerLoginExpiration:        types.DefaultPeerLoginExpiration,
		NetworkRange:               newRange,
		Extra:                      &types.ExtraSettings{},
	})
	require.NoError(t, err)

	peers, err = manager.Store.GetAccountPeers(ctx, store.LockingStrengthNone, account.Id, "", "", "")
	require.NoError(t, err)
	for _, p := range peers {
		assert.True(t, newRange.Contains(p.IP), "peer %s should be in new range %s, got %s", p.ID, newRange, p.IP)
		assert.NotEqual(t, before[p.ID], p.IP, "peer %s IP should change on real range update", p.ID)
	}
}

func TestDefaultAccountManager_UpdateAccountSettings_IPv6EnabledGroups(t *testing.T) {
	manager, _, account, peer1, peer2, peer3 := setupNetworkMapTest(t)
	ctx := context.Background()
	accountID := account.Id

	// New accounts default to All group in IPv6EnabledGroups, so all 3 peers should have IPv6.
	settings, err := manager.Store.GetAccountSettings(ctx, store.LockingStrengthNone, accountID)
	require.NoError(t, err)
	require.NotEmpty(t, settings.IPv6EnabledGroups, "new account should have IPv6 enabled for All group")

	peers, err := manager.Store.GetAccountPeers(ctx, store.LockingStrengthNone, accountID, "", "", "")
	require.NoError(t, err)
	for _, p := range peers {
		assert.True(t, p.IPv6.IsValid(), "peer %s should have IPv6 with All group enabled", p.ID)
	}

	// Create a group with only peer1 and peer2.
	partialGroup := &types.Group{
		ID:        "ipv6-partial-group",
		AccountID: accountID,
		Name:      "IPv6Partial",
	}
	err = manager.Store.CreateGroup(ctx, partialGroup)
	require.NoError(t, err)
	require.NoError(t, manager.Store.AddPeerToGroup(ctx, accountID, peer1.ID, partialGroup.ID))
	require.NoError(t, manager.Store.AddPeerToGroup(ctx, accountID, peer2.ID, partialGroup.ID))

	// Switch IPv6EnabledGroups to only the partial group.
	updatedSettings, err := manager.UpdateAccountSettings(ctx, accountID, userID, &types.Settings{
		PeerLoginExpiration:        types.DefaultPeerLoginExpiration,
		PeerLoginExpirationEnabled: true,
		IPv6EnabledGroups:          []string{partialGroup.ID},
		Extra:                      &types.ExtraSettings{},
	})
	require.NoError(t, err)
	assert.Equal(t, []string{partialGroup.ID}, updatedSettings.IPv6EnabledGroups)

	// peer1 and peer2 should have IPv6; peer3 should not.
	peers, err = manager.Store.GetAccountPeers(ctx, store.LockingStrengthNone, accountID, "", "", "")
	require.NoError(t, err)
	peerMap := make(map[string]*nbpeer.Peer, len(peers))
	for _, p := range peers {
		peerMap[p.ID] = p
	}
	assert.True(t, peerMap[peer1.ID].IPv6.IsValid(), "peer1 in partial group should keep IPv6")
	assert.True(t, peerMap[peer2.ID].IPv6.IsValid(), "peer2 in partial group should keep IPv6")
	assert.False(t, peerMap[peer3.ID].IPv6.IsValid(), "peer3 not in partial group should lose IPv6")

	// Clearing all groups disables IPv6 for everyone.
	updatedSettings, err = manager.UpdateAccountSettings(ctx, accountID, userID, &types.Settings{
		PeerLoginExpiration:        types.DefaultPeerLoginExpiration,
		PeerLoginExpirationEnabled: true,
		IPv6EnabledGroups:          []string{},
		Extra:                      &types.ExtraSettings{},
	})
	require.NoError(t, err)
	assert.Empty(t, updatedSettings.IPv6EnabledGroups)

	peers, err = manager.Store.GetAccountPeers(ctx, store.LockingStrengthNone, accountID, "", "", "")
	require.NoError(t, err)
	for _, p := range peers {
		assert.False(t, p.IPv6.IsValid(), "peer %s should have no IPv6 when groups cleared", p.ID)
	}

	// Re-enabling with the partial group should allocate IPv6 only for peer1 and peer2.
	_, err = manager.UpdateAccountSettings(ctx, accountID, userID, &types.Settings{
		PeerLoginExpiration:        types.DefaultPeerLoginExpiration,
		PeerLoginExpirationEnabled: true,
		IPv6EnabledGroups:          []string{partialGroup.ID},
		Extra:                      &types.ExtraSettings{},
	})
	require.NoError(t, err)

	peers, err = manager.Store.GetAccountPeers(ctx, store.LockingStrengthNone, accountID, "", "", "")
	require.NoError(t, err)
	peerMap = make(map[string]*nbpeer.Peer, len(peers))
	for _, p := range peers {
		peerMap[p.ID] = p
	}
	assert.True(t, peerMap[peer1.ID].IPv6.IsValid(), "peer1 should get IPv6 back")
	assert.True(t, peerMap[peer2.ID].IPv6.IsValid(), "peer2 should get IPv6 back")
	assert.False(t, peerMap[peer3.ID].IPv6.IsValid(), "peer3 still excluded")

	// No-op update with the same groups should not cause errors.
	_, err = manager.UpdateAccountSettings(ctx, accountID, userID, &types.Settings{
		PeerLoginExpiration:        types.DefaultPeerLoginExpiration,
		PeerLoginExpirationEnabled: true,
		IPv6EnabledGroups:          []string{partialGroup.ID},
		Extra:                      &types.ExtraSettings{},
	})
	require.NoError(t, err)

	// Setting a nonexistent group ID should fail.
	_, err = manager.UpdateAccountSettings(ctx, accountID, userID, &types.Settings{
		PeerLoginExpiration:        types.DefaultPeerLoginExpiration,
		PeerLoginExpirationEnabled: true,
		IPv6EnabledGroups:          []string{"nonexistent-group-id"},
		Extra:                      &types.ExtraSettings{},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not exist")
}

func TestUpdateUserAuthWithSingleMode(t *testing.T) {
	t.Run("sets defaults and overrides domain from store", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		t.Cleanup(ctrl.Finish)

		mockStore := store.NewMockStore(ctrl)
		mockStore.EXPECT().
			GetAnyAccountID(gomock.Any()).
			Return("account-1", nil)
		mockStore.EXPECT().
			GetAccountDomainAndCategory(gomock.Any(), store.LockingStrengthNone, "account-1").
			Return("real-domain.com", "private", nil)

		am := &DefaultAccountManager{
			Store:                   mockStore,
			singleAccountModeDomain: "fallback.com",
		}

		userAuth := &auth.UserAuth{}
		err := am.updateUserAuthWithSingleMode(context.Background(), userAuth)
		require.NoError(t, err)
		assert.Equal(t, "real-domain.com", userAuth.Domain)
		assert.Equal(t, types.PrivateCategory, userAuth.DomainCategory)
	})

	t.Run("falls back to singleAccountModeDomain when account ID is empty", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		t.Cleanup(ctrl.Finish)

		mockStore := store.NewMockStore(ctrl)
		mockStore.EXPECT().
			GetAnyAccountID(gomock.Any()).
			Return("", nil)

		am := &DefaultAccountManager{
			Store:                   mockStore,
			singleAccountModeDomain: "fallback.com",
		}

		userAuth := &auth.UserAuth{}
		err := am.updateUserAuthWithSingleMode(context.Background(), userAuth)
		require.NoError(t, err)
		assert.Equal(t, "fallback.com", userAuth.Domain)
		assert.Equal(t, types.PrivateCategory, userAuth.DomainCategory)
	})

	t.Run("falls back to singleAccountModeDomain on NotFound error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		t.Cleanup(ctrl.Finish)

		mockStore := store.NewMockStore(ctrl)
		mockStore.EXPECT().
			GetAnyAccountID(gomock.Any()).
			Return("", status.Errorf(status.NotFound, "no accounts"))

		am := &DefaultAccountManager{
			Store:                   mockStore,
			singleAccountModeDomain: "fallback.com",
		}

		userAuth := &auth.UserAuth{}
		err := am.updateUserAuthWithSingleMode(context.Background(), userAuth)
		require.NoError(t, err)
		assert.Equal(t, "fallback.com", userAuth.Domain)
		assert.Equal(t, types.PrivateCategory, userAuth.DomainCategory)
	})

	t.Run("propagates non-NotFound error from GetAnyAccountID", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		t.Cleanup(ctrl.Finish)

		mockStore := store.NewMockStore(ctrl)
		mockStore.EXPECT().
			GetAnyAccountID(gomock.Any()).
			Return("", status.Errorf(status.Internal, "db down"))

		am := &DefaultAccountManager{
			Store:                   mockStore,
			singleAccountModeDomain: "fallback.com",
		}

		userAuth := &auth.UserAuth{}
		err := am.updateUserAuthWithSingleMode(context.Background(), userAuth)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "db down")
		// Defaults should still be set before error path
		assert.Equal(t, types.PrivateCategory, userAuth.DomainCategory)
	})

	t.Run("propagates error from GetAccountDomainAndCategory", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		t.Cleanup(ctrl.Finish)

		mockStore := store.NewMockStore(ctrl)
		mockStore.EXPECT().
			GetAnyAccountID(gomock.Any()).
			Return("account-1", nil)
		mockStore.EXPECT().
			GetAccountDomainAndCategory(gomock.Any(), store.LockingStrengthNone, "account-1").
			Return("", "", status.Errorf(status.Internal, "query failed"))

		am := &DefaultAccountManager{
			Store:                   mockStore,
			singleAccountModeDomain: "fallback.com",
		}

		userAuth := &auth.UserAuth{}
		err := am.updateUserAuthWithSingleMode(context.Background(), userAuth)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "query failed")
	})
}

func TestDefaultAccountManager_ExpirationJobsStopForDeletedAccount(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	ctx := context.Background()
	accountID, err := manager.GetAccountIDByUserID(ctx, auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")

	account, err := manager.Store.GetAccount(ctx, accountID)
	require.NoError(t, err, "unable to get account")
	require.NoError(t, manager.Store.DeleteAccount(ctx, account), "unable to delete account")

	jobs := map[string]func() (time.Duration, bool){
		"login":      manager.peerLoginExpirationJob(ctx, accountID),
		"inactivity": manager.peerInactivityExpirationJob(ctx, accountID),
	}
	for name, job := range jobs {
		t.Run(name, func(t *testing.T) {
			_, reschedule := job()
			assert.False(t, reschedule, "job must not reschedule for a deleted account")
		})
	}
}

func TestDefaultAccountManager_ExpirationJobsStopWhenDisabledForAccount(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	ctx := context.Background()
	accountID, err := manager.GetAccountIDByUserID(ctx, auth.UserAuth{UserId: userID})
	require.NoError(t, err, "unable to create an account")

	firstKey, secondKey := addExpiringPeers(t, manager)
	for _, key := range []string{firstKey, secondKey} {
		peer, err := manager.Store.GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, key)
		require.NoError(t, err)
		peer.InactivityExpirationEnabled = true
		require.NoError(t, manager.Store.SavePeer(ctx, accountID, peer))
		setPeerLogin(t, manager, accountID, key, false, time.Now().UTC().Add(-2*time.Hour))
	}

	// Saved through the store, as another management instance would, so no running job is cancelled.
	require.NoError(t, manager.Store.SaveAccountSettings(ctx, accountID, &types.Settings{
		PeerLoginExpiration:             time.Hour,
		PeerLoginExpirationEnabled:      false,
		PeerInactivityExpiration:        time.Hour,
		PeerInactivityExpirationEnabled: false,
		Extra:                           &types.ExtraSettings{},
	}))
	serialBefore := networkSerial(t, manager, accountID)

	expiredPeers, err := manager.getExpiredPeers(ctx, accountID)
	require.NoError(t, err)
	assert.Empty(t, expiredPeers, "no peer is a login expiration candidate while it is disabled for the account")
	inactivePeers, err := manager.getInactivePeers(ctx, accountID)
	require.NoError(t, err)
	assert.Empty(t, inactivePeers, "no peer is an inactivity expiration candidate while it is disabled for the account")

	jobs := map[string]func() (time.Duration, bool){
		"login":      manager.peerLoginExpirationJob(ctx, accountID),
		"inactivity": manager.peerInactivityExpirationJob(ctx, accountID),
	}
	for name, job := range jobs {
		t.Run(name, func(t *testing.T) {
			_, reschedule := job()
			assert.False(t, reschedule, "job must not reschedule while the expiration is disabled for the account")
		})
	}

	for _, key := range []string{firstKey, secondKey} {
		peer, err := manager.Store.GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, key)
		require.NoError(t, err)
		assert.False(t, peer.Status.LoginExpired, "peer must not expire while the expiration is disabled for the account")
	}
	assert.Equal(t, serialBefore, networkSerial(t, manager, accountID), "network serial must not change when no peer expired")
}

func networkSerial(t *testing.T, manager *DefaultAccountManager, accountID string) uint64 {
	t.Helper()

	network, err := manager.Store.GetAccountNetwork(context.Background(), store.LockingStrengthNone, accountID)
	require.NoError(t, err)
	return network.Serial
}

func TestDefaultAccountManager_UpdatePeerIP_BumpsNetworkSerial(t *testing.T) {
	manager, _, account, peer1, peer2, peer3 := setupNetworkMapTest(t)

	newIP, err := types.AllocatePeerIP(netip.MustParsePrefix(account.Network.Net.String()), []netip.Addr{peer1.IP, peer2.IP, peer3.IP})
	require.NoError(t, err)

	before := networkSerial(t, manager, account.Id)
	require.NoError(t, manager.UpdatePeerIP(context.Background(), account.Id, userID, peer1.ID, newIP))
	assert.Greater(t, networkSerial(t, manager, account.Id), before)
}

func TestDefaultAccountManager_SyncUserJWTGroups_BumpsNetworkSerialWithoutPropagation(t *testing.T) {
	manager, _, _ := createManagerWithNetworkMapStore(t)

	accountID, err := manager.GetAccountIDByUserID(context.Background(), auth.UserAuth{UserId: "jwt-user", Domain: "test.domain"})
	require.NoError(t, err)
	acc, err := manager.Store.GetAccount(context.Background(), accountID)
	require.NoError(t, err)
	acc.Settings.JWTGroupsEnabled = true
	acc.Settings.JWTGroupsClaimName = "idp-groups"
	acc.Settings.GroupsPropagationEnabled = false
	require.NoError(t, manager.Store.SaveAccount(context.Background(), acc))

	before := networkSerial(t, manager, accountID)
	err = manager.SyncUserJWTGroups(context.Background(), auth.UserAuth{
		AccountId: accountID,
		Domain:    "test.domain",
		UserId:    "jwt-user",
		Groups:    []string{"group1"},
	})
	require.NoError(t, err)
	assert.Greater(t, networkSerial(t, manager, accountID), before)
}
