package manager

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/proxy"
	rpservice "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/mock_server"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/route"
	"github.com/netbirdio/netbird/shared/management/status"
)

const testCluster = "test-cluster"

func boolPtr(v bool) *bool { return &v }

// setupL4Test creates a manager with a mock proxy controller for L4 port tests.
func setupL4Test(t *testing.T, customPortsSupported *bool) (*Manager, store.Store, *proxy.MockController) {
	t.Helper()

	ctrl := gomock.NewController(t)

	ctx := context.Background()
	testStore, cleanup, err := store.NewTestStoreFromSQL(ctx, "", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)

	err = testStore.SaveAccount(ctx, &types.Account{ //nolint:staticcheck
		Id:        testAccountID,
		CreatedBy: testUserID,
		Network:   types.NewNetwork(),
		Settings: &types.Settings{
			PeerExposeEnabled: true,
			PeerExposeGroups:  []string{testGroupID},
		},
		Users: map[string]*types.User{
			testUserID: {
				Id:        testUserID,
				AccountID: testAccountID,
				Role:      types.UserRoleAdmin,
			},
		},
		Peers: map[string]*nbpeer.Peer{
			testPeerID: {
				ID:        testPeerID,
				AccountID: testAccountID,
				Key:       "test-key",
				DNSLabel:  "test-peer",
				Name:      "test-peer",
				IP:        netip.MustParseAddr("100.64.0.1"),
				IPv6:      netip.MustParseAddr("fd00::1"),
				Status:    &nbpeer.PeerStatus{Connected: true, LastSeen: time.Now()},
				Meta:      nbpeer.PeerSystemMeta{Hostname: "test-peer"},
			},
		},
		Groups: map[string]*types.Group{
			testGroupID: {
				ID:        testGroupID,
				AccountID: testAccountID,
				Name:      "Expose Group",
			},
		},
	})
	require.NoError(t, err)

	err = testStore.AddPeerToGroup(ctx, testAccountID, testPeerID, testGroupID)
	require.NoError(t, err)

	mockCtrl := proxy.NewMockController(ctrl)
	mockCtrl.EXPECT().SendServiceUpdateToCluster(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
	mockCtrl.EXPECT().GetOIDCValidationConfig().Return(proxy.OIDCValidationConfig{}).AnyTimes()

	mockCaps := proxy.NewMockManager(ctrl)
	mockCaps.EXPECT().ClusterSupportsCustomPorts(gomock.Any(), testCluster).Return(customPortsSupported).AnyTimes()
	mockCaps.EXPECT().ClusterRequireSubdomain(gomock.Any(), testCluster).Return((*bool)(nil)).AnyTimes()
	mockCaps.EXPECT().ClusterSupportsCrowdSec(gomock.Any(), testCluster).Return((*bool)(nil)).AnyTimes()

	accountMgr := &mock_server.MockAccountManager{
		StoreEventFunc:         func(_ context.Context, _, _, _ string, _ activity.ActivityDescriber, _ map[string]any) {},
		UpdateAccountPeersFunc: func(_ context.Context, _ string, _ types.UpdateReason) {},
		GetGroupByNameFunc: func(ctx context.Context, groupName, accountID, userID string) (*types.Group, error) {
			return testStore.GetGroupByName(ctx, store.LockingStrengthNone, accountID, groupName)
		},
		GetAccountFunc: func(ctx context.Context, accountID string) (*types.Account, error) {
			return testStore.GetAccount(ctx, accountID)
		},
	}

	mgr := &Manager{
		store:              testStore,
		accountManager:     accountMgr,
		permissionsManager: permissions.NewManager(testStore),
		proxyController:    mockCtrl,
		capabilities:       mockCaps,
		clusterDeriver:     &testClusterDeriver{domains: []string{"test.netbird.io"}},
	}
	mgr.exposeReaper = &exposeReaper{manager: mgr}

	return mgr, testStore, mockCtrl
}

// seedService creates a service directly in the store for test setup.
func seedService(t *testing.T, s store.Store, name, protocol, domain, cluster string, port uint16) *rpservice.Service {
	t.Helper()

	svc := &rpservice.Service{
		AccountID:    testAccountID,
		Name:         name,
		Mode:         protocol,
		Domain:       domain,
		ProxyCluster: cluster,
		ListenPort:   port,
		Enabled:      true,
		Source:       "permanent",
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: protocol, Port: 8080, Enabled: true},
		},
	}
	svc.InitNewRecord()
	err := s.CreateService(context.Background(), svc)
	require.NoError(t, err)
	return svc
}

func TestPortConflict_TCPSamePortCluster(t *testing.T) {
	mgr, testStore, _ := setupL4Test(t, boolPtr(true))
	ctx := context.Background()

	seedService(t, testStore, "existing-tcp", "tcp", testCluster, testCluster, 5432)

	svc := &rpservice.Service{
		AccountID:    testAccountID,
		Name:         "conflicting-tcp",
		Mode:         "tcp",
		Domain:       "conflicting-tcp." + testCluster,
		ProxyCluster: testCluster,
		ListenPort:   5432,
		Enabled:      true,
		Source:       "permanent",
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "tcp", Port: 9090, Enabled: true},
		},
	}
	svc.InitNewRecord()

	err := mgr.persistNewService(ctx, testAccountID, svc)
	require.Error(t, err, "TCP+TCP on same port/cluster should be rejected")
	assert.Contains(t, err.Error(), "already in use")
}

func TestPortConflict_UDPSamePortCluster(t *testing.T) {
	mgr, testStore, _ := setupL4Test(t, boolPtr(true))
	ctx := context.Background()

	seedService(t, testStore, "existing-udp", "udp", testCluster, testCluster, 5432)

	svc := &rpservice.Service{
		AccountID:    testAccountID,
		Name:         "conflicting-udp",
		Mode:         "udp",
		Domain:       "conflicting-udp." + testCluster,
		ProxyCluster: testCluster,
		ListenPort:   5432,
		Enabled:      true,
		Source:       "permanent",
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "udp", Port: 9090, Enabled: true},
		},
	}
	svc.InitNewRecord()

	err := mgr.persistNewService(ctx, testAccountID, svc)
	require.Error(t, err, "UDP+UDP on same port/cluster should be rejected")
	assert.Contains(t, err.Error(), "already in use")
}

func TestPortConflict_TLSSamePortDifferentDomain(t *testing.T) {
	mgr, testStore, _ := setupL4Test(t, boolPtr(true))
	ctx := context.Background()

	seedService(t, testStore, "existing-tls", "tls", "app1.example.com", testCluster, 443)

	svc := &rpservice.Service{
		AccountID:    testAccountID,
		Name:         "new-tls",
		Mode:         "tls",
		Domain:       "app2.example.com",
		ProxyCluster: testCluster,
		ListenPort:   443,
		Enabled:      true,
		Source:       "permanent",
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "tcp", Port: 8443, Enabled: true},
		},
	}
	svc.InitNewRecord()

	err := mgr.persistNewService(ctx, testAccountID, svc)
	assert.NoError(t, err, "TLS+TLS on same port with different domains should be allowed (SNI routing)")
}

func TestPortConflict_TLSSamePortSameDomain(t *testing.T) {
	mgr, testStore, _ := setupL4Test(t, boolPtr(true))
	ctx := context.Background()

	seedService(t, testStore, "existing-tls", "tls", "app.example.com", testCluster, 443)

	svc := &rpservice.Service{
		AccountID:    testAccountID,
		Name:         "duplicate-tls",
		Mode:         "tls",
		Domain:       "app.example.com",
		ProxyCluster: testCluster,
		ListenPort:   443,
		Enabled:      true,
		Source:       "permanent",
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "tcp", Port: 8443, Enabled: true},
		},
	}
	svc.InitNewRecord()

	err := mgr.persistNewService(ctx, testAccountID, svc)
	require.Error(t, err, "TLS+TLS on same domain should be rejected")
	assert.Contains(t, err.Error(), "domain already taken")
}

func TestPortConflict_TLSAndTCPSamePort(t *testing.T) {
	mgr, testStore, _ := setupL4Test(t, boolPtr(true))
	ctx := context.Background()

	seedService(t, testStore, "existing-tls", "tls", "app.example.com", testCluster, 443)

	svc := &rpservice.Service{
		AccountID:    testAccountID,
		Name:         "new-tcp",
		Mode:         "tcp",
		Domain:       testCluster,
		ProxyCluster: testCluster,
		ListenPort:   443,
		Enabled:      true,
		Source:       "permanent",
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "tcp", Port: 8080, Enabled: true},
		},
	}
	svc.InitNewRecord()

	err := mgr.persistNewService(ctx, testAccountID, svc)
	assert.NoError(t, err, "TLS+TCP on same port should be allowed (multiplexed)")
}

func TestAutoAssign_TCPNoListenPort(t *testing.T) {
	mgr, _, _ := setupL4Test(t, boolPtr(false))
	ctx := context.Background()

	svc := &rpservice.Service{
		AccountID:    testAccountID,
		Name:         "auto-tcp",
		Mode:         "tcp",
		Domain:       testCluster,
		ProxyCluster: testCluster,
		ListenPort:   0,
		Enabled:      true,
		Source:       "permanent",
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "tcp", Port: 8080, Enabled: true},
		},
	}
	svc.InitNewRecord()

	err := mgr.persistNewService(ctx, testAccountID, svc)
	require.NoError(t, err)
	assert.True(t, svc.ListenPort >= autoAssignPortMin && svc.ListenPort <= autoAssignPortMax,
		"auto-assigned port %d should be in range [%d, %d]", svc.ListenPort, autoAssignPortMin, autoAssignPortMax)
	assert.True(t, svc.PortAutoAssigned, "PortAutoAssigned should be set")
}

func TestAutoAssign_TCPCustomPortRejectedWhenNotSupported(t *testing.T) {
	mgr, _, _ := setupL4Test(t, boolPtr(false))
	ctx := context.Background()

	svc := &rpservice.Service{
		AccountID:    testAccountID,
		Name:         "custom-tcp",
		Mode:         "tcp",
		Domain:       testCluster,
		ProxyCluster: testCluster,
		ListenPort:   5555,
		Enabled:      true,
		Source:       "permanent",
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "tcp", Port: 8080, Enabled: true},
		},
	}
	svc.InitNewRecord()

	err := mgr.persistNewService(ctx, testAccountID, svc)
	require.Error(t, err, "TCP with custom port should be rejected when cluster doesn't support it")
	assert.Contains(t, err.Error(), "custom ports")
}

func TestAutoAssign_TLSCustomPortAlwaysAllowed(t *testing.T) {
	mgr, _, _ := setupL4Test(t, boolPtr(false))
	ctx := context.Background()

	svc := &rpservice.Service{
		AccountID:    testAccountID,
		Name:         "custom-tls",
		Mode:         "tls",
		Domain:       "app.example.com",
		ProxyCluster: testCluster,
		ListenPort:   9999,
		Enabled:      true,
		Source:       "permanent",
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "tcp", Port: 8443, Enabled: true},
		},
	}
	svc.InitNewRecord()

	err := mgr.persistNewService(ctx, testAccountID, svc)
	assert.NoError(t, err, "TLS with custom port should always be allowed regardless of cluster capability")
	assert.Equal(t, uint16(9999), svc.ListenPort, "TLS listen port should not be overridden")
	assert.False(t, svc.PortAutoAssigned, "PortAutoAssigned should not be set for TLS")
}

func TestAutoAssign_EphemeralOverridesPortWhenNotSupported(t *testing.T) {
	mgr, _, _ := setupL4Test(t, boolPtr(false))
	ctx := context.Background()

	svc := &rpservice.Service{
		AccountID:    testAccountID,
		Name:         "ephemeral-tcp",
		Mode:         "tcp",
		Domain:       testCluster,
		ProxyCluster: testCluster,
		ListenPort:   5555,
		Enabled:      true,
		Source:       "ephemeral",
		SourcePeer:   testPeerID,
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "tcp", Port: 8080, Enabled: true},
		},
	}
	svc.InitNewRecord()

	err := mgr.persistNewEphemeralService(ctx, testAccountID, testPeerID, svc)
	require.NoError(t, err)
	assert.NotEqual(t, uint16(5555), svc.ListenPort, "requested port should be overridden")
	assert.True(t, svc.ListenPort >= autoAssignPortMin && svc.ListenPort <= autoAssignPortMax,
		"auto-assigned port %d should be in range", svc.ListenPort)
	assert.True(t, svc.PortAutoAssigned)
}

func TestAutoAssign_EphemeralTLSKeepsCustomPort(t *testing.T) {
	mgr, _, _ := setupL4Test(t, boolPtr(false))
	ctx := context.Background()

	svc := &rpservice.Service{
		AccountID:    testAccountID,
		Name:         "ephemeral-tls",
		Mode:         "tls",
		Domain:       "app.example.com",
		ProxyCluster: testCluster,
		ListenPort:   9999,
		Enabled:      true,
		Source:       "ephemeral",
		SourcePeer:   testPeerID,
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "tcp", Port: 8443, Enabled: true},
		},
	}
	svc.InitNewRecord()

	err := mgr.persistNewEphemeralService(ctx, testAccountID, testPeerID, svc)
	require.NoError(t, err)
	assert.Equal(t, uint16(9999), svc.ListenPort, "TLS listen port should not be overridden")
	assert.False(t, svc.PortAutoAssigned)
}

func TestAutoAssign_AvoidsExistingPorts(t *testing.T) {
	mgr, testStore, _ := setupL4Test(t, boolPtr(true))
	ctx := context.Background()

	existingPort := uint16(20000)
	seedService(t, testStore, "existing", "tcp", testCluster, testCluster, existingPort)

	svc := &rpservice.Service{
		AccountID:    testAccountID,
		Name:         "auto-tcp",
		Mode:         "tcp",
		Domain:       "auto-tcp." + testCluster,
		ProxyCluster: testCluster,
		ListenPort:   0,
		Enabled:      true,
		Source:       "permanent",
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "tcp", Port: 8080, Enabled: true},
		},
	}
	svc.InitNewRecord()

	err := mgr.persistNewService(ctx, testAccountID, svc)
	require.NoError(t, err)
	assert.NotEqual(t, existingPort, svc.ListenPort, "auto-assigned port should not collide with existing")
	assert.True(t, svc.PortAutoAssigned)
}

func TestAutoAssign_TCPCustomPortAllowedWhenSupported(t *testing.T) {
	mgr, _, _ := setupL4Test(t, boolPtr(true))
	ctx := context.Background()

	svc := &rpservice.Service{
		AccountID:    testAccountID,
		Name:         "custom-tcp",
		Mode:         "tcp",
		Domain:       testCluster,
		ProxyCluster: testCluster,
		ListenPort:   5555,
		Enabled:      true,
		Source:       "permanent",
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "tcp", Port: 8080, Enabled: true},
		},
	}
	svc.InitNewRecord()

	err := mgr.persistNewService(ctx, testAccountID, svc)
	require.NoError(t, err)
	assert.Equal(t, uint16(5555), svc.ListenPort, "custom port should be preserved when supported")
	assert.False(t, svc.PortAutoAssigned)
}

func TestUpdate_PreservesExistingListenPort(t *testing.T) {
	mgr, testStore, _ := setupL4Test(t, boolPtr(true))
	ctx := context.Background()

	existing := seedService(t, testStore, "tcp-svc", "tcp", testCluster, testCluster, 12345)

	updated := &rpservice.Service{
		ID:           existing.ID,
		AccountID:    testAccountID,
		Name:         "tcp-svc-renamed",
		Mode:         "tcp",
		Domain:       testCluster,
		ProxyCluster: testCluster,
		ListenPort:   0,
		Enabled:      true,
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "tcp", Port: 9090, Enabled: true},
		},
	}

	_, err := mgr.persistServiceUpdate(ctx, testAccountID, updated)
	require.NoError(t, err)
	assert.Equal(t, uint16(12345), updated.ListenPort, "existing listen port should be preserved when update sends 0")
}

func TestUpdate_AllowsPortChange(t *testing.T) {
	mgr, testStore, _ := setupL4Test(t, boolPtr(true))
	ctx := context.Background()

	existing := seedService(t, testStore, "tcp-svc", "tcp", testCluster, testCluster, 12345)

	updated := &rpservice.Service{
		ID:           existing.ID,
		AccountID:    testAccountID,
		Name:         "tcp-svc",
		Mode:         "tcp",
		Domain:       testCluster,
		ProxyCluster: testCluster,
		ListenPort:   54321,
		Enabled:      true,
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "tcp", Port: 9090, Enabled: true},
		},
	}

	_, err := mgr.persistServiceUpdate(ctx, testAccountID, updated)
	require.NoError(t, err)
	assert.Equal(t, uint16(54321), updated.ListenPort, "explicit port change should be applied")
}

func TestUpdate_PreservesPortWhenCustomPortsNotSupported(t *testing.T) {
	mgr, testStore, _ := setupL4Test(t, boolPtr(false))
	ctx := context.Background()

	existing := seedService(t, testStore, "tcp-svc", "tcp", testCluster, testCluster, 12345)

	updated := &rpservice.Service{
		ID:           existing.ID,
		AccountID:    testAccountID,
		Name:         "tcp-svc-renamed",
		Mode:         "tcp",
		Domain:       testCluster,
		ProxyCluster: testCluster,
		ListenPort:   0,
		Enabled:      true,
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "tcp", Port: 9090, Enabled: true},
		},
	}

	_, err := mgr.persistServiceUpdate(ctx, testAccountID, updated)
	require.NoError(t, err, "update must not be rejected by the custom-port capability check")
	assert.Equal(t, uint16(12345), updated.ListenPort, "existing listen port should be preserved on unsupported cluster")
}

func TestUpdate_PreservesPortWhenCustomPortsUnknown(t *testing.T) {
	mgr, testStore, _ := setupL4Test(t, nil)
	ctx := context.Background()

	existing := seedService(t, testStore, "tcp-svc", "tcp", testCluster, testCluster, 12345)

	updated := &rpservice.Service{
		ID:           existing.ID,
		AccountID:    testAccountID,
		Name:         "tcp-svc-renamed",
		Mode:         "tcp",
		Domain:       testCluster,
		ProxyCluster: testCluster,
		ListenPort:   0,
		Enabled:      true,
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "tcp", Port: 9090, Enabled: true},
		},
	}

	_, err := mgr.persistServiceUpdate(ctx, testAccountID, updated)
	require.NoError(t, err, "update must not be rejected when cluster capability is unknown")
	assert.Equal(t, uint16(12345), updated.ListenPort, "existing listen port should be preserved when capability is unknown")
}

func TestUpdate_RejectsPortChangeWhenCustomPortsNotSupported(t *testing.T) {
	mgr, testStore, _ := setupL4Test(t, boolPtr(false))
	ctx := context.Background()

	existing := seedService(t, testStore, "tcp-svc", "tcp", testCluster, testCluster, 12345)

	updated := &rpservice.Service{
		ID:           existing.ID,
		AccountID:    testAccountID,
		Name:         "tcp-svc",
		Mode:         "tcp",
		Domain:       testCluster,
		ProxyCluster: testCluster,
		ListenPort:   54321,
		Enabled:      true,
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "tcp", Port: 9090, Enabled: true},
		},
	}

	_, err := mgr.persistServiceUpdate(ctx, testAccountID, updated)
	require.Error(t, err, "explicit port change on update must be rejected on unsupported clusters")
	assert.Contains(t, err.Error(), "custom ports not supported on target cluster")
}

func TestUpdate_TLSPortChangeAllowedWhenNotSupported(t *testing.T) {
	mgr, testStore, _ := setupL4Test(t, boolPtr(false))
	ctx := context.Background()

	existing := seedService(t, testStore, "tls-svc", "tls", "app.example.com", testCluster, 443)

	updated := &rpservice.Service{
		ID:           existing.ID,
		AccountID:    testAccountID,
		Name:         "tls-svc",
		Mode:         "tls",
		Domain:       "app.example.com",
		ProxyCluster: testCluster,
		ListenPort:   9999,
		Enabled:      true,
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "tcp", Port: 8443, Enabled: true},
		},
	}

	_, err := mgr.persistServiceUpdate(ctx, testAccountID, updated)
	require.NoError(t, err, "TLS port change uses SNI routing and is exempt from the custom-port check")
	assert.Equal(t, uint16(9999), updated.ListenPort, "TLS port change should be applied")
}

func TestValidateL4PortDiffOnClusterDiff(t *testing.T) {
	tests := []struct {
		name        string
		mode        string
		customPorts *bool
		newPort     uint16
		oldPort     uint16
		wantErr     bool
	}{
		{"tcp port change unsupported", "tcp", boolPtr(false), 54321, 12345, true},
		{"tcp port change unknown capability", "tcp", nil, 54321, 12345, true},
		{"udp port change unsupported", "udp", boolPtr(false), 54321, 12345, true},
		{"tcp first port assignment unsupported", "tcp", boolPtr(false), 54321, 0, true},
		{"tcp port change supported", "tcp", boolPtr(true), 54321, 12345, false},
		{"tcp port unchanged unsupported", "tcp", boolPtr(false), 12345, 12345, false},
		{"tcp zero port unsupported", "tcp", boolPtr(false), 0, 12345, false},
		{"tls port change unsupported", "tls", boolPtr(false), 9999, 443, false},
		{"http mode ignored", "http", boolPtr(false), 54321, 12345, false},
		{"empty mode ignored", "", boolPtr(false), 54321, 12345, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			newSvc := &rpservice.Service{Mode: tc.mode, ListenPort: tc.newPort, ProxyCluster: testCluster}
			oldSvc := &rpservice.Service{Mode: tc.mode, ListenPort: tc.oldPort, ProxyCluster: testCluster}

			err := validateL4PortDiffOnClusterDiff(tc.customPorts, newSvc, oldSvc)
			if tc.wantErr {
				assert.Error(t, err, "port diff should be rejected for %s", tc.name)
			} else {
				assert.NoError(t, err, "port diff should be allowed for %s", tc.name)
			}
		})
	}
}

func TestUpdate_PortConflictRejected(t *testing.T) {
	mgr, testStore, _ := setupL4Test(t, boolPtr(true))
	ctx := context.Background()

	seedService(t, testStore, "tcp-a", "tcp", "tcp-a."+testCluster, testCluster, 5432)
	svcB := seedService(t, testStore, "tcp-b", "tcp", "tcp-b."+testCluster, testCluster, 6543)

	updated := &rpservice.Service{
		ID:           svcB.ID,
		AccountID:    testAccountID,
		Name:         "tcp-b",
		Mode:         "tcp",
		Domain:       "tcp-b." + testCluster,
		ProxyCluster: testCluster,
		ListenPort:   5432,
		Enabled:      true,
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "tcp", Port: 9090, Enabled: true},
		},
	}

	_, err := mgr.persistServiceUpdate(ctx, testAccountID, updated)
	require.Error(t, err, "updating to a port held by another service should be rejected")
	assert.Contains(t, err.Error(), "already in use")
}

func TestUpdate_AutoAssignsWhenNoPort(t *testing.T) {
	mgr, testStore, _ := setupL4Test(t, boolPtr(false))
	ctx := context.Background()

	existing := seedService(t, testStore, "tcp-svc", "tcp", testCluster, testCluster, 0)

	updated := &rpservice.Service{
		ID:           existing.ID,
		AccountID:    testAccountID,
		Name:         "tcp-svc",
		Mode:         "tcp",
		Domain:       testCluster,
		ProxyCluster: testCluster,
		ListenPort:   0,
		Enabled:      true,
		Targets: []*rpservice.Target{
			{AccountID: testAccountID, TargetId: testPeerID, TargetType: rpservice.TargetTypePeer, Protocol: "tcp", Port: 9090, Enabled: true},
		},
	}

	_, err := mgr.persistServiceUpdate(ctx, testAccountID, updated)
	require.NoError(t, err)
	assert.True(t, updated.ListenPort >= autoAssignPortMin && updated.ListenPort <= autoAssignPortMax,
		"auto-assigned port %d should be in range [%d, %d]", updated.ListenPort, autoAssignPortMin, autoAssignPortMax)
	assert.True(t, updated.PortAutoAssigned, "PortAutoAssigned should be set when update triggers auto-assignment")
}

func TestCreateServiceFromPeer_TCP_TargetHost(t *testing.T) {
	mgr, testStore, _ := setupL4Test(t, boolPtr(true))
	ctx := context.Background()

	// The exposing peer routes its LAN, so a LAN address is a destination
	// it may reach.
	require.NoError(t, testStore.SaveRoute(ctx, &route.Route{
		ID:          "test-route-lan",
		AccountID:   testAccountID,
		Network:     netip.MustParsePrefix("10.0.0.0/24"),
		NetID:       "lan",
		Peer:        testPeerID,
		NetworkType: route.IPv4Network,
		Enabled:     true,
		Groups:      []string{testGroupID},
		Metric:      9999,
	}))

	resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
		Port:       5432,
		Mode:       "tcp",
		TargetHost: "10.0.0.29",
	})
	require.NoError(t, err)

	svc, err := testStore.GetServiceByDomain(ctx, resp.Domain)
	require.NoError(t, err)
	require.Len(t, svc.Targets, 1)
	assert.Equal(t, "10.0.0.29", svc.Targets[0].Host)
	assert.True(t, svc.Targets[0].HostPinned, "supplied L4 target host is pinned")
	assert.Equal(t, rpservice.TargetTypePeer, svc.Targets[0].TargetType)
	assert.Equal(t, testPeerID, svc.Targets[0].TargetId)
	assert.Equal(t, uint16(5432), svc.Targets[0].Port)
	require.NoError(t, svc.Validate(), "L4 remote host target must pass service validation")
}

func TestCreateServiceFromPeer_TargetHost_RouteAccessControlGroups(t *testing.T) {
	ctx := context.Background()

	// Peer B routes 10.0.1.0/24 to the expose group and the exposer may reach
	// B itself, so the route is in its network map. B's firewall only admits
	// sources a policy sends to the route's access control group.
	setup := func(t *testing.T, allow bool) *Manager {
		t.Helper()
		mgr, testStore, _ := setupL4Test(t, boolPtr(true))
		addTargetHostPeer(t, testStore, true)
		require.NoError(t, testStore.CreateGroup(ctx, &types.Group{
			ID:        "test-acg",
			AccountID: testAccountID,
			Name:      "Route Access",
		}))
		require.NoError(t, testStore.SaveRoute(ctx, &route.Route{
			ID:                  "test-route-acg",
			AccountID:           testAccountID,
			Network:             netip.MustParsePrefix("10.0.1.0/24"),
			NetID:               "office",
			Peer:                targetHostPeerID,
			NetworkType:         route.IPv4Network,
			Enabled:             true,
			Groups:              []string{testGroupID},
			AccessControlGroups: []string{"test-acg"},
			Metric:              9999,
		}))
		if allow {
			require.NoError(t, testStore.CreatePolicy(ctx, &types.Policy{
				ID:        "test-policy-acg",
				AccountID: testAccountID,
				Name:      "expose group to office",
				Enabled:   true,
				Rules: []*types.PolicyRule{{
					ID:           "test-rule-acg",
					PolicyID:     "test-policy-acg",
					Enabled:      true,
					Action:       types.PolicyTrafficActionAccept,
					Protocol:     types.PolicyRuleProtocolALL,
					Sources:      []string{testGroupID},
					Destinations: []string{"test-acg"},
				}},
			}))
		}
		return mgr
	}

	t.Run("denied without an access policy", func(t *testing.T) {
		mgr := setup(t, false)
		_, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
			Port: 5432, Mode: "tcp", TargetHost: "10.0.1.5",
		})
		require.Error(t, err)
		sErr, ok := status.FromError(err)
		require.True(t, ok, "error must be a status error")
		assert.Equal(t, status.PermissionDenied, sErr.Type(), "a route the firewall closes to the exposer must be denied")
	})

	t.Run("allowed with an access policy", func(t *testing.T) {
		mgr := setup(t, true)
		_, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
			Port: 5432, Mode: "tcp", TargetHost: "10.0.1.5",
		})
		require.NoError(t, err)
	})
}

func TestCreateServiceFromPeer_TargetHost_DefaultDNSDomain(t *testing.T) {
	ctx := context.Background()
	const fqdn = targetHostPeerLabel + ".netbird.selfhosted"

	t.Run("peer FQDN under the management-wide domain accepted", func(t *testing.T) {
		mgr, testStore, _ := setupL4Test(t, boolPtr(true))
		addTargetHostPeer(t, testStore, true)
		mgr.SetDNSDomainSource(func() string { return "netbird.selfhosted" })

		resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
			Port: 5432, Mode: "tcp", TargetHost: fqdn,
		})
		require.NoError(t, err)
		assert.Equal(t, fqdn, resp.TargetHost, "FQDN under the default domain must be applied")
	})

	t.Run("peer label under another domain rejected", func(t *testing.T) {
		mgr, testStore, _ := setupL4Test(t, boolPtr(true))
		addTargetHostPeer(t, testStore, true)
		mgr.SetDNSDomainSource(func() string { return "netbird.selfhosted" })

		_, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
			Port: 5432, Mode: "tcp", TargetHost: targetHostPeerLabel + ".example.com",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not reachable by the exposing peer")
	})
}

func TestCreateServiceFromPeer_TCP(t *testing.T) {
	mgr, _, _ := setupL4Test(t, boolPtr(false))
	ctx := context.Background()

	resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
		Port: 5432,
		Mode: "tcp",
	})
	require.NoError(t, err)

	assert.NotEmpty(t, resp.ServiceName)
	assert.Contains(t, resp.Domain, ".test.netbird.io", "TCP uses unique subdomain")
	assert.True(t, resp.PortAutoAssigned, "port should be auto-assigned when cluster doesn't support custom ports")
	assert.Contains(t, resp.ServiceURL, "tcp://")
}

func TestCreateServiceFromPeer_TCP_CustomPort(t *testing.T) {
	mgr, _, _ := setupL4Test(t, boolPtr(true))
	ctx := context.Background()

	resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
		Port:       5432,
		Mode:       "tcp",
		ListenPort: 15432,
	})
	require.NoError(t, err)

	assert.False(t, resp.PortAutoAssigned)
	assert.Contains(t, resp.ServiceURL, ":15432")
}

func TestCreateServiceFromPeer_TCP_DefaultListenPort(t *testing.T) {
	mgr, _, _ := setupL4Test(t, boolPtr(true))
	ctx := context.Background()

	resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
		Port: 5432,
		Mode: "tcp",
	})
	require.NoError(t, err)

	// When no explicit listen port, defaults to target port
	assert.Contains(t, resp.ServiceURL, ":5432")
	assert.False(t, resp.PortAutoAssigned)
}

func TestCreateServiceFromPeer_TLS(t *testing.T) {
	mgr, _, _ := setupL4Test(t, boolPtr(false))
	ctx := context.Background()

	resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
		Port: 443,
		Mode: "tls",
	})
	require.NoError(t, err)

	assert.Contains(t, resp.Domain, ".test.netbird.io", "TLS uses subdomain")
	assert.Contains(t, resp.ServiceURL, "tls://")
	assert.Contains(t, resp.ServiceURL, ":443")
	// TLS always keeps its port (not port-based protocol for auto-assign)
	assert.False(t, resp.PortAutoAssigned)
}

func TestCreateServiceFromPeer_TCP_StopAndRenew(t *testing.T) {
	mgr, testStore, _ := setupL4Test(t, boolPtr(true))
	ctx := context.Background()

	resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
		Port: 8080,
		Mode: "tcp",
	})
	require.NoError(t, err)

	svcID := resolveServiceIDByDomain(t, testStore, resp.Domain)

	err = mgr.RenewServiceFromPeer(ctx, testAccountID, testPeerID, svcID)
	require.NoError(t, err)

	err = mgr.StopServiceFromPeer(ctx, testAccountID, testPeerID, svcID)
	require.NoError(t, err)

	// Renew after stop should fail
	err = mgr.RenewServiceFromPeer(ctx, testAccountID, testPeerID, svcID)
	require.Error(t, err)
}

func TestCreateServiceFromPeer_L4_RejectsAuth(t *testing.T) {
	mgr, _, _ := setupL4Test(t, boolPtr(true))
	ctx := context.Background()

	_, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
		Port: 8080,
		Mode: "tcp",
		Pin:  "123456",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "authentication is not supported")
}
