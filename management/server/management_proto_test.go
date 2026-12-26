package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/encryption"
	"github.com/netbirdio/netbird/formatter/hook"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/controller"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/update_channel"
	"github.com/netbirdio/netbird/management/internals/controllers/peerliveness"
	"github.com/netbirdio/netbird/management/internals/controllers/peerliveness/peerlivenesstest"
	"github.com/netbirdio/netbird/management/internals/modules/peers"
	"github.com/netbirdio/netbird/management/internals/modules/peers/ephemeral/manager"
	networkmapdb "github.com/netbirdio/netbird/management/internals/network_map_db"
	networkmapdbfactory "github.com/netbirdio/netbird/management/internals/network_map_db/factory"
	"github.com/netbirdio/netbird/management/internals/server/config"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/cache"
	"github.com/netbirdio/netbird/management/server/groups"
	"github.com/netbirdio/netbird/management/server/job"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/settings"
	nbstore "github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
	mgmtProto "github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/util"
)

type TestingT interface {
	require.TestingT
	Helper()
	Cleanup(func())
}

var (
	kaep = keepalive.EnforcementPolicy{
		MinTime:             15 * time.Second,
		PermitWithoutStream: true,
	}

	kasp = keepalive.ServerParameters{
		MaxConnectionIdle:     15 * time.Second,
		MaxConnectionAgeGrace: 5 * time.Second,
		Time:                  5 * time.Second,
		Timeout:               2 * time.Second,
	}
)

const (
	TestValidSetupKey = "A2C8E62B-38F5-4553-B31E-DD66C696CEBB"
)

// registerPeers registers peersNum peers on the management service and returns their Wireguard keys
func registerPeers(peersNum int, client mgmtProto.ManagementServiceClient) ([]*wgtypes.Key, error) {
	peers := []*wgtypes.Key{}
	for i := 0; i < peersNum; i++ {
		key, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return nil, err
		}

		_, err = loginPeerWithValidSetupKey(key, client)
		if err != nil {
			return nil, err
		}

		peers = append(peers, &key)
	}

	return peers, nil
}

// getServerKey gets Management Service Wireguard public key
func getServerKey(client mgmtProto.ManagementServiceClient) (*wgtypes.Key, error) {
	keyResp, err := client.GetServerKey(context.TODO(), &mgmtProto.Empty{})
	if err != nil {
		return nil, err
	}

	serverKey, err := wgtypes.ParseKey(keyResp.Key)
	if err != nil {
		return nil, err
	}

	return &serverKey, nil
}

func Test_SyncProtocol(t *testing.T) {
	dir := t.TempDir()
	mgmtServer, _, mgmtAddr, cleanup, err := startManagementForTest(t, "testdata/store_with_expired_peers.sql", &config.Config{
		Stuns: []*config.Host{{
			Proto: "udp",
			URI:   "stun:stun.netbird.io:3468",
		}},
		TURNConfig: &config.TURNConfig{
			TimeBasedCredentials: false,
			CredentialsTTL:       util.Duration{},
			Secret:               "whatever",
			Turns: []*config.Host{{
				Proto: "udp",
				URI:   "turn:stun.netbird.io:3468",
			}},
		},
		Signal: &config.Host{
			Proto: "http",
			URI:   "signal.netbird.io:10000",
		},
		Datadir:    dir,
		HttpConfig: nil,
	})
	defer cleanup()
	if err != nil {
		t.Fatal(err)
		return
	}
	defer mgmtServer.GracefulStop()

	client, clientConn, err := createRawClient(mgmtAddr)
	if err != nil {
		t.Fatal(err)
		return
	}

	defer clientConn.Close()

	// there are two peers already in the store, add two more
	peers, err := registerPeers(2, client)
	if err != nil {
		t.Fatal(err)
		return
	}

	serverKey, err := getServerKey(client)
	if err != nil {
		t.Fatal(err)
		return
	}

	// take the first registered peer as a base for the test. Total four.
	key := *peers[0]

	syncReq := &mgmtProto.SyncRequest{Meta: &mgmtProto.PeerSystemMeta{}}
	message, err := encryption.EncryptMessage(*serverKey, key, syncReq)
	if err != nil {
		t.Fatal(err)
		return
	}

	sync, err := client.Sync(context.TODO(), &mgmtProto.EncryptedMessage{
		WgPubKey: key.PublicKey().String(),
		Body:     message,
	})
	if err != nil {
		t.Fatal(err)
		return
	}

	resp := &mgmtProto.EncryptedMessage{}
	err = sync.RecvMsg(resp)
	if err != nil {
		t.Fatal(err)
		return
	}

	syncResp := &mgmtProto.SyncResponse{}
	err = encryption.DecryptMessage(*serverKey, key, resp.Body, syncResp)
	if err != nil {
		t.Fatal(err)
		return
	}

	netbirdConfig := syncResp.GetNetbirdConfig()
	if netbirdConfig == nil {
		t.Fatal("expecting SyncResponse to have non-nil NetbirdConfig")
	}

	if netbirdConfig.GetSignal() == nil {
		t.Fatal("expecting SyncResponse to have NetbirdConfig with non-nil Signal config")
	}

	expectedSignalConfig := &mgmtProto.HostConfig{
		Uri:      "signal.netbird.io:10000",
		Protocol: mgmtProto.HostConfig_HTTP,
	}

	if netbirdConfig.GetSignal().GetUri() != expectedSignalConfig.GetUri() {
		t.Fatalf("expecting SyncResponse to have NetbirdConfig with expected Signal URI: %v, actual: %v",
			expectedSignalConfig.GetUri(),
			netbirdConfig.GetSignal().GetUri())
	}

	if netbirdConfig.GetSignal().GetProtocol() != expectedSignalConfig.GetProtocol() {
		t.Fatalf("expecting SyncResponse to have NetbirdConfig with expected Signal Protocol: %v, actual: %v",
			expectedSignalConfig.GetProtocol().String(),
			netbirdConfig.GetSignal().GetProtocol())
	}

	expectedStunsConfig := &mgmtProto.HostConfig{
		Uri:      "stun:stun.netbird.io:3468",
		Protocol: mgmtProto.HostConfig_UDP,
	}

	if netbirdConfig.GetStuns()[0].GetUri() != expectedStunsConfig.GetUri() {
		t.Fatalf("expecting SyncResponse to have NetbirdConfig with expected STUN URI: %v, actual: %v",
			expectedStunsConfig.GetUri(),
			netbirdConfig.GetStuns()[0].GetUri())
	}

	if netbirdConfig.GetStuns()[0].GetProtocol() != expectedStunsConfig.GetProtocol() {
		t.Fatalf("expecting SyncResponse to have NetbirdConfig with expected STUN Protocol: %v, actual: %v",
			expectedStunsConfig.GetProtocol(),
			netbirdConfig.GetStuns()[0].GetProtocol())
	}

	expectedTRUNHost := &mgmtProto.HostConfig{
		Uri:      "turn:stun.netbird.io:3468",
		Protocol: mgmtProto.HostConfig_UDP,
	}

	if netbirdConfig.GetTurns()[0].GetHostConfig().GetUri() != expectedTRUNHost.GetUri() {
		t.Fatalf("expecting SyncResponse to have NetbirdConfig with expected TURN URI: %v, actual: %v",
			expectedTRUNHost.GetUri(),
			netbirdConfig.GetTurns()[0].GetHostConfig().GetUri())
	}

	if netbirdConfig.GetTurns()[0].GetHostConfig().GetProtocol() != expectedTRUNHost.GetProtocol() {
		t.Fatalf("expecting SyncResponse to have NetbirdConfig with expected TURN Protocol: %v, actual: %v",
			expectedTRUNHost.GetProtocol().String(),
			netbirdConfig.GetTurns()[0].GetHostConfig().GetProtocol())
	}

	// ensure backward compatibility

	if syncResp.GetRemotePeers() == nil {
		t.Fatal("expecting SyncResponse to have non-nil RemotePeers for backward compatibility")
	}

	if syncResp.GetPeerConfig() == nil {
		t.Fatal("expecting SyncResponse to have non-nil PeerConfig for backward compatibility")
	}

	// new field - NetworkMap
	networkMap := syncResp.GetNetworkMap()
	if networkMap == nil {
		t.Fatal("expecting SyncResponse to have non-nil NetworkMap")
	}

	if len(networkMap.GetRemotePeers()) != 4 {
		t.Fatalf("expecting SyncResponse to have NetworkMap with 3 remote peers, got %d", len(networkMap.GetRemotePeers()))
	}

	// expired peers come separately.
	if len(networkMap.GetOfflinePeers()) != 2 {
		t.Fatal("expecting SyncResponse to have NetworkMap with 2 offline peer")
	}

	expiredPeerPubKey := "RlSy2vzoG2HyMBTUImXOiVhCBiiBa5qD5xzMxkiFDW4="
	assert.True(t, slices.ContainsFunc(networkMap.GetOfflinePeers(), func(p *mgmtProto.RemotePeerConfig) bool {
		return p.WgPubKey == expiredPeerPubKey
	}))

	if networkMap.GetPeerConfig() == nil {
		t.Fatal("expecting SyncResponse to have NetworkMap with a non-nil PeerConfig")
	}

	expectedIPNet := net.IPNet{IP: net.ParseIP("100.64.0.0"), Mask: net.IPMask{255, 192, 0, 0}}
	ip, _, _ := net.ParseCIDR(networkMap.GetPeerConfig().GetAddress())
	if !expectedIPNet.Contains(ip) {
		t.Fatalf("expecting SyncResponse to have NetworkMap with a PeerConfig having valid IP address %s", networkMap.GetPeerConfig().GetAddress())
	}

	if networkMap.GetSerial() <= 0 {
		t.Fatalf("expecting SyncResponse to have NetworkMap with a positive Network CurrentSerial, actual %d", networkMap.GetSerial())
	}
}

func loginPeerWithValidSetupKey(key wgtypes.Key, client mgmtProto.ManagementServiceClient) (*mgmtProto.LoginResponse, error) {
	serverKey, err := getServerKey(client)
	if err != nil {
		return nil, err
	}

	meta := &mgmtProto.PeerSystemMeta{
		Hostname:       key.PublicKey().String(),
		GoOS:           runtime.GOOS,
		OS:             runtime.GOOS,
		Core:           "core",
		Platform:       "platform",
		Kernel:         "kernel",
		NetbirdVersion: "",
	}
	message, err := encryption.EncryptMessage(*serverKey, key, &mgmtProto.LoginRequest{SetupKey: TestValidSetupKey, Meta: meta})
	if err != nil {
		return nil, err
	}

	resp, err := client.Login(context.TODO(), &mgmtProto.EncryptedMessage{
		WgPubKey: key.PublicKey().String(),
		Body:     message,
	})
	if err != nil {
		return nil, err
	}

	loginResp := &mgmtProto.LoginResponse{}
	err = encryption.DecryptMessage(*serverKey, key, resp.Body, loginResp)
	if err != nil {
		return nil, err
	}

	return loginResp, nil
}

func startManagementForTest(t *testing.T, testFile string, config *config.Config) (*grpc.Server, *DefaultAccountManager, string, func(), error) {
	t.Helper()
	lis, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		return nil, nil, "", nil, err
	}
	s := grpc.NewServer(grpc.KeepaliveEnforcementPolicy(kaep), grpc.KeepaliveParams(kasp))

	dataDir := t.TempDir()
	store, cleanup, err := nbstore.NewTestStoreFromSQL(context.Background(), testFile, dataDir)
	if err != nil {
		t.Fatal(err)
	}

	eventStore := &activity.InMemoryEventStore{}

	ctx := context.WithValue(context.Background(), hook.ExecutionContextKey, hook.SystemSource) //nolint:staticcheck

	metrics, err := telemetry.NewDefaultAppMetrics(context.Background())
	require.NoError(t, err)

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	settingsMockManager := settings.NewMockManager(ctrl)
	settingsMockManager.
		EXPECT().
		GetSettings(gomock.Any(), gomock.Any(), gomock.Any()).
		AnyTimes().
		Return(&types.Settings{}, nil)
	settingsMockManager.
		EXPECT().
		GetExtraSettings(gomock.Any(), gomock.Any()).
		Return(&types.ExtraSettings{}, nil).
		AnyTimes()
	permissionsManager := permissions.NewManager(store)
	groupsManager := groups.NewManagerMock()
	peerLiveness := peerlivenesstest.NewStarted(t, store)
	peersManager := peers.NewManager(store, permissionsManager, peerLiveness)
	jobManager := job.NewJobManager(nil, store, peersManager)

	updateManager := update_channel.NewPeersUpdateManager(metrics)
	requestBuffer := NewAccountRequestBuffer(ctx, store)
	ephemeralMgr := manager.NewEphemeralManager(store, peers.NewManager(store, permissionsManager, peerLiveness))

	cacheStore, err := cache.NewStore(ctx, 100*time.Millisecond, 300*time.Millisecond, 100)
	if err != nil {
		cleanup()
		return nil, nil, "", cleanup, err
	}

	nmapStoreConfig, err := networkmapdb.NewNetworkMapDBStoreConfig().
		WithKind(nbstore.GetStoreEngineFromEnv()).
		WithSqliteDataDir(dataDir).
		WithPostgresDSNFromSQLStore(store).
		Finish()
	require.NoError(t, err)

	nmapDbStore, err := networkmapdbfactory.NewNetworkMapDBStore(
		context.Background(),
		nmapStoreConfig,
		MockIntegratedValidator{},
		settingsMockManager,
		nil,
		metrics.GetMeter(),
	)
	if err != nil {
		t.Fatalf("Failed to create networkmap db store: %v", err)
	}
	t.Cleanup(func() { _ = nmapDbStore.Store.Close() })

	networkMapController := controller.NewController(ctx, store, metrics, updateManager, requestBuffer, MockIntegratedValidator{}, settingsMockManager, "netbird.selfhosted", ephemeralMgr, config, nmapDbStore)
	accountManager, err := BuildManager(ctx, nil, store, networkMapController, jobManager, nil, "",
		eventStore, nil, false, MockIntegratedValidator{}, metrics, settingsMockManager, permissionsManager, false, cacheStore, peerLiveness)

	if err != nil {
		cleanup()
		return nil, nil, "", cleanup, err
	}
	storeCleanup := cleanup
	cleanup = func() {
		_ = peerLiveness.Release(context.Background())
		storeCleanup()
	}

	secretsManager, err := nbgrpc.NewTimeBasedAuthSecretsManager(updateManager, config.TURNConfig, config.Relay, settingsMockManager, groupsManager)
	if err != nil {
		cleanup()
		return nil, nil, "", cleanup, err
	}

	mgmtServer, err := nbgrpc.NewServer(config, accountManager, settingsMockManager, jobManager, secretsManager, metrics, nil, MockIntegratedValidator{}, networkMapController, nil, nil)
	if err != nil {
		return nil, nil, "", cleanup, err
	}
	mgmtProto.RegisterManagementServiceServer(s, mgmtServer)

	go func() {
		if err = s.Serve(lis); err != nil {
			t.Errorf("failed to serve: %v", err)
		}
	}()

	return s, accountManager, lis.Addr().String(), cleanup, nil
}

func createRawClient(addr string) (mgmtProto.ManagementServiceClient, *grpc.ClientConn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := grpc.DialContext(ctx, addr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithBlock(),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:    10 * time.Second,
			Timeout: 2 * time.Second,
		}))
	if err != nil {
		return nil, nil, err
	}

	return mgmtProto.NewManagementServiceClient(conn), conn, nil
}

func Test_SyncStatusRace(t *testing.T) {
	t.Skip()
	if os.Getenv("CI") == "true" {
		if os.Getenv("NETBIRD_STORE_ENGINE") == "postgres" {
			t.Skip("Skipping on CI and Postgres store")
		}
	}
	for i := 0; i < 500; i++ {
		t.Run(fmt.Sprintf("TestRun-%d", i), func(t *testing.T) {
			testSyncStatusRace(t)
		})
	}
}
func testSyncStatusRace(t *testing.T) {
	t.Helper()
	t.Skip()
	dir := t.TempDir()

	mgmtServer, am, mgmtAddr, cleanup, err := startManagementForTest(t, "testdata/store_with_expired_peers.sql", &config.Config{
		Stuns: []*config.Host{{
			Proto: "udp",
			URI:   "stun:stun.netbird.io:3468",
		}},
		TURNConfig: &config.TURNConfig{
			TimeBasedCredentials: false,
			CredentialsTTL:       util.Duration{},
			Secret:               "whatever",
			Turns: []*config.Host{{
				Proto: "udp",
				URI:   "turn:stun.netbird.io:3468",
			}},
		},
		Signal: &config.Host{
			Proto: "http",
			URI:   "signal.netbird.io:10000",
		},
		Datadir:    dir,
		HttpConfig: nil,
	})
	defer cleanup()
	if err != nil {
		t.Fatal(err)
		return
	}
	defer mgmtServer.GracefulStop()

	client, clientConn, err := createRawClient(mgmtAddr)
	if err != nil {
		t.Fatal(err)
		return
	}

	defer clientConn.Close()

	// there are two peers already in the store, add two more
	peers, err := registerPeers(2, client)
	if err != nil {
		t.Fatal(err)
		return
	}

	serverKey, err := getServerKey(client)
	if err != nil {
		t.Fatal(err)
		return
	}

	concurrentPeerKey2 := peers[1]
	t.Log("Public key of concurrent peer: ", concurrentPeerKey2.PublicKey().String())

	syncReq2 := &mgmtProto.SyncRequest{Meta: &mgmtProto.PeerSystemMeta{}}
	message2, err := encryption.EncryptMessage(*serverKey, *concurrentPeerKey2, syncReq2)
	if err != nil {
		t.Fatal(err)
		return
	}

	ctx2, cancelFunc2 := context.WithCancel(context.Background())

	sync2, err := client.Sync(ctx2, &mgmtProto.EncryptedMessage{
		WgPubKey: concurrentPeerKey2.PublicKey().String(),
		Body:     message2,
	})
	if err != nil {
		t.Fatal(err)
		return
	}

	resp2 := &mgmtProto.EncryptedMessage{}
	err = sync2.RecvMsg(resp2)
	if err != nil {
		t.Fatal(err)
		return
	}

	peerWithInvalidStatus := peers[0]
	t.Log("Public key of peer with invalid status: ", peerWithInvalidStatus.PublicKey().String())

	syncReq := &mgmtProto.SyncRequest{Meta: &mgmtProto.PeerSystemMeta{}}
	message, err := encryption.EncryptMessage(*serverKey, *peerWithInvalidStatus, syncReq)
	if err != nil {
		t.Fatal(err)
		return
	}

	ctx, cancelFunc := context.WithCancel(context.Background())

	// client.
	sync, err := client.Sync(ctx, &mgmtProto.EncryptedMessage{
		WgPubKey: peerWithInvalidStatus.PublicKey().String(),
		Body:     message,
	})
	if err != nil {
		t.Fatal(err)
		return
	}

	// take the first registered peer as a base for the test. Total four.

	resp := &mgmtProto.EncryptedMessage{}
	err = sync.RecvMsg(resp)
	if err != nil {
		t.Fatal(err)
		return
	}

	cancelFunc2()
	time.Sleep(1 * time.Millisecond)
	cancelFunc()
	time.Sleep(10 * time.Millisecond)

	ctx, cancelFunc = context.WithCancel(context.Background())
	defer cancelFunc()
	sync, err = client.Sync(ctx, &mgmtProto.EncryptedMessage{
		WgPubKey: peerWithInvalidStatus.PublicKey().String(),
		Body:     message,
	})
	if err != nil {
		t.Fatal(err)
		return
	}

	resp = &mgmtProto.EncryptedMessage{}
	err = sync.RecvMsg(resp)
	if err != nil {
		t.Fatal(err)
		return
	}

	time.Sleep(10 * time.Millisecond)
	peer, err := am.Store.GetPeerByPeerPubKey(context.Background(), nbstore.LockingStrengthNone, peerWithInvalidStatus.PublicKey().String())
	if err != nil {
		t.Fatal(err)
		return
	}
	if !peer.Status.Connected {
		t.Fatal("Peer should be connected")
	}
}

func Test_LoginPerformance(t *testing.T) {
	t.Skip()
	if os.Getenv("CI") == "true" || runtime.GOOS == "windows" {
		t.Skip("Skipping test on CI or Windows")
	}

	t.Setenv("NETBIRD_STORE_ENGINE", "sqlite")

	benchCases := []struct {
		name     string
		peers    int
		accounts int
	}{
		// {"XXS", 5, 1},
		// {"XS", 10, 1},
		// {"S", 100, 1},
		// {"M", 250, 1},
		// {"L", 500, 1},
		// {"XL", 750, 1},
		{"XXL", 5000, 1},
	}

	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)

	for _, bc := range benchCases {
		t.Run(bc.name, func(t *testing.T) {
			t.Helper()
			dir := t.TempDir()

			mgmtServer, am, _, cleanup, err := startManagementForTest(t, "testdata/store_with_expired_peers.sql", &config.Config{
				Stuns: []*config.Host{{
					Proto: "udp",
					URI:   "stun:stun.netbird.io:3468",
				}},
				TURNConfig: &config.TURNConfig{
					TimeBasedCredentials: false,
					CredentialsTTL:       util.Duration{},
					Secret:               "whatever",
					Turns: []*config.Host{{
						Proto: "udp",
						URI:   "turn:stun.netbird.io:3468",
					}},
				},
				Signal: &config.Host{
					Proto: "http",
					URI:   "signal.netbird.io:10000",
				},
				Datadir:    dir,
				HttpConfig: nil,
			})
			defer cleanup()
			if err != nil {
				t.Fatal(err)
				return
			}
			defer mgmtServer.GracefulStop()

			t.Logf("management setup complete, start registering peers")

			var counter int32
			var counterStart int32
			var wgAccount sync.WaitGroup
			var mu sync.Mutex
			messageCalls := []func() error{}
			for j := 0; j < bc.accounts; j++ {
				wgAccount.Add(1)
				var wgPeer sync.WaitGroup
				go func(j int, counter *int32, counterStart *int32) {
					defer wgAccount.Done()

					account, err := createAccount(am, fmt.Sprintf("account-%d", j), fmt.Sprintf("user-%d", j), fmt.Sprintf("domain-%d", j))
					if err != nil {
						t.Logf("account creation failed: %v", err)
						return
					}

					setupKey, err := am.CreateSetupKey(context.Background(), account.Id, fmt.Sprintf("key-%d", j), types.SetupKeyReusable, time.Hour, nil, 0, fmt.Sprintf("user-%d", j), false, false)
					if err != nil {
						t.Logf("error creating setup key: %v", err)
						return
					}

					startTime := time.Now()
					for i := 0; i < bc.peers; i++ {
						wgPeer.Add(1)
						key, err := wgtypes.GeneratePrivateKey()
						if err != nil {
							t.Logf("failed to generate key: %v", err)
							return
						}

						meta := &mgmtProto.PeerSystemMeta{
							Hostname:       key.PublicKey().String(),
							GoOS:           runtime.GOOS,
							OS:             runtime.GOOS,
							Core:           "core",
							Platform:       "platform",
							Kernel:         "kernel",
							NetbirdVersion: "",
						}

						peerLogin := types.PeerLogin{
							WireGuardPubKey: key.String(),
							SSHKey:          "random",
							Meta: nbpeer.PeerSystemMeta{
								Hostname:           meta.GetHostname(),
								GoOS:               meta.GetGoOS(),
								Kernel:             meta.GetKernel(),
								Platform:           meta.GetPlatform(),
								OS:                 meta.GetOS(),
								OSVersion:          meta.GetOSVersion(),
								WtVersion:          meta.GetNetbirdVersion(),
								UIVersion:          meta.GetUiVersion(),
								KernelVersion:      meta.GetKernelVersion(),
								SystemSerialNumber: meta.GetSysSerialNumber(),
								SystemProductName:  meta.GetSysProductName(),
								SystemManufacturer: meta.GetSysManufacturer(),
								Environment: nbpeer.Environment{
									Cloud:    meta.GetEnvironment().GetCloud(),
									Platform: meta.GetEnvironment().GetPlatform(),
								},
								Flags: nbpeer.Flags{
									RosenpassEnabled:      meta.GetFlags().GetRosenpassEnabled(),
									RosenpassPermissive:   meta.GetFlags().GetRosenpassPermissive(),
									ServerSSHAllowed:      meta.GetFlags().GetServerSSHAllowed(),
									ServerVNCAllowed:      meta.GetFlags().GetServerVNCAllowed(),
									DisableClientRoutes:   meta.GetFlags().GetDisableClientRoutes(),
									DisableServerRoutes:   meta.GetFlags().GetDisableServerRoutes(),
									DisableDNS:            meta.GetFlags().GetDisableDNS(),
									DisableFirewall:       meta.GetFlags().GetDisableFirewall(),
									BlockLANAccess:        meta.GetFlags().GetBlockLANAccess(),
									BlockInbound:          meta.GetFlags().GetBlockInbound(),
									LazyConnectionEnabled: meta.GetFlags().GetLazyConnectionEnabled(),
								},
							},
							SetupKey:     setupKey.Key,
							ConnectionIP: net.IP{1, 1, 1, 1},
						}

						login := func() error {
							_, _, _, _, err = am.LoginPeer(context.Background(), peerLogin)
							if err != nil {
								t.Logf("failed to login peer: %v", err)
								return err
							}
							atomic.AddInt32(counter, 1)
							if *counter%100 == 0 {
								t.Logf("finished %d login calls", *counter)
							}
							return nil
						}

						mu.Lock()
						messageCalls = append(messageCalls, login)
						mu.Unlock()

						go func(peerLogin types.PeerLogin, counterStart *int32) {
							defer wgPeer.Done()
							_, _, _, _, err = am.LoginPeer(context.Background(), peerLogin)
							if err != nil {
								t.Logf("failed to login peer: %v", err)
								return
							}

							atomic.AddInt32(counterStart, 1)
							if *counterStart%100 == 0 {
								t.Logf("registered %d peers", *counterStart)
							}
						}(peerLogin, counterStart)

					}
					wgPeer.Wait()

					t.Logf("Time for registration: %s", time.Since(startTime))
				}(j, &counter, &counterStart)
			}

			wgAccount.Wait()

			t.Logf("prepared %d login calls", len(messageCalls))
			testLoginPerformance(t, messageCalls)

		})
	}
}

func testLoginPerformance(t *testing.T, loginCalls []func() error) {
	t.Helper()
	wgSetup := sync.WaitGroup{}
	startChan := make(chan struct{})

	wgDone := sync.WaitGroup{}
	durations := []time.Duration{}
	l := sync.Mutex{}

	for i, function := range loginCalls {
		wgSetup.Add(1)
		wgDone.Add(1)
		go func(function func() error, i int) {
			defer wgDone.Done()
			wgSetup.Done()

			<-startChan
			start := time.Now()

			err := function()
			if err != nil {
				t.Logf("Error: %v", err)
				return
			}

			duration := time.Since(start)
			l.Lock()
			durations = append(durations, duration)
			l.Unlock()
		}(function, i)
	}

	wgSetup.Wait()
	t.Logf("starting login calls")
	close(startChan)
	wgDone.Wait()
	var tMin, tMax, tSum time.Duration
	for i, d := range durations {
		if i == 0 {
			tMin = d
			tMax = d
			tSum = d
			continue
		}
		if d < tMin {
			tMin = d
		}
		if d > tMax {
			tMax = d
		}
		tSum += d
	}
	tAvg := tSum / time.Duration(len(durations))
	t.Logf("Min: %v, Max: %v, Avg: %v", tMin, tMax, tAvg)
}

type expireOnConnectController struct {
	peerliveness.Controller
	store nbstore.Store
	once  sync.Once
	err   error
}

func (c *expireOnConnectController) Connect(ctx context.Context, accountID, peerID string, session int64) (bool, error) {
	updated, err := c.Controller.Connect(ctx, accountID, peerID, session)
	if err != nil {
		return updated, err
	}

	c.once.Do(func() {
		peer, getErr := c.store.GetPeerByID(ctx, nbstore.LockingStrengthNone, accountID, peerID)
		if getErr != nil {
			c.err = getErr
			return
		}
		peer.Status.LoginExpired = true
		c.err = c.store.SavePeerStatus(ctx, accountID, peerID, *peer.Status)
	})
	return updated, err
}

func Test_SyncRejectsPeerExpiredWhileConnecting(t *testing.T) {
	mgmtServer, am, mgmtAddr, cleanup, err := startManagementForTest(t, "testdata/store_with_expired_peers.sql", &config.Config{
		Datadir: t.TempDir(),
	})
	defer cleanup()
	require.NoError(t, err)
	defer mgmtServer.GracefulStop()

	client, clientConn, err := createRawClient(mgmtAddr)
	require.NoError(t, err)
	defer clientConn.Close()

	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	_, err = loginPeerWithValidSetupKey(key, client)
	require.NoError(t, err)

	serverKey, err := getServerKey(client)
	require.NoError(t, err)

	decorated := &expireOnConnectController{Controller: am.peerLiveness, store: am.Store}
	am.peerLiveness = decorated

	message, err := encryption.EncryptMessage(*serverKey, key, &mgmtProto.SyncRequest{Meta: &mgmtProto.PeerSystemMeta{}})
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sync, err := client.Sync(ctx, &mgmtProto.EncryptedMessage{
		WgPubKey: key.PublicKey().String(),
		Body:     message,
	})
	require.NoError(t, err)

	resp := &mgmtProto.EncryptedMessage{}
	for err == nil {
		err = sync.RecvMsg(resp)
	}
	require.Equal(t, codes.PermissionDenied, status.Code(err), "sync stream ended with: %v", err)
	require.NoError(t, decorated.err)

	peer, err := am.Store.GetPeerByPeerPubKey(context.Background(), nbstore.LockingStrengthNone, key.PublicKey().String())
	require.NoError(t, err)
	require.True(t, peer.Status.LoginExpired)
	require.Eventually(t, func() bool {
		peer, err = am.Store.GetPeerByPeerPubKey(context.Background(), nbstore.LockingStrengthNone, key.PublicKey().String())
		return err == nil && !peer.Status.Connected
	}, 5*time.Second, 50*time.Millisecond)
}

type updateOnConnectController struct {
	peerliveness.Controller
	am     *DefaultAccountManager
	once   sync.Once
	serial uint64
	err    error
}

func (c *updateOnConnectController) Connect(ctx context.Context, accountID, peerID string, session int64) (bool, error) {
	updated, err := c.Controller.Connect(ctx, accountID, peerID, session)
	if err != nil {
		return updated, err
	}

	c.once.Do(func() {
		if c.err = c.am.Store.IncrementNetworkSerial(ctx, accountID); c.err != nil {
			return
		}
		network, getErr := c.am.Store.GetAccountNetwork(ctx, nbstore.LockingStrengthNone, accountID)
		if getErr != nil {
			c.err = getErr
			return
		}
		c.serial = network.CurrentSerial()
		c.err = c.am.networkMapController.UpdateAffectedPeers(ctx, accountID, []string{peerID}, types.UpdateReason{Resource: types.UpdateResourcePolicy, Operation: types.UpdateOperationDelete})
	})
	return updated, err
}

func Test_SyncDeliversChangeMadeWhileConnecting(t *testing.T) {
	mgmtServer, am, mgmtAddr, cleanup, err := startManagementForTest(t, "testdata/store_with_expired_peers.sql", &config.Config{
		Datadir: t.TempDir(),
	})
	defer cleanup()
	require.NoError(t, err)
	defer mgmtServer.Stop()

	client, clientConn, err := createRawClient(mgmtAddr)
	require.NoError(t, err)
	defer clientConn.Close()

	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	_, err = loginPeerWithValidSetupKey(key, client)
	require.NoError(t, err)

	serverKey, err := getServerKey(client)
	require.NoError(t, err)

	decorated := &updateOnConnectController{Controller: am.peerLiveness, am: am}
	am.peerLiveness = decorated

	message, err := encryption.EncryptMessage(*serverKey, key, &mgmtProto.SyncRequest{Meta: &mgmtProto.PeerSystemMeta{}})
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sync, err := client.Sync(ctx, &mgmtProto.EncryptedMessage{
		WgPubKey: key.PublicKey().String(),
		Body:     message,
	})
	require.NoError(t, err)

	resp := &mgmtProto.EncryptedMessage{}
	require.NoError(t, sync.RecvMsg(resp))
	syncResp := &mgmtProto.SyncResponse{}
	require.NoError(t, encryption.DecryptMessage(*serverKey, key, resp.Body, syncResp))

	require.NoError(t, decorated.err)
	require.NotZero(t, decorated.serial)
	require.GreaterOrEqual(t, syncResp.GetNetworkMap().GetSerial(), decorated.serial, "the change made while connecting must reach the peer")
}

type settingsCountingStore struct {
	nbstore.Store
	reads atomic.Int32
}

func (s *settingsCountingStore) GetAccountSettings(ctx context.Context, lockStrength nbstore.LockingStrength, accountID string) (*types.Settings, error) {
	s.reads.Add(1)
	return s.Store.GetAccountSettings(ctx, lockStrength, accountID)
}

func Test_LoginAndSyncReuseRequestSettings(t *testing.T) {
	mgmtServer, am, mgmtAddr, cleanup, err := startManagementForTest(t, "testdata/store_with_expired_peers.sql", &config.Config{
		Datadir: t.TempDir(),
	})
	defer cleanup()
	require.NoError(t, err)
	defer mgmtServer.GracefulStop()

	client, clientConn, err := createRawClient(mgmtAddr)
	require.NoError(t, err)
	defer clientConn.Close()

	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	_, err = loginPeerWithValidSetupKey(key, client)
	require.NoError(t, err)

	counting := &settingsCountingStore{Store: am.Store}
	am.Store = counting

	_, err = loginPeerWithValidSetupKey(key, client)
	require.NoError(t, err)
	require.Zero(t, counting.reads.Load(), "login must not read settings through the account manager")

	serverKey, err := getServerKey(client)
	require.NoError(t, err)
	message, err := encryption.EncryptMessage(*serverKey, key, &mgmtProto.SyncRequest{Meta: &mgmtProto.PeerSystemMeta{}})
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sync, err := client.Sync(ctx, &mgmtProto.EncryptedMessage{WgPubKey: key.PublicKey().String(), Body: message})
	require.NoError(t, err)
	require.NoError(t, sync.RecvMsg(&mgmtProto.EncryptedMessage{}))

	require.Eventually(t, func() bool {
		peer, err := counting.GetPeerByPeerPubKey(context.Background(), nbstore.LockingStrengthNone, key.PublicKey().String())
		return err == nil && peer.Status.Connected
	}, 5*time.Second, 50*time.Millisecond)
	require.Zero(t, counting.reads.Load(), "sync must not read settings through the account manager")
}

// A Sync stream that asks for the aligned heartbeat gets the clamped period
// in the peer config of its first response. A stream without the
// capability gets no aligned config.
func Test_SyncAlignedHeartbeatAnswer(t *testing.T) {
	mgmtServer, _, mgmtAddr, cleanup, err := startManagementForTest(t, "testdata/store_with_expired_peers.sql", &config.Config{
		Datadir: t.TempDir(),
	})
	defer cleanup()
	require.NoError(t, err)
	defer mgmtServer.GracefulStop()

	client, clientConn, err := createRawClient(mgmtAddr)
	require.NoError(t, err)
	defer clientConn.Close()
	serverKey, err := getServerKey(client)
	require.NoError(t, err)

	firstResponse := func(t *testing.T, req *mgmtProto.SyncRequest) *mgmtProto.SyncResponse {
		t.Helper()
		key, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)
		_, err = loginPeerWithValidSetupKey(key, client)
		require.NoError(t, err)
		message, err := encryption.EncryptMessage(*serverKey, key, req)
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		t.Cleanup(cancel)
		sync, err := client.Sync(ctx, &mgmtProto.EncryptedMessage{WgPubKey: key.PublicKey().String(), Body: message})
		require.NoError(t, err)
		encrypted := &mgmtProto.EncryptedMessage{}
		require.NoError(t, sync.RecvMsg(encrypted))
		resp := &mgmtProto.SyncResponse{}
		require.NoError(t, encryption.DecryptMessage(*serverKey, key, encrypted.Body, resp))
		return resp
	}

	aligned := firstResponse(t, &mgmtProto.SyncRequest{
		Meta: &mgmtProto.PeerSystemMeta{
			Capabilities: []mgmtProto.PeerCapability{mgmtProto.PeerCapability_PeerCapabilityAlignedHeartbeat},
		},
		AlignedHeartbeat: &mgmtProto.AlignedHeartbeatRequest{PeriodSeconds: 1},
	})
	for name, cfg := range map[string]*mgmtProto.AlignedHeartbeatConfig{
		"top level":   aligned.GetPeerConfig().GetAlignedHeartbeat(),
		"network map": aligned.GetNetworkMap().GetPeerConfig().GetAlignedHeartbeat(),
	} {
		require.NotNil(t, cfg, "%s peer config must carry the aligned answer", name)
		require.True(t, cfg.GetEnabled(), "%s: enabled", name)
		require.Equal(t, uint32(30), cfg.GetPeriodSeconds(), "%s: the 1 s request is clamped to 30 s", name)
	}

	stock := firstResponse(t, &mgmtProto.SyncRequest{
		Meta:             &mgmtProto.PeerSystemMeta{},
		AlignedHeartbeat: &mgmtProto.AlignedHeartbeatRequest{PeriodSeconds: 60},
	})
	require.NotNil(t, stock.GetPeerConfig(), "the stock response has a peer config")
	require.Nil(t, stock.GetPeerConfig().GetAlignedHeartbeat(), "no capability, no aligned answer")
	require.Nil(t, stock.GetNetworkMap().GetPeerConfig().GetAlignedHeartbeat(), "no capability, no aligned answer in the network map")
}
