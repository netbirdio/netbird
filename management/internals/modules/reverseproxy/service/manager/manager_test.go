package manager

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/mock/gomock"

	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/proxy"
	proxymanager "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/proxy/manager"
	rpservice "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/activity"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	"github.com/netbirdio/netbird/management/server/mock_server"
	resourcetypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/management/status"
)

func testCacheStore(t *testing.T) nbcache.Store {
	t.Helper()
	s, err := nbcache.NewStore(context.Background(), 30*time.Minute, 10*time.Minute, 100)
	require.NoError(t, err)
	return s
}

func TestInitializeServiceForCreate(t *testing.T) {
	ctx := context.Background()
	accountID := "test-account"

	t.Run("successful initialization without cluster deriver", func(t *testing.T) {
		mgr := &Manager{
			clusterDeriver: nil,
		}

		service := &rpservice.Service{
			Domain: "example.com",
			Auth:   rpservice.AuthConfig{},
		}

		err := mgr.initializeServiceForCreate(ctx, accountID, service)

		assert.NoError(t, err)
		assert.Equal(t, accountID, service.AccountID)
		assert.Empty(t, service.ProxyCluster, "proxy cluster should be empty when no deriver")
		assert.NotEmpty(t, service.ID, "service ID should be initialized")
		assert.NotEmpty(t, service.SessionPrivateKey, "session private key should be generated")
		assert.NotEmpty(t, service.SessionPublicKey, "session public key should be generated")
	})

	t.Run("verifies session keys are different", func(t *testing.T) {
		mgr := &Manager{
			clusterDeriver: nil,
		}

		service1 := &rpservice.Service{Domain: "test1.com", Auth: rpservice.AuthConfig{}}
		service2 := &rpservice.Service{Domain: "test2.com", Auth: rpservice.AuthConfig{}}

		err1 := mgr.initializeServiceForCreate(ctx, accountID, service1)
		err2 := mgr.initializeServiceForCreate(ctx, accountID, service2)

		assert.NoError(t, err1)
		assert.NoError(t, err2)
		assert.NotEqual(t, service1.SessionPrivateKey, service2.SessionPrivateKey, "private keys should be unique")
		assert.NotEqual(t, service1.SessionPublicKey, service2.SessionPublicKey, "public keys should be unique")
	})
}

func TestCheckDomainAvailable(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name             string
		domain           string
		excludeServiceID string
		setupMock        func(*store.MockStore)
		expectedError    bool
		errorType        status.Type
	}{
		{
			name:             "domain available - not found",
			domain:           "available.com",
			excludeServiceID: "",
			setupMock: func(ms *store.MockStore) {
				ms.EXPECT().
					GetServiceByDomain(ctx, "available.com").
					Return(nil, status.Errorf(status.NotFound, "not found"))
			},
			expectedError: false,
		},
		{
			name:             "domain already exists",
			domain:           "exists.com",
			excludeServiceID: "",
			setupMock: func(ms *store.MockStore) {
				ms.EXPECT().
					GetServiceByDomain(ctx, "exists.com").
					Return(&rpservice.Service{ID: "existing-id", Domain: "exists.com"}, nil)
			},
			expectedError: true,
			errorType:     status.AlreadyExists,
		},
		{
			name:             "domain exists but excluded (same ID)",
			domain:           "exists.com",
			excludeServiceID: "service-123",
			setupMock: func(ms *store.MockStore) {
				ms.EXPECT().
					GetServiceByDomain(ctx, "exists.com").
					Return(&rpservice.Service{ID: "service-123", Domain: "exists.com"}, nil)
			},
			expectedError: false,
		},
		{
			name:             "domain exists with different ID",
			domain:           "exists.com",
			excludeServiceID: "service-456",
			setupMock: func(ms *store.MockStore) {
				ms.EXPECT().
					GetServiceByDomain(ctx, "exists.com").
					Return(&rpservice.Service{ID: "service-123", Domain: "exists.com"}, nil)
			},
			expectedError: true,
			errorType:     status.AlreadyExists,
		},
		{
			name:             "store error (non-NotFound)",
			domain:           "error.com",
			excludeServiceID: "",
			setupMock: func(ms *store.MockStore) {
				ms.EXPECT().
					GetServiceByDomain(ctx, "error.com").
					Return(nil, errors.New("database error"))
			},
			expectedError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockStore := store.NewMockStore(ctrl)
			tt.setupMock(mockStore)

			mgr := &Manager{}
			err := mgr.checkDomainAvailable(ctx, mockStore, tt.domain, tt.excludeServiceID)

			if tt.expectedError {
				require.Error(t, err)
				if tt.errorType != 0 {
					sErr, ok := status.FromError(err)
					require.True(t, ok, "error should be a status error")
					assert.Equal(t, tt.errorType, sErr.Type())
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestCheckDomainAvailable_EdgeCases(t *testing.T) {
	ctx := context.Background()

	t.Run("empty domain", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockStore := store.NewMockStore(ctrl)
		mockStore.EXPECT().
			GetServiceByDomain(ctx, "").
			Return(nil, status.Errorf(status.NotFound, "not found"))

		mgr := &Manager{}
		err := mgr.checkDomainAvailable(ctx, mockStore, "", "")

		assert.NoError(t, err)
	})

	t.Run("empty exclude ID with existing service", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockStore := store.NewMockStore(ctrl)
		mockStore.EXPECT().
			GetServiceByDomain(ctx, "test.com").
			Return(&rpservice.Service{ID: "some-id", Domain: "test.com"}, nil)

		mgr := &Manager{}
		err := mgr.checkDomainAvailable(ctx, mockStore, "test.com", "")

		assert.Error(t, err)
		sErr, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, status.AlreadyExists, sErr.Type())
	})

	t.Run("nil existing service with nil error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockStore := store.NewMockStore(ctrl)
		mockStore.EXPECT().
			GetServiceByDomain(ctx, "nil.com").
			Return(nil, nil)

		mgr := &Manager{}
		err := mgr.checkDomainAvailable(ctx, mockStore, "nil.com", "")

		assert.NoError(t, err)
	})
}

func networkSerial(t *testing.T, s store.Store, accountID string) uint64 {
	t.Helper()
	account, err := s.GetAccount(context.Background(), accountID)
	require.NoError(t, err)
	return account.Network.Serial
}

func TestPersistNewService(t *testing.T) {
	ctx := context.Background()
	accountID := "test-account"

	t.Run("successful service creation with no targets", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockStore := store.NewMockStore(ctrl)
		service := &rpservice.Service{
			ID:      "service-123",
			Domain:  "new.com",
			Targets: []*rpservice.Target{},
		}

		// Mock ExecuteInTransaction to execute the function immediately
		mockStore.EXPECT().
			ExecuteInTransaction(ctx, gomock.Any()).
			DoAndReturn(func(ctx context.Context, fn func(store.Store) error) error {
				// Create another mock for the transaction
				txMock := store.NewMockStore(ctrl)
				txMock.EXPECT().
					GetServiceByDomain(ctx, "new.com").
					Return(nil, status.Errorf(status.NotFound, "not found"))
				txMock.EXPECT().
					CreateService(ctx, service).
					Return(nil)
				txMock.EXPECT().
					IncrementNetworkSerial(ctx, accountID).
					Return(nil)

				return fn(txMock)
			})

		mgr := &Manager{store: mockStore}
		err := mgr.persistNewService(ctx, accountID, service)

		assert.NoError(t, err)
	})

	t.Run("domain already exists", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockStore := store.NewMockStore(ctrl)
		service := &rpservice.Service{
			ID:      "service-123",
			Domain:  "existing.com",
			Targets: []*rpservice.Target{},
		}

		mockStore.EXPECT().
			ExecuteInTransaction(ctx, gomock.Any()).
			DoAndReturn(func(ctx context.Context, fn func(store.Store) error) error {
				txMock := store.NewMockStore(ctrl)
				txMock.EXPECT().
					GetServiceByDomain(ctx, "existing.com").
					Return(&rpservice.Service{ID: "other-id", Domain: "existing.com"}, nil)

				return fn(txMock)
			})

		mgr := &Manager{store: mockStore}
		err := mgr.persistNewService(ctx, accountID, service)

		require.Error(t, err)
		sErr, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, status.AlreadyExists, sErr.Type())
	})
}

func TestPreserveExistingAuthSecrets(t *testing.T) {
	mgr := &Manager{}

	t.Run("preserve password when empty", func(t *testing.T) {
		existing := &rpservice.Service{
			Auth: rpservice.AuthConfig{
				PasswordAuth: &rpservice.PasswordAuthConfig{
					Enabled:  true,
					Password: "hashed-password",
				},
			},
		}

		updated := &rpservice.Service{
			Auth: rpservice.AuthConfig{
				PasswordAuth: &rpservice.PasswordAuthConfig{
					Enabled:  true,
					Password: "",
				},
			},
		}

		mgr.preserveExistingAuthSecrets(updated, existing)

		assert.Equal(t, existing.Auth.PasswordAuth, updated.Auth.PasswordAuth)
	})

	t.Run("preserve pin when empty", func(t *testing.T) {
		existing := &rpservice.Service{
			Auth: rpservice.AuthConfig{
				PinAuth: &rpservice.PINAuthConfig{
					Enabled: true,
					Pin:     "hashed-pin",
				},
			},
		}

		updated := &rpservice.Service{
			Auth: rpservice.AuthConfig{
				PinAuth: &rpservice.PINAuthConfig{
					Enabled: true,
					Pin:     "",
				},
			},
		}

		mgr.preserveExistingAuthSecrets(updated, existing)

		assert.Equal(t, existing.Auth.PinAuth, updated.Auth.PinAuth)
	})

	t.Run("do not preserve when password is provided", func(t *testing.T) {
		existing := &rpservice.Service{
			Auth: rpservice.AuthConfig{
				PasswordAuth: &rpservice.PasswordAuthConfig{
					Enabled:  true,
					Password: "old-password",
				},
			},
		}

		updated := &rpservice.Service{
			Auth: rpservice.AuthConfig{
				PasswordAuth: &rpservice.PasswordAuthConfig{
					Enabled:  true,
					Password: "new-password",
				},
			},
		}

		mgr.preserveExistingAuthSecrets(updated, existing)

		assert.Equal(t, "new-password", updated.Auth.PasswordAuth.Password)
		assert.NotEqual(t, existing.Auth.PasswordAuth, updated.Auth.PasswordAuth)
	})
}

func TestPreserveServiceMetadata(t *testing.T) {
	mgr := &Manager{}

	existing := &rpservice.Service{
		Meta: rpservice.Meta{
			CertificateIssuedAt: func() *time.Time { t := time.Now(); return &t }(),
			Status:              "active",
		},
		SessionPrivateKey: "private-key",
		SessionPublicKey:  "public-key",
	}

	updated := &rpservice.Service{
		Domain: "updated.com",
	}

	mgr.preserveServiceMetadata(updated, existing)

	assert.Equal(t, existing.Meta, updated.Meta)
	assert.Equal(t, existing.SessionPrivateKey, updated.SessionPrivateKey)
	assert.Equal(t, existing.SessionPublicKey, updated.SessionPublicKey)
}

func TestDeletePeerService_SourcePeerValidation(t *testing.T) {
	ctx := context.Background()
	accountID := "test-account"
	ownerPeerID := "peer-owner"
	otherPeerID := "peer-other"
	serviceID := "service-123"

	testPeer := &nbpeer.Peer{
		ID:   ownerPeerID,
		Name: "test-peer",
		IP:   netip.MustParseAddr("100.64.0.1"),
		IPv6: netip.MustParseAddr("fd00::1"),
	}

	newEphemeralService := func() *rpservice.Service {
		return &rpservice.Service{
			ID:         serviceID,
			AccountID:  accountID,
			Name:       "test-service",
			Domain:     "test.example.com",
			Source:     rpservice.SourceEphemeral,
			SourcePeer: ownerPeerID,
		}
	}

	newPermanentService := func() *rpservice.Service {
		return &rpservice.Service{
			ID:        serviceID,
			AccountID: accountID,
			Name:      "api-service",
			Domain:    "api.example.com",
			Source:    rpservice.SourcePermanent,
		}
	}

	newProxyServer := func(t *testing.T) *nbgrpc.ProxyServiceServer {
		t.Helper()
		tokenStore := nbgrpc.NewOneTimeTokenStore(context.Background(), testCacheStore(t))
		singleUseStore := nbgrpc.NewSingleUseStore(context.Background(), testCacheStore(t))
		srv := nbgrpc.NewProxyServiceServer(nil, tokenStore, singleUseStore, nbgrpc.ProxyOIDCConfig{}, nil, nil, nil, nil, nil)
		return srv
	}

	t.Run("owner peer can delete own service", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		var storedActivity activity.Activity
		mockStore := store.NewMockStore(ctrl)
		mockAccountMgr := &mock_server.MockAccountManager{
			StoreEventFunc: func(_ context.Context, _, _, _ string, activityID activity.ActivityDescriber, _ map[string]any) {
				storedActivity = activityID.(activity.Activity)
			},
			UpdateAccountPeersFunc: func(_ context.Context, _ string, _ types.UpdateReason) {},
		}

		mockStore.EXPECT().
			ExecuteInTransaction(ctx, gomock.Any()).
			DoAndReturn(func(ctx context.Context, fn func(store.Store) error) error {
				txMock := store.NewMockStore(ctrl)
				txMock.EXPECT().
					GetServiceByID(ctx, store.LockingStrengthUpdate, accountID, serviceID).
					Return(newEphemeralService(), nil)
				txMock.EXPECT().
					DeleteServiceTargets(ctx, accountID, serviceID).
					Return(nil)
				txMock.EXPECT().
					DeleteService(ctx, accountID, serviceID).
					Return(nil)
				txMock.EXPECT().
					IncrementNetworkSerial(ctx, accountID).
					Return(nil)
				return fn(txMock)
			})
		mockStore.EXPECT().
			GetPeerByID(ctx, store.LockingStrengthNone, accountID, ownerPeerID).
			Return(testPeer, nil)

		mgr := &Manager{
			store:          mockStore,
			accountManager: mockAccountMgr,
			proxyController: func() proxy.Controller {
				c, err := proxymanager.NewGRPCController(newProxyServer(t), noop.NewMeterProvider().Meter(""))
				require.NoError(t, err)
				return c
			}(),
		}

		err := mgr.deletePeerService(ctx, accountID, ownerPeerID, serviceID, activity.PeerServiceUnexposed)
		require.NoError(t, err)
		assert.Equal(t, activity.PeerServiceUnexposed, storedActivity, "should store unexposed activity")
	})

	t.Run("different peer cannot delete service", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockStore := store.NewMockStore(ctrl)

		mockStore.EXPECT().
			ExecuteInTransaction(ctx, gomock.Any()).
			DoAndReturn(func(ctx context.Context, fn func(store.Store) error) error {
				txMock := store.NewMockStore(ctrl)
				txMock.EXPECT().
					GetServiceByID(ctx, store.LockingStrengthUpdate, accountID, serviceID).
					Return(newEphemeralService(), nil)
				return fn(txMock)
			})

		mgr := &Manager{
			store: mockStore,
		}

		err := mgr.deletePeerService(ctx, accountID, otherPeerID, serviceID, activity.PeerServiceUnexposed)
		require.Error(t, err)

		sErr, ok := status.FromError(err)
		require.True(t, ok, "should be a status error")
		assert.Equal(t, status.PermissionDenied, sErr.Type(), "should be permission denied")
		assert.Contains(t, err.Error(), "another peer")
	})

	t.Run("cannot delete API-created service", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockStore := store.NewMockStore(ctrl)

		mockStore.EXPECT().
			ExecuteInTransaction(ctx, gomock.Any()).
			DoAndReturn(func(ctx context.Context, fn func(store.Store) error) error {
				txMock := store.NewMockStore(ctrl)
				txMock.EXPECT().
					GetServiceByID(ctx, store.LockingStrengthUpdate, accountID, serviceID).
					Return(newPermanentService(), nil)
				return fn(txMock)
			})

		mgr := &Manager{
			store: mockStore,
		}

		err := mgr.deletePeerService(ctx, accountID, ownerPeerID, serviceID, activity.PeerServiceUnexposed)
		require.Error(t, err)

		sErr, ok := status.FromError(err)
		require.True(t, ok, "should be a status error")
		assert.Equal(t, status.PermissionDenied, sErr.Type(), "should be permission denied")
		assert.Contains(t, err.Error(), "API-created")
	})

	t.Run("expire uses correct activity code", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		var storedActivity activity.Activity
		mockStore := store.NewMockStore(ctrl)
		mockAccountMgr := &mock_server.MockAccountManager{
			StoreEventFunc: func(_ context.Context, _, _, _ string, activityID activity.ActivityDescriber, _ map[string]any) {
				storedActivity = activityID.(activity.Activity)
			},
			UpdateAccountPeersFunc: func(_ context.Context, _ string, _ types.UpdateReason) {},
		}

		mockStore.EXPECT().
			ExecuteInTransaction(ctx, gomock.Any()).
			DoAndReturn(func(ctx context.Context, fn func(store.Store) error) error {
				txMock := store.NewMockStore(ctrl)
				txMock.EXPECT().
					GetServiceByID(ctx, store.LockingStrengthUpdate, accountID, serviceID).
					Return(newEphemeralService(), nil)
				txMock.EXPECT().
					DeleteServiceTargets(ctx, accountID, serviceID).
					Return(nil)
				txMock.EXPECT().
					DeleteService(ctx, accountID, serviceID).
					Return(nil)
				txMock.EXPECT().
					IncrementNetworkSerial(ctx, accountID).
					Return(nil)
				return fn(txMock)
			})
		mockStore.EXPECT().
			GetPeerByID(ctx, store.LockingStrengthNone, accountID, ownerPeerID).
			Return(testPeer, nil)

		mgr := &Manager{
			store:          mockStore,
			accountManager: mockAccountMgr,
			proxyController: func() proxy.Controller {
				c, err := proxymanager.NewGRPCController(newProxyServer(t), noop.NewMeterProvider().Meter(""))
				require.NoError(t, err)
				return c
			}(),
		}

		err := mgr.deletePeerService(ctx, accountID, ownerPeerID, serviceID, activity.PeerServiceExposeExpired)
		require.NoError(t, err)
		assert.Equal(t, activity.PeerServiceExposeExpired, storedActivity, "should store expired activity")
	})

	t.Run("event meta includes peer info", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		var storedMeta map[string]any
		mockStore := store.NewMockStore(ctrl)
		mockAccountMgr := &mock_server.MockAccountManager{
			StoreEventFunc: func(_ context.Context, _, _, _ string, _ activity.ActivityDescriber, meta map[string]any) {
				storedMeta = meta
			},
			UpdateAccountPeersFunc: func(_ context.Context, _ string, _ types.UpdateReason) {},
		}

		mockStore.EXPECT().
			ExecuteInTransaction(ctx, gomock.Any()).
			DoAndReturn(func(ctx context.Context, fn func(store.Store) error) error {
				txMock := store.NewMockStore(ctrl)
				txMock.EXPECT().
					GetServiceByID(ctx, store.LockingStrengthUpdate, accountID, serviceID).
					Return(newEphemeralService(), nil)
				txMock.EXPECT().
					DeleteServiceTargets(ctx, accountID, serviceID).
					Return(nil)
				txMock.EXPECT().
					DeleteService(ctx, accountID, serviceID).
					Return(nil)
				txMock.EXPECT().
					IncrementNetworkSerial(ctx, accountID).
					Return(nil)
				return fn(txMock)
			})
		mockStore.EXPECT().
			GetPeerByID(ctx, store.LockingStrengthNone, accountID, ownerPeerID).
			Return(testPeer, nil)

		mgr := &Manager{
			store:          mockStore,
			accountManager: mockAccountMgr,
			proxyController: func() proxy.Controller {
				c, err := proxymanager.NewGRPCController(newProxyServer(t), noop.NewMeterProvider().Meter(""))
				require.NoError(t, err)
				return c
			}(),
		}

		err := mgr.deletePeerService(ctx, accountID, ownerPeerID, serviceID, activity.PeerServiceUnexposed)
		require.NoError(t, err)
		require.NotNil(t, storedMeta)
		assert.Equal(t, "test-peer", storedMeta["peer_name"], "meta should contain peer name")
		assert.Equal(t, "100.64.0.1", storedMeta["peer_ip"], "meta should contain peer IP")
		assert.Equal(t, "test-service", storedMeta["name"], "meta should contain service name")
		assert.Equal(t, "test.example.com", storedMeta["domain"], "meta should contain service domain")
	})
}

// testClusterDeriver is a minimal ClusterDeriver that returns a fixed domain list.
type testClusterDeriver struct {
	domains []string
}

func (d *testClusterDeriver) DeriveClusterFromDomain(_ context.Context, _, domain string) (string, error) {
	return "test-cluster", nil
}

func (d *testClusterDeriver) GetClusterDomains() []string {
	return d.domains
}

func (d *testClusterDeriver) ValidateServiceDomain(context.Context, store.Store, string, string, string) error {
	return nil
}

const (
	testAccountID = "test-account"
	testPeerID    = "test-peer-1"
	testGroupID   = "test-group-1"
	testUserID    = "test-user"
)

// setupIntegrationTest creates a real SQLite store with seeded test data for integration tests.
func setupIntegrationTest(t *testing.T) (*Manager, store.Store) {
	t.Helper()

	ctx := context.Background()
	testStore, cleanup, err := store.NewTestStoreFromSQL(ctx, "", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)

	//nolint:staticcheck
	err = testStore.SaveAccount(ctx, &types.Account{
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

	permsMgr := permissions.NewManager(testStore)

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

	tokenStore := nbgrpc.NewOneTimeTokenStore(ctx, testCacheStore(t))
	singleUseStore := nbgrpc.NewSingleUseStore(ctx, testCacheStore(t))
	proxySrv := nbgrpc.NewProxyServiceServer(nil, tokenStore, singleUseStore, nbgrpc.ProxyOIDCConfig{}, nil, nil, nil, nil, nil)

	proxyController, err := proxymanager.NewGRPCController(proxySrv, noop.NewMeterProvider().Meter(""))
	require.NoError(t, err)

	mgr := &Manager{
		store:              testStore,
		accountManager:     accountMgr,
		permissionsManager: permsMgr,
		proxyController:    proxyController,
		clusterDeriver: &testClusterDeriver{
			domains: []string{"test.netbird.io"},
		},
	}
	mgr.exposeReaper = &exposeReaper{manager: mgr}

	return mgr, testStore
}

func Test_validateExposePermission(t *testing.T) {
	ctx := context.Background()

	t.Run("allowed when peer is in expose group", func(t *testing.T) {
		mgr, _ := setupIntegrationTest(t)
		err := mgr.validateExposePermission(ctx, testAccountID, testPeerID)
		assert.NoError(t, err)
	})

	t.Run("denied when peer is not in expose group", func(t *testing.T) {
		mgr, testStore := setupIntegrationTest(t)

		// Add a peer that is NOT in the expose group
		otherPeerID := "other-peer"
		err := testStore.AddPeerToAccount(ctx, &nbpeer.Peer{
			ID:        otherPeerID,
			AccountID: testAccountID,
			Key:       "other-key",
			DNSLabel:  "other-peer",
			Name:      "other-peer",
			IP:        netip.MustParseAddr("100.64.0.2"),
			IPv6:      netip.MustParseAddr("fd00::2"),
			Status:    &nbpeer.PeerStatus{LastSeen: time.Now()},
			Meta:      nbpeer.PeerSystemMeta{Hostname: "other-peer"},
		})
		require.NoError(t, err)

		err = mgr.validateExposePermission(ctx, testAccountID, otherPeerID)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not in an allowed expose group")
	})

	t.Run("denied when expose is disabled", func(t *testing.T) {
		mgr, testStore := setupIntegrationTest(t)

		// Disable peer expose
		s, err := testStore.GetAccountSettings(ctx, store.LockingStrengthNone, testAccountID)
		require.NoError(t, err)
		s.PeerExposeEnabled = false
		err = testStore.SaveAccountSettings(ctx, testAccountID, s)
		require.NoError(t, err)

		err = mgr.validateExposePermission(ctx, testAccountID, testPeerID)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not enabled")
	})

	t.Run("disallowed when no groups configured", func(t *testing.T) {
		mgr, testStore := setupIntegrationTest(t)

		// Enable expose with empty groups — no groups configured means no peer is allowed
		s, err := testStore.GetAccountSettings(ctx, store.LockingStrengthNone, testAccountID)
		require.NoError(t, err)
		s.PeerExposeGroups = []string{}
		err = testStore.SaveAccountSettings(ctx, testAccountID, s)
		require.NoError(t, err)

		err = mgr.validateExposePermission(ctx, testAccountID, testPeerID)
		assert.Error(t, err)
	})

	t.Run("error when store returns error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockStore := store.NewMockStore(ctrl)
		mockStore.EXPECT().GetAccountSettings(gomock.Any(), gomock.Any(), testAccountID).Return(nil, errors.New("store error"))
		mgr := &Manager{store: mockStore}
		err := mgr.validateExposePermission(ctx, testAccountID, testPeerID)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "get account settings")
	})
}

func TestCreateServiceFromPeer(t *testing.T) {
	ctx := context.Background()

	t.Run("creates service with random domain", func(t *testing.T) {
		mgr, testStore := setupIntegrationTest(t)

		req := &rpservice.ExposeServiceRequest{
			Port: 8080,
			Mode: "http",
		}

		resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, req)
		require.NoError(t, err)
		assert.NotEmpty(t, resp.ServiceName, "service name should be generated")
		assert.Contains(t, resp.Domain, "test.netbird.io", "domain should use cluster domain")
		assert.NotEmpty(t, resp.ServiceURL, "service URL should be set")

		// Verify service is persisted in store
		persisted, err := testStore.GetServiceByDomain(ctx, resp.Domain)
		require.NoError(t, err)
		assert.Equal(t, resp.Domain, persisted.Domain)
		assert.Equal(t, rpservice.SourceEphemeral, persisted.Source, "source should be ephemeral")
		assert.Equal(t, testPeerID, persisted.SourcePeer, "source peer should be set")
		assert.NotNil(t, persisted.Meta.LastRenewedAt, "last renewed should be set")
		assert.Equal(t, uint64(1), networkSerial(t, testStore, testAccountID), "network serial should be incremented")
	})

	t.Run("creates service with custom domain", func(t *testing.T) {
		mgr, _ := setupIntegrationTest(t)

		req := &rpservice.ExposeServiceRequest{
			Port:   80,
			Mode:   "http",
			Domain: "example.com",
		}

		resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, req)
		require.NoError(t, err)
		assert.Contains(t, resp.Domain, "example.com", "should use the provided domain")
	})

	t.Run("validates expose permission internally", func(t *testing.T) {
		mgr, testStore := setupIntegrationTest(t)

		// Disable peer expose
		s, err := testStore.GetAccountSettings(ctx, store.LockingStrengthNone, testAccountID)
		require.NoError(t, err)
		s.PeerExposeEnabled = false
		err = testStore.SaveAccountSettings(ctx, testAccountID, s)
		require.NoError(t, err)

		req := &rpservice.ExposeServiceRequest{
			Port: 8080,
			Mode: "http",
		}

		_, err = mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, req)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not enabled")
	})

	t.Run("validates request fields", func(t *testing.T) {
		mgr, _ := setupIntegrationTest(t)

		req := &rpservice.ExposeServiceRequest{
			Port: 0,
			Mode: "http",
		}

		_, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, req)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "port")
	})
}

func TestCreateServiceFromPeer_TargetHost(t *testing.T) {
	ctx := context.Background()

	t.Run("empty host keeps existing peer target", func(t *testing.T) {
		mgr, testStore := setupIntegrationTest(t)

		resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
			Port: 8080,
			Mode: "http",
		})
		require.NoError(t, err)
		assert.Empty(t, resp.TargetHost, "default expose must not echo a target host")

		svc, err := testStore.GetServiceByDomain(ctx, resp.Domain)
		require.NoError(t, err)
		require.Len(t, svc.Targets, 1)
		assert.Equal(t, rpservice.TargetTypePeer, svc.Targets[0].TargetType, "default target type is the exposing peer")
		assert.Equal(t, testPeerID, svc.Targets[0].TargetId, "default target id is the exposing peer")
		assert.Empty(t, svc.Targets[0].Host, "default host stays empty for lookup")
		assert.False(t, svc.Targets[0].HostPinned, "default expose does not pin the host")
		assert.Equal(t, uint16(8080), svc.Targets[0].Port)
		require.NoError(t, svc.Validate(), "default expose target must pass service validation")

		require.NoError(t, mgr.replaceHostByLookup(ctx, testAccountID, svc))
		assert.Equal(t, "100.64.0.1", svc.Targets[0].Host, "empty expose host is filled with the peer overlay IP")
	})

	t.Run("set host produces remote peer target", func(t *testing.T) {
		mgr, testStore := setupIntegrationTest(t)
		addTargetHostPeer(t, testStore, true)

		resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
			Port:       8080,
			Mode:       "http",
			TargetHost: targetHostPeerLabel,
		})
		require.NoError(t, err)
		assert.Equal(t, targetHostPeerLabel, resp.TargetHost, "applied target host must be echoed")

		svc, err := testStore.GetServiceByDomain(ctx, resp.Domain)
		require.NoError(t, err)
		require.Len(t, svc.Targets, 1)
		assert.Equal(t, targetHostPeerLabel, svc.Targets[0].Host)
		assert.True(t, svc.Targets[0].HostPinned, "supplied target host is pinned against lookup")
		assert.Equal(t, rpservice.TargetTypePeer, svc.Targets[0].TargetType)
		assert.Equal(t, testPeerID, svc.Targets[0].TargetId)
		assert.Equal(t, uint16(8080), svc.Targets[0].Port)
		require.NoError(t, svc.Validate(), "remote host target must pass service validation")

		require.NoError(t, mgr.replaceHostByLookup(ctx, testAccountID, svc))
		assert.Equal(t, targetHostPeerLabel, svc.Targets[0].Host, "ephemeral target host must survive lookup")
	})

	t.Run("peer reachable under policy accepted by IP", func(t *testing.T) {
		mgr, testStore := setupIntegrationTest(t)
		addTargetHostPeer(t, testStore, true)

		resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
			Port:       8080,
			Mode:       "http",
			TargetHost: targetHostPeerIP,
		})
		require.NoError(t, err)
		assert.Equal(t, targetHostPeerIP, resp.TargetHost, "a peer the exposer may reach is accepted")
	})

	t.Run("own overlay IP accepted", func(t *testing.T) {
		mgr, _ := setupIntegrationTest(t)

		_, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
			Port:       8080,
			Mode:       "http",
			TargetHost: "100.64.0.1",
		})
		require.NoError(t, err)
	})

	t.Run("peer outside exposer policies rejected", func(t *testing.T) {
		mgr, testStore := setupIntegrationTest(t)
		// Peer B exists but no policy lets the exposing peer reach it, so
		// naming it as the target must not borrow the proxy's access.
		addTargetHostPeer(t, testStore, false)

		for _, host := range []string{targetHostPeerIP, targetHostPeerLabel} {
			_, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
				Port:       8080,
				Mode:       "http",
				TargetHost: host,
			})
			require.Error(t, err, "host %s", host)
			sErr, ok := status.FromError(err)
			require.True(t, ok, "error for %s must be a status error", host)
			assert.Equal(t, status.PermissionDenied, sErr.Type(), "unreachable peer %s must be denied", host)
		}

		services, err := testStore.GetAccountServices(ctx, store.LockingStrengthNone, testAccountID)
		require.NoError(t, err)
		assert.Empty(t, services, "a denied expose must not persist a service")
	})

	t.Run("unknown name rejected", func(t *testing.T) {
		mgr, _ := setupIntegrationTest(t)

		_, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
			Port:       8080,
			Mode:       "http",
			TargetHost: "other-service",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not reachable by the exposing peer")
	})

	t.Run("invalid host rejected", func(t *testing.T) {
		mgr, _ := setupIntegrationTest(t)

		_, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
			Port:       8080,
			Mode:       "http",
			TargetHost: "http://other-service",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "scheme")
	})

	t.Run("loopback host rejected", func(t *testing.T) {
		mgr, _ := setupIntegrationTest(t)

		_, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
			Port:       8080,
			Mode:       "http",
			TargetHost: "127.0.0.1",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "loopback")
	})
}

const (
	targetHostPeerID    = "test-peer-2"
	targetHostPeerIP    = "100.64.0.2"
	targetHostPeerLabel = "peer-b"
	targetHostGroupID   = "test-group-2"
)

// addTargetHostPeer adds a second peer in its own group. With allow set, a
// policy lets the expose group reach that group.
func addTargetHostPeer(t *testing.T, testStore store.Store, allow bool) {
	t.Helper()
	ctx := context.Background()

	require.NoError(t, testStore.AddPeerToAccount(ctx, &nbpeer.Peer{
		ID:        targetHostPeerID,
		AccountID: testAccountID,
		Key:       "test-key-2",
		DNSLabel:  targetHostPeerLabel,
		Name:      targetHostPeerLabel,
		IP:        netip.MustParseAddr(targetHostPeerIP),
		Status:    &nbpeer.PeerStatus{Connected: true, LastSeen: time.Now()},
		Meta:      nbpeer.PeerSystemMeta{Hostname: targetHostPeerLabel},
	}))
	require.NoError(t, testStore.CreateGroup(ctx, &types.Group{
		ID:        targetHostGroupID,
		AccountID: testAccountID,
		Name:      "Target Group",
	}))
	require.NoError(t, testStore.AddPeerToGroup(ctx, testAccountID, targetHostPeerID, targetHostGroupID))

	if !allow {
		return
	}
	require.NoError(t, testStore.CreatePolicy(ctx, &types.Policy{
		ID:        "test-policy-target",
		AccountID: testAccountID,
		Name:      "expose to target",
		Enabled:   true,
		Rules: []*types.PolicyRule{{
			ID:           "test-rule-target",
			PolicyID:     "test-policy-target",
			Enabled:      true,
			Action:       types.PolicyTrafficActionAccept,
			Protocol:     types.PolicyRuleProtocolALL,
			Sources:      []string{testGroupID},
			Destinations: []string{targetHostGroupID},
		}},
	}))
}

func TestReplaceHostByLookup_PreservesEphemeralTargetHost(t *testing.T) {
	ctrl := gomock.NewController(t)
	mgr := &Manager{store: store.NewMockStore(ctrl)}
	svc := &rpservice.Service{
		Source: rpservice.SourceEphemeral,
		Targets: []*rpservice.Target{
			{
				TargetId:   testPeerID,
				TargetType: rpservice.TargetTypePeer,
				Host:       "other-service",
				HostPinned: true,
				Port:       8080,
			},
		},
	}

	require.NoError(t, mgr.replaceHostByLookup(context.Background(), testAccountID, svc))
	assert.Equal(t, "other-service", svc.Targets[0].Host, "ephemeral remote host must not be replaced with the peer IP")
}

func TestReplaceHostByLookup_OverwritesUnpinnedDerivedHost(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockStore := store.NewMockStore(ctrl)
	mgr := &Manager{store: mockStore}
	svc := &rpservice.Service{
		Source: rpservice.SourceEphemeral,
		Targets: []*rpservice.Target{
			{
				TargetId:   testPeerID,
				TargetType: rpservice.TargetTypePeer,
				Host:       "100.64.0.1",
				Port:       8080,
			},
		},
	}

	mockStore.EXPECT().
		GetPeerByID(gomock.Any(), store.LockingStrengthNone, testAccountID, testPeerID).
		Return(&nbpeer.Peer{ID: testPeerID, IP: netip.MustParseAddr("100.64.0.9")}, nil)

	require.NoError(t, mgr.replaceHostByLookup(context.Background(), testAccountID, svc))
	assert.Equal(t, "100.64.0.9", svc.Targets[0].Host, "a derived overlay IP must follow later peer IP changes")
}

func TestReplaceHostByLookup_ReadModifyWriteKeepsFollowingPeer(t *testing.T) {
	ctx := context.Background()
	mgr, testStore := setupIntegrationTest(t)

	resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
		Port: 8080,
		Mode: "http",
	})
	require.NoError(t, err)

	svc, err := testStore.GetServiceByDomain(ctx, resp.Domain)
	require.NoError(t, err)
	require.NoError(t, mgr.replaceHostByLookup(ctx, testAccountID, svc))
	assert.Equal(t, "100.64.0.1", svc.Targets[0].Host)

	require.NoError(t, testStore.UpdateService(ctx, svc), "persist the lookup-filled host as a read-modify-write would")

	peer, err := testStore.GetPeerByID(ctx, store.LockingStrengthNone, testAccountID, testPeerID)
	require.NoError(t, err)
	peer.IP = netip.MustParseAddr("100.64.0.9")
	require.NoError(t, testStore.SavePeer(ctx, testAccountID, peer))

	reloaded, err := testStore.GetServiceByDomain(ctx, resp.Domain)
	require.NoError(t, err)
	assert.Equal(t, "100.64.0.1", reloaded.Targets[0].Host, "the derived IP was persisted by the read-modify-write")
	assert.False(t, reloaded.Targets[0].HostPinned, "read-modify-write must not mark a derived host as pinned")

	require.NoError(t, mgr.replaceHostByLookup(ctx, testAccountID, reloaded))
	assert.Equal(t, "100.64.0.9", reloaded.Targets[0].Host, "unpinned host must follow the peer after a later IP change")
}

func TestExposeServiceRequestValidate(t *testing.T) {
	tests := []struct {
		name    string
		req     rpservice.ExposeServiceRequest
		wantErr string
	}{
		{
			name:    "valid http request",
			req:     rpservice.ExposeServiceRequest{Port: 8080, Mode: "http"},
			wantErr: "",
		},
		{
			name:    "https mode rejected",
			req:     rpservice.ExposeServiceRequest{Port: 443, Mode: "https", Pin: "123456"},
			wantErr: "unsupported mode",
		},
		{
			name:    "port zero rejected",
			req:     rpservice.ExposeServiceRequest{Port: 0, Mode: "http"},
			wantErr: "port must be between 1 and 65535",
		},
		{
			name:    "unsupported mode",
			req:     rpservice.ExposeServiceRequest{Port: 80, Mode: "ftp"},
			wantErr: "unsupported mode",
		},
		{
			name:    "invalid pin format",
			req:     rpservice.ExposeServiceRequest{Port: 80, Mode: "http", Pin: "abc"},
			wantErr: "invalid pin",
		},
		{
			name:    "pin too short",
			req:     rpservice.ExposeServiceRequest{Port: 80, Mode: "http", Pin: "12345"},
			wantErr: "invalid pin",
		},
		{
			name:    "valid 6-digit pin",
			req:     rpservice.ExposeServiceRequest{Port: 80, Mode: "http", Pin: "000000"},
			wantErr: "",
		},
		{
			name:    "empty user group name",
			req:     rpservice.ExposeServiceRequest{Port: 80, Mode: "http", UserGroups: []string{"valid", ""}},
			wantErr: "user group name cannot be empty",
		},
		{
			name:    "invalid name prefix",
			req:     rpservice.ExposeServiceRequest{Port: 80, Mode: "http", NamePrefix: "INVALID"},
			wantErr: "invalid name prefix",
		},
		{
			name:    "valid name prefix",
			req:     rpservice.ExposeServiceRequest{Port: 80, Mode: "http", NamePrefix: "my-service"},
			wantErr: "",
		},
		{
			name:    "valid target host",
			req:     rpservice.ExposeServiceRequest{Port: 80, Mode: "http", TargetHost: "other-service"},
			wantErr: "",
		},
		{
			name:    "target host with scheme",
			req:     rpservice.ExposeServiceRequest{Port: 80, Mode: "http", TargetHost: "http://other-service"},
			wantErr: "scheme",
		},
		{
			name:    "target host with port",
			req:     rpservice.ExposeServiceRequest{Port: 80, Mode: "http", TargetHost: "other-service:8080"},
			wantErr: "port",
		},
		{
			name:    "loopback target host",
			req:     rpservice.ExposeServiceRequest{Port: 80, Mode: "http", TargetHost: "127.0.0.1"},
			wantErr: "loopback",
		},
		{
			name:    "localhost trailing-dot target host",
			req:     rpservice.ExposeServiceRequest{Port: 80, Mode: "http", TargetHost: "localhost."},
			wantErr: "loopback",
		},
		{
			name:    "malformed target host",
			req:     rpservice.ExposeServiceRequest{Port: 80, Mode: "http", TargetHost: "foo:bar:baz"},
			wantErr: "not a valid hostname",
		},
		{
			name:    "empty after trim target host",
			req:     rpservice.ExposeServiceRequest{Port: 80, Mode: "http", TargetHost: "   "},
			wantErr: "empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.req.Validate()
			if tt.wantErr == "" {
				assert.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
			}
		})
	}

	t.Run("nil receiver", func(t *testing.T) {
		var req *rpservice.ExposeServiceRequest
		err := req.Validate()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "request cannot be nil")
	})
}

func TestDeleteServiceFromPeer_ByDomain(t *testing.T) {
	ctx := context.Background()

	t.Run("deletes service by domain", func(t *testing.T) {
		mgr, testStore := setupIntegrationTest(t)

		// First create a service
		req := &rpservice.ExposeServiceRequest{
			Port: 8080,
			Mode: "http",
		}
		resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, req)
		require.NoError(t, err)

		svcID := resolveServiceIDByDomain(t, testStore, resp.Domain)
		err = mgr.deleteServiceFromPeer(ctx, testAccountID, testPeerID, svcID, false)
		require.NoError(t, err)

		// Verify service is deleted
		_, err = testStore.GetServiceByDomain(ctx, resp.Domain)
		require.Error(t, err, "service should be deleted")
	})

	t.Run("expire uses correct activity", func(t *testing.T) {
		mgr, testStore := setupIntegrationTest(t)

		req := &rpservice.ExposeServiceRequest{
			Port: 8080,
			Mode: "http",
		}
		resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, req)
		require.NoError(t, err)

		svcID := resolveServiceIDByDomain(t, testStore, resp.Domain)
		err = mgr.deleteServiceFromPeer(ctx, testAccountID, testPeerID, svcID, true)
		require.NoError(t, err)
	})
}

func TestStopServiceFromPeer(t *testing.T) {
	ctx := context.Background()

	t.Run("stops service by domain", func(t *testing.T) {
		mgr, testStore := setupIntegrationTest(t)

		req := &rpservice.ExposeServiceRequest{
			Port: 8080,
			Mode: "http",
		}
		resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, req)
		require.NoError(t, err)

		svcID := resolveServiceIDByDomain(t, testStore, resp.Domain)
		err = mgr.StopServiceFromPeer(ctx, testAccountID, testPeerID, svcID)
		require.NoError(t, err)

		_, err = testStore.GetServiceByDomain(ctx, resp.Domain)
		require.Error(t, err, "service should be deleted")
	})
}

func TestDeleteService_DeletesEphemeralExpose(t *testing.T) {
	ctx := context.Background()
	mgr, testStore := setupIntegrationTest(t)

	resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
		Port: 8080,
		Mode: "http",
	})
	require.NoError(t, err)

	count, err := mgr.store.CountEphemeralServicesByPeer(ctx, store.LockingStrengthNone, testAccountID, testPeerID)
	require.NoError(t, err)
	assert.Equal(t, int64(1), count, "one ephemeral service should exist after create")

	svc, err := testStore.GetServiceByDomain(ctx, resp.Domain)
	require.NoError(t, err)

	serial := networkSerial(t, testStore, testAccountID)
	err = mgr.DeleteService(ctx, testAccountID, testUserID, svc.ID)
	require.NoError(t, err)
	assert.Equal(t, serial+1, networkSerial(t, testStore, testAccountID), "network serial should be incremented")

	count, err = mgr.store.CountEphemeralServicesByPeer(ctx, store.LockingStrengthNone, testAccountID, testPeerID)
	require.NoError(t, err)
	assert.Equal(t, int64(0), count, "ephemeral service should be deleted after API delete")

	_, err = mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
		Port: 9090,
		Mode: "http",
	})
	assert.NoError(t, err, "new expose should succeed after API delete")
}

func TestDeleteAllServices_DeletesEphemeralExposes(t *testing.T) {
	ctx := context.Background()
	mgr, testStore := setupIntegrationTest(t)

	for i := range 3 {
		_, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
			Port: uint16(8080 + i),
			Mode: "http",
		})
		require.NoError(t, err)
	}

	count, err := mgr.store.CountEphemeralServicesByPeer(ctx, store.LockingStrengthNone, testAccountID, testPeerID)
	require.NoError(t, err)
	assert.Equal(t, int64(3), count, "all ephemeral services should exist")

	serial := networkSerial(t, testStore, testAccountID)
	err = mgr.DeleteAllServices(ctx, testAccountID, testUserID)
	require.NoError(t, err)
	assert.Equal(t, serial+1, networkSerial(t, testStore, testAccountID), "network serial should be incremented")

	count, err = mgr.store.CountEphemeralServicesByPeer(ctx, store.LockingStrengthNone, testAccountID, testPeerID)
	require.NoError(t, err)
	assert.Equal(t, int64(0), count, "all ephemeral services should be deleted after DeleteAllServices")
}

func TestRenewServiceFromPeer(t *testing.T) {
	ctx := context.Background()

	t.Run("renews tracked expose", func(t *testing.T) {
		mgr, testStore := setupIntegrationTest(t)

		resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
			Port: 8080,
			Mode: "http",
		})
		require.NoError(t, err)

		svcID := resolveServiceIDByDomain(t, testStore, resp.Domain)
		err = mgr.RenewServiceFromPeer(ctx, testAccountID, testPeerID, svcID)
		require.NoError(t, err)
	})

	t.Run("fails for untracked domain", func(t *testing.T) {
		mgr, _ := setupIntegrationTest(t)
		err := mgr.RenewServiceFromPeer(ctx, testAccountID, testPeerID, "nonexistent-service-id")
		require.Error(t, err)
	})
}

func TestGetGroupIDsFromNames(t *testing.T) {
	ctx := context.Background()

	t.Run("resolves group names to IDs", func(t *testing.T) {
		mgr, _ := setupIntegrationTest(t)
		ids, err := mgr.getGroupIDsFromNames(ctx, testAccountID, []string{"Expose Group"})
		require.NoError(t, err)
		require.Len(t, ids, 1, "should return exactly one group ID")
		assert.Equal(t, testGroupID, ids[0])
	})

	t.Run("returns error for unknown group", func(t *testing.T) {
		mgr, _ := setupIntegrationTest(t)
		_, err := mgr.getGroupIDsFromNames(ctx, testAccountID, []string{"nonexistent"})
		require.Error(t, err)
	})

	t.Run("returns error for empty group list", func(t *testing.T) {
		mgr, _ := setupIntegrationTest(t)
		_, err := mgr.getGroupIDsFromNames(ctx, testAccountID, []string{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no group names provided")
	})
}

func TestDeleteService_DeletesTargets(t *testing.T) {
	ctx := context.Background()
	accountID := "test-account"
	userID := "test-user"

	sqlStore, err := store.NewStore(ctx, types.SqliteStoreEngine, t.TempDir(), nil, false)
	require.NoError(t, err)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockPerms := permissions.NewMockManager(ctrl)
	mockAcct := account.NewMockManager(ctrl)

	tokenStore := nbgrpc.NewOneTimeTokenStore(ctx, testCacheStore(t))
	singleUseStore := nbgrpc.NewSingleUseStore(ctx, testCacheStore(t))
	proxySrv := nbgrpc.NewProxyServiceServer(nil, tokenStore, singleUseStore, nbgrpc.ProxyOIDCConfig{}, nil, nil, nil, nil, nil)

	proxyController, err := proxymanager.NewGRPCController(proxySrv, noop.NewMeterProvider().Meter(""))
	require.NoError(t, err)

	mgr := &Manager{
		store:              sqlStore,
		permissionsManager: mockPerms,
		accountManager:     mockAcct,
		proxyController:    proxyController,
	}

	service := &rpservice.Service{
		ID:           "service-1",
		AccountID:    accountID,
		Domain:       "test.example.com",
		ProxyCluster: "cluster1",
		Enabled:      true,
		Targets: []*rpservice.Target{
			{AccountID: accountID, ServiceID: "service-1", TargetType: rpservice.TargetTypePeer, TargetId: "peer-1"},
			{AccountID: accountID, ServiceID: "service-1", TargetType: rpservice.TargetTypePeer, TargetId: "peer-2"},
			{AccountID: accountID, ServiceID: "service-1", TargetType: rpservice.TargetTypePeer, TargetId: "peer-3"},
		},
	}

	err = sqlStore.CreateService(ctx, service)
	require.NoError(t, err)

	retrievedService, err := sqlStore.GetServiceByID(ctx, store.LockingStrengthNone, accountID, service.ID)
	require.NoError(t, err)
	require.Len(t, retrievedService.Targets, 3, "Service should have 3 targets before deletion")

	mockPerms.EXPECT().
		ValidateUserPermissions(ctx, accountID, userID, modules.Services, operations.Delete).
		Return(true, ctx, nil)
	mockAcct.EXPECT().
		StoreEvent(ctx, userID, service.ID, accountID, activity.ServiceDeleted, gomock.Any())
	mockAcct.EXPECT().
		UpdateAccountPeers(ctx, accountID, gomock.Any())

	err = mgr.DeleteService(ctx, accountID, userID, service.ID)
	require.NoError(t, err)

	_, err = sqlStore.GetServiceByID(ctx, store.LockingStrengthNone, accountID, service.ID)
	require.Error(t, err)
	s, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.NotFound, s.Type())

	targets, err := sqlStore.GetTargetsByServiceID(ctx, store.LockingStrengthNone, accountID, service.ID)
	require.NoError(t, err)
	assert.Len(t, targets, 0, "All targets should be deleted when service is deleted")
}

func TestDeleteExpiredPeerService_DeletesTargets(t *testing.T) {
	ctx := context.Background()
	mgr, testStore := setupIntegrationTest(t)

	resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
		Port: 8080,
		Mode: "http",
	})
	require.NoError(t, err)

	svcID := resolveServiceIDByDomain(t, testStore, resp.Domain)

	targets, err := testStore.GetTargetsByServiceID(ctx, store.LockingStrengthNone, testAccountID, svcID)
	require.NoError(t, err)
	require.Len(t, targets, 1, "ephemeral peer-exposed service should have exactly one persisted target before reaping")

	expireEphemeralService(t, testStore, testAccountID, resp.Domain)
	serial := networkSerial(t, testStore, testAccountID)
	err = mgr.deleteExpiredPeerService(ctx, testAccountID, testPeerID, svcID)
	require.NoError(t, err)
	assert.Equal(t, serial+1, networkSerial(t, testStore, testAccountID), "network serial should be incremented")

	_, err = testStore.GetServiceByDomain(ctx, resp.Domain)
	require.Error(t, err, "expired peer-exposed service should be deleted")
	s, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.NotFound, s.Type())

	targets, err = testStore.GetTargetsByServiceID(ctx, store.LockingStrengthNone, testAccountID, svcID)
	require.NoError(t, err)
	assert.Len(t, targets, 0, "orphaned target rows must be deleted when an expired peer-exposed service is reaped")
}

func TestDeleteServiceFromPeer_DeletesTargets(t *testing.T) {
	ctx := context.Background()
	mgr, testStore := setupIntegrationTest(t)

	resp, err := mgr.CreateServiceFromPeer(ctx, testAccountID, testPeerID, &rpservice.ExposeServiceRequest{
		Port: 8080,
		Mode: "http",
	})
	require.NoError(t, err)

	svcID := resolveServiceIDByDomain(t, testStore, resp.Domain)

	targets, err := testStore.GetTargetsByServiceID(ctx, store.LockingStrengthNone, testAccountID, svcID)
	require.NoError(t, err)
	require.Len(t, targets, 1, "ephemeral peer-exposed service should have exactly one persisted target before stopping")

	serial := networkSerial(t, testStore, testAccountID)
	err = mgr.StopServiceFromPeer(ctx, testAccountID, testPeerID, svcID)
	require.NoError(t, err)
	assert.Equal(t, serial+1, networkSerial(t, testStore, testAccountID), "network serial should be incremented")

	_, err = testStore.GetServiceByDomain(ctx, resp.Domain)
	require.Error(t, err, "stopped peer-exposed service should be deleted")
	s, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, status.NotFound, s.Type())

	targets, err = testStore.GetTargetsByServiceID(ctx, store.LockingStrengthNone, testAccountID, svcID)
	require.NoError(t, err)
	assert.Len(t, targets, 0, "orphaned target rows must be deleted when a peer stops its exposed service")
}

func TestValidateProtocolChange(t *testing.T) {
	tests := []struct {
		name    string
		oldP    string
		newP    string
		wantErr bool
	}{
		{"empty to http", "", "http", false},
		{"http to http", "http", "http", false},
		{"same protocol", "tcp", "tcp", false},
		{"empty new proto", "tcp", "", false},
		{"http to tcp", "http", "tcp", true},
		{"tcp to udp", "tcp", "udp", true},
		{"tls to http", "tls", "http", true},
		{"udp to tls", "udp", "tls", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateProtocolChange(tt.oldP, tt.newP)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "cannot change mode")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestValidateTargetReferences_ResourceTypeMismatch(t *testing.T) {
	ctx := context.Background()
	ctrl := gomock.NewController(t)
	mockStore := store.NewMockStore(ctrl)
	accountID := "test-account"

	tests := []struct {
		name         string
		targetType   rpservice.TargetType
		resourceType resourcetypes.NetworkResourceType
		wantErr      bool
	}{
		{"host matches host", rpservice.TargetTypeHost, resourcetypes.Host, false},
		{"domain matches domain", rpservice.TargetTypeDomain, resourcetypes.Domain, false},
		{"subnet matches subnet", rpservice.TargetTypeSubnet, resourcetypes.Subnet, false},
		{"host but resource is domain", rpservice.TargetTypeHost, resourcetypes.Domain, true},
		{"domain but resource is host", rpservice.TargetTypeDomain, resourcetypes.Host, true},
		{"host but resource is subnet", rpservice.TargetTypeHost, resourcetypes.Subnet, true},
		{"subnet but resource is domain", rpservice.TargetTypeSubnet, resourcetypes.Domain, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockStore.EXPECT().
				GetNetworkResourceByID(gomock.Any(), store.LockingStrengthShare, accountID, "resource-1").
				Return(&resourcetypes.NetworkResource{Type: tt.resourceType}, nil)

			targets := []*rpservice.Target{
				{TargetId: "resource-1", TargetType: tt.targetType, Host: "10.0.0.1"},
			}
			err := validateTargetReferences(ctx, mockStore, accountID, targets)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "target_type")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestValidateTargetReferences_PeerValid(t *testing.T) {
	ctx := context.Background()
	ctrl := gomock.NewController(t)
	mockStore := store.NewMockStore(ctrl)
	accountID := "test-account"

	mockStore.EXPECT().
		GetPeerByID(gomock.Any(), store.LockingStrengthShare, accountID, "peer-1").
		Return(&nbpeer.Peer{}, nil)

	targets := []*rpservice.Target{
		{TargetId: "peer-1", TargetType: rpservice.TargetTypePeer},
	}
	require.NoError(t, validateTargetReferences(ctx, mockStore, accountID, targets))
}

func TestValidateSubdomainRequirement(t *testing.T) {
	ptrBool := func(b bool) *bool { return &b }

	tests := []struct {
		name             string
		domain           string
		cluster          string
		requireSubdomain *bool
		wantErr          bool
	}{
		{
			name:             "subdomain present, require_subdomain true",
			domain:           "app.eu1.proxy.netbird.io",
			cluster:          "eu1.proxy.netbird.io",
			requireSubdomain: ptrBool(true),
			wantErr:          false,
		},
		{
			name:             "bare cluster domain, require_subdomain true",
			domain:           "eu1.proxy.netbird.io",
			cluster:          "eu1.proxy.netbird.io",
			requireSubdomain: ptrBool(true),
			wantErr:          true,
		},
		{
			name:             "bare cluster domain, require_subdomain false",
			domain:           "eu1.proxy.netbird.io",
			cluster:          "eu1.proxy.netbird.io",
			requireSubdomain: ptrBool(false),
			wantErr:          false,
		},
		{
			name:             "bare cluster domain, require_subdomain nil (default)",
			domain:           "eu1.proxy.netbird.io",
			cluster:          "eu1.proxy.netbird.io",
			requireSubdomain: nil,
			wantErr:          false,
		},
		{
			name:             "custom domain apex is not the cluster",
			domain:           "example.com",
			cluster:          "eu1.proxy.netbird.io",
			requireSubdomain: ptrBool(true),
			wantErr:          false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)

			mockCaps := proxy.NewMockManager(ctrl)
			mockCaps.EXPECT().ClusterRequireSubdomain(gomock.Any(), tc.cluster).Return(tc.requireSubdomain).AnyTimes()

			mgr := &Manager{capabilities: mockCaps}
			err := mgr.validateSubdomainRequirement(context.Background(), tc.domain, tc.cluster)
			if tc.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "requires a subdomain label")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestValidateTargetReferences_ClusterTargetSkipsLookup(t *testing.T) {
	ctx := context.Background()
	ctrl := gomock.NewController(t)
	mockStore := store.NewMockStore(ctrl)
	accountID := "test-account"

	// No peer or resource lookups must be issued for cluster targets.
	targets := []*rpservice.Target{
		{
			TargetId:   "eu.proxy.netbird.io",
			TargetType: rpservice.TargetTypeCluster,
			Options:    rpservice.TargetOptions{DirectUpstream: true},
		},
	}
	require.NoError(t, validateTargetReferences(ctx, mockStore, accountID, targets), "cluster target must validate without store lookups")
}

// TestValidateTargetReferences_ClusterTargetRequiresDirectUpstream pins the
// store-side check that cluster targets must opt into the host-stack dial
// path. Without DirectUpstream the proxy would route this target through
// the embedded NetBird client and fail on every request.
func TestValidateTargetReferences_ClusterTargetRequiresDirectUpstream(t *testing.T) {
	ctx := context.Background()
	ctrl := gomock.NewController(t)
	mockStore := store.NewMockStore(ctrl)
	accountID := "test-account"

	targets := []*rpservice.Target{
		{
			TargetId:   "eu.proxy.netbird.io",
			TargetType: rpservice.TargetTypeCluster,
			Host:       "backend.lan",
		},
	}
	err := validateTargetReferences(ctx, mockStore, accountID, targets)
	require.Error(t, err, "cluster target without direct_upstream must be rejected")
	assert.ErrorContains(t, err, "direct upstream disabled")
}

func TestReplaceHostByLookup_SkipsClusterTarget(t *testing.T) {
	ctx := context.Background()
	ctrl := gomock.NewController(t)
	mockStore := store.NewMockStore(ctrl)
	accountID := "test-account"

	mgr := &Manager{store: mockStore}

	svc := &rpservice.Service{
		ID:        "svc-1",
		AccountID: accountID,
		Targets: []*rpservice.Target{
			{
				TargetId:   "eu.proxy.netbird.io",
				TargetType: rpservice.TargetTypeCluster,
				Host:       "127.0.0.1",
			},
		},
	}

	require.NoError(t, mgr.replaceHostByLookup(ctx, accountID, svc), "cluster target must not trigger peer/resource lookup")
	assert.Equal(t, "127.0.0.1", svc.Targets[0].Host, "operator-supplied host must be preserved for cluster target")
}

func TestReplaceHostByLookup_PlaceholderOnlyForMissingTarget(t *testing.T) {
	ctx := context.Background()
	accountID := "test-account"

	tests := []struct {
		name      string
		lookupErr error
		wantErr   bool
		wantHost  string
	}{
		{name: "peer found", wantHost: "100.70.0.9"},
		{name: "peer deleted", lookupErr: status.NewPeerNotFoundError("peer-1"), wantHost: unknownHostPlaceholder},
		{name: "store failure", lookupErr: status.Errorf(status.Internal, "failed to get peer from store"), wantErr: true, wantHost: "100.64.0.1"},
		{name: "context canceled", lookupErr: context.Canceled, wantErr: true, wantHost: "100.64.0.1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockStore := store.NewMockStore(ctrl)
			var peer *nbpeer.Peer
			if tt.lookupErr == nil {
				peer = &nbpeer.Peer{ID: "peer-1", IP: netip.MustParseAddr("100.70.0.9")}
			}
			mockStore.EXPECT().GetPeerByID(ctx, store.LockingStrengthNone, accountID, "peer-1").Return(peer, tt.lookupErr)

			mgr := &Manager{store: mockStore}
			svc := &rpservice.Service{
				ID:      "svc-1",
				Targets: []*rpservice.Target{{TargetId: "peer-1", TargetType: rpservice.TargetTypePeer, Host: "100.64.0.1"}},
			}

			err := mgr.replaceHostByLookup(ctx, accountID, svc)
			if tt.wantErr {
				require.ErrorIs(t, err, tt.lookupErr)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantHost, svc.Targets[0].Host)
		})
	}
}

func TestReloadAllServicesForAccount_SkipsServiceOnLookupFailure(t *testing.T) {
	ctx := context.Background()
	ctrl := gomock.NewController(t)
	mockStore := store.NewMockStore(ctrl)
	proxyController := proxy.NewMockController(ctrl)
	accountID := "test-account"

	svc := &rpservice.Service{
		ID:           "svc-1",
		AccountID:    accountID,
		ProxyCluster: "eu.proxy.netbird.io",
		Targets:      []*rpservice.Target{{TargetId: "peer-1", TargetType: rpservice.TargetTypePeer, Protocol: "http", Port: 8080, Enabled: true}},
	}

	mockStore.EXPECT().GetAccountServices(ctx, store.LockingStrengthNone, accountID).Return([]*rpservice.Service{svc}, nil)
	mockStore.EXPECT().GetPeerByID(ctx, store.LockingStrengthNone, accountID, "peer-1").
		Return(nil, status.Errorf(status.Internal, "failed to get peer from store"))
	proxyController.EXPECT().GetOIDCValidationConfig().Return(proxy.OIDCValidationConfig{})
	proxyController.EXPECT().SendServiceUpdateToCluster(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Times(0)

	mgr := &Manager{store: mockStore, proxyController: proxyController}

	err := mgr.ReloadAllServicesForAccount(ctx, accountID)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "svc-1")
}

func TestReloadAllServicesForAccount_ContinuesAfterFailedService(t *testing.T) {
	ctx := context.Background()
	ctrl := gomock.NewController(t)
	mockStore := store.NewMockStore(ctrl)
	proxyController := proxy.NewMockController(ctrl)
	accountID := "test-account"

	broken := &rpservice.Service{
		ID:           "svc-broken",
		AccountID:    accountID,
		ProxyCluster: "eu.proxy.netbird.io",
		Targets:      []*rpservice.Target{{TargetId: "x", TargetType: "unknown"}},
	}
	healthy := &rpservice.Service{
		ID:           "svc-healthy",
		AccountID:    accountID,
		ProxyCluster: "eu.proxy.netbird.io",
		Targets:      []*rpservice.Target{{TargetId: "peer-1", TargetType: rpservice.TargetTypePeer, Host: "100.64.0.1", Protocol: "http", Port: 8080, Enabled: true}},
	}

	mockStore.EXPECT().GetAccountServices(ctx, store.LockingStrengthNone, accountID).Return([]*rpservice.Service{broken, healthy}, nil)
	mockStore.EXPECT().GetPeerByID(ctx, store.LockingStrengthNone, accountID, "peer-1").
		Return(&nbpeer.Peer{ID: "peer-1", IP: netip.MustParseAddr("100.70.0.9")}, nil)
	proxyController.EXPECT().GetOIDCValidationConfig().Return(proxy.OIDCValidationConfig{})
	proxyController.EXPECT().SendServiceUpdateToCluster(ctx, accountID, gomock.Any(), "eu.proxy.netbird.io").
		Do(func(_ context.Context, _ string, mapping *proto.ProxyMapping, _ string) {
			assert.Equal(t, "svc-healthy", mapping.GetId())
			require.Len(t, mapping.GetPath(), 1)
			assert.Contains(t, mapping.GetPath()[0].GetTarget(), "100.70.0.9", "mapping must carry the peer's current IP")
		})

	mgr := &Manager{store: mockStore, proxyController: proxyController}

	err := mgr.ReloadAllServicesForAccount(ctx, accountID)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "svc-broken")
	assert.NotContains(t, err.Error(), "svc-healthy")
}

func TestServiceWrites_IncrementNetworkSerial(t *testing.T) {
	ctx := context.Background()
	mgr, testStore, _ := setupL4Test(t, nil)

	created, err := mgr.CreateService(ctx, testAccountID, testUserID, &rpservice.Service{
		Name: "serial", Domain: "serial.test.netbird.io", Mode: rpservice.ModeHTTP, Enabled: true,
		Targets: []*rpservice.Target{{
			AccountID: testAccountID, TargetId: testPeerID,
			TargetType: rpservice.TargetTypePeer, Protocol: "http", Port: 8080, Enabled: true,
		}},
	})
	require.NoError(t, err)
	serial := networkSerial(t, testStore, testAccountID)
	assert.Equal(t, uint64(1), serial, "create should increment the network serial")

	updated := created.Copy()
	updated.Name = "serial renamed"
	_, err = mgr.UpdateService(ctx, testAccountID, testUserID, updated)
	require.NoError(t, err)
	assert.Equal(t, serial+1, networkSerial(t, testStore, testAccountID), "update should increment the network serial")
	serial++

	require.NoError(t, mgr.SetStatus(ctx, testAccountID, created.ID, rpservice.StatusActive))
	require.NoError(t, mgr.SetCertificateIssuedAt(ctx, testAccountID, created.ID, time.Now().UTC().Truncate(time.Second)))
	assert.Equal(t, serial, networkSerial(t, testStore, testAccountID), "meta-only writes must not increment the network serial")
}

func TestServiceMetaReports_SkipUnchanged(t *testing.T) {
	ctx := context.Background()
	ctrl := gomock.NewController(t)
	mockStore := store.NewMockStore(ctrl)
	issuedAt := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	mockStore.EXPECT().
		GetServiceByID(gomock.Any(), store.LockingStrengthNone, testAccountID, "svc").
		DoAndReturn(func(context.Context, store.LockingStrength, string, string) (*rpservice.Service, error) {
			stored := issuedAt
			return &rpservice.Service{ID: "svc", AccountID: testAccountID, Meta: rpservice.Meta{Status: string(rpservice.StatusActive), CertificateIssuedAt: &stored}}, nil
		}).
		Times(3)

	mgr := &Manager{store: mockStore}

	require.NoError(t, mgr.SetStatus(ctx, testAccountID, "svc", rpservice.StatusActive))
	require.NoError(t, mgr.SetCertificateIssuedAt(ctx, testAccountID, "svc", issuedAt))
	require.NoError(t, mgr.SetCertificateIssuedAt(ctx, testAccountID, "svc", time.Time{}))
}

func TestServiceMetaReports_WriteChanges(t *testing.T) {
	ctx := context.Background()
	mgr, testStore, _ := setupL4Test(t, nil)

	created, err := mgr.CreateService(ctx, testAccountID, testUserID, &rpservice.Service{
		Name: "meta", Domain: "meta.test.netbird.io", Mode: rpservice.ModeHTTP, Enabled: true,
		Targets: []*rpservice.Target{{
			AccountID: testAccountID, TargetId: testPeerID,
			TargetType: rpservice.TargetTypePeer, Protocol: "http", Port: 8080, Enabled: true,
		}},
	})
	require.NoError(t, err)

	stored := func() rpservice.Meta {
		t.Helper()
		svc, err := testStore.GetServiceByID(ctx, store.LockingStrengthNone, testAccountID, created.ID)
		require.NoError(t, err)
		return svc.Meta
	}

	require.NoError(t, mgr.SetStatus(ctx, testAccountID, created.ID, rpservice.StatusTunnelNotCreated))
	assert.Equal(t, string(rpservice.StatusTunnelNotCreated), stored().Status)

	require.NoError(t, mgr.SetCertificateIssuedAt(ctx, testAccountID, created.ID, time.Time{}))
	legacyStamp := stored().CertificateIssuedAt
	require.NotNil(t, legacyStamp, "a report without issue time must set a missing timestamp")

	require.NoError(t, mgr.SetCertificateIssuedAt(ctx, testAccountID, created.ID, time.Time{}))
	assert.True(t, legacyStamp.Equal(*stored().CertificateIssuedAt), "a report without issue time must keep an existing timestamp")

	olderAt := legacyStamp.Add(-time.Hour).Truncate(time.Second)
	require.NoError(t, mgr.SetCertificateIssuedAt(ctx, testAccountID, created.ID, olderAt))
	assert.True(t, legacyStamp.Equal(*stored().CertificateIssuedAt), "an older certificate must not move the timestamp back")

	renewedAt := legacyStamp.Add(time.Hour).Truncate(time.Second)
	require.NoError(t, mgr.SetCertificateIssuedAt(ctx, testAccountID, created.ID, renewedAt))
	assert.True(t, renewedAt.Equal(*stored().CertificateIssuedAt), "a renewed certificate must move the timestamp")
	svc, err := testStore.GetServiceByID(ctx, store.LockingStrengthNone, testAccountID, created.ID)
	require.NoError(t, err)
	assert.Len(t, svc.Targets, 1, "a metadata write must keep the targets")
}
