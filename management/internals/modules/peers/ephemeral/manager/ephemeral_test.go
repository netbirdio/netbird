package manager

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"

	nbdns "github.com/netbirdio/netbird/dns"
	"github.com/netbirdio/netbird/management/internals/modules/peers"
	"github.com/netbirdio/netbird/management/internals/modules/peers/ephemeral"
	nbAccount "github.com/netbirdio/netbird/management/server/account"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/route"
)

type MockStore struct {
	store.Store
	account *types.Account
}

func (s *MockStore) GetAllEphemeralPeers(_ context.Context, _ store.LockingStrength) ([]*nbpeer.Peer, error) {
	var peers []*nbpeer.Peer
	for _, v := range s.account.Peers {
		if v.Ephemeral {
			peers = append(peers, v)
		}
	}
	return peers, nil
}

type MockAccountManager struct {
	mu sync.Mutex
	nbAccount.Manager
	store             *MockStore
	deletePeerCalls   int
	bufferUpdateCalls map[string]int
	wg                *sync.WaitGroup
}

func (a *MockAccountManager) DeletePeer(_ context.Context, accountID, peerID, userID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.deletePeerCalls++
	delete(a.store.account.Peers, peerID)
	if a.wg != nil {
		a.wg.Done()
	}
	return nil
}

func (a *MockAccountManager) GetDeletePeerCalls() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.deletePeerCalls
}

func (a *MockAccountManager) BufferUpdateAccountPeers(ctx context.Context, accountID string, reason types.UpdateReason) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.bufferUpdateCalls == nil {
		a.bufferUpdateCalls = make(map[string]int)
	}
	a.bufferUpdateCalls[accountID]++
}

func (a *MockAccountManager) GetBufferUpdateCalls(accountID string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.bufferUpdateCalls == nil {
		return 0
	}
	return a.bufferUpdateCalls[accountID]
}

func (a *MockAccountManager) GetStore() store.Store {
	return a.store
}

func TestNewManager(t *testing.T) {
	t.Cleanup(func() {
		timeNow = time.Now
	})
	startTime := time.Now()
	timeNow = func() time.Time {
		return startTime
	}

	store := &MockStore{}
	ctrl := gomock.NewController(t)
	peersManager := peers.NewMockManager(ctrl)

	numberOfPeers := 5
	numberOfEphemeralPeers := 3
	seedPeers(store, numberOfPeers, numberOfEphemeralPeers)

	// Expect DeletePeers to be called for ephemeral peers
	peersManager.EXPECT().
		DeletePeers(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), true).
		DoAndReturn(func(ctx context.Context, accountID string, peerIDs []string, userID string, checkConnected bool) error {
			for _, peerID := range peerIDs {
				delete(store.account.Peers, peerID)
			}
			return nil
		}).
		AnyTimes()

	mgr := NewEphemeralManager(store, peersManager)
	mgr.loadEphemeralPeers(context.Background())
	startTime = startTime.Add(ephemeral.EphemeralLifeTime + 1)
	mgr.cleanup(context.Background())

	if len(store.account.Peers) != numberOfPeers {
		t.Errorf("failed to cleanup ephemeral peers, expected: %d, result: %d", numberOfPeers, len(store.account.Peers))
	}
}

func TestNewManagerPeerConnected(t *testing.T) {
	t.Cleanup(func() {
		timeNow = time.Now
	})
	startTime := time.Now()
	timeNow = func() time.Time {
		return startTime
	}

	store := &MockStore{}
	ctrl := gomock.NewController(t)
	peersManager := peers.NewMockManager(ctrl)

	numberOfPeers := 5
	numberOfEphemeralPeers := 3
	seedPeers(store, numberOfPeers, numberOfEphemeralPeers)

	// Expect DeletePeers to be called for ephemeral peers (except the connected one)
	peersManager.EXPECT().
		DeletePeers(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), true).
		DoAndReturn(func(ctx context.Context, accountID string, peerIDs []string, userID string, checkConnected bool) error {
			for _, peerID := range peerIDs {
				delete(store.account.Peers, peerID)
			}
			return nil
		}).
		AnyTimes()

	mgr := NewEphemeralManager(store, peersManager)
	mgr.loadEphemeralPeers(context.Background())
	mgr.OnPeerConnected(context.Background(), store.account.Peers["ephemeral_peer_0"])

	startTime = startTime.Add(ephemeral.EphemeralLifeTime + 1)
	mgr.cleanup(context.Background())

	expected := numberOfPeers + 1
	if len(store.account.Peers) != expected {
		t.Errorf("failed to cleanup ephemeral peers, expected: %d, result: %d", expected, len(store.account.Peers))
	}
}

func TestNewManagerPeerDisconnected(t *testing.T) {
	t.Cleanup(func() {
		timeNow = time.Now
	})
	startTime := time.Now()
	timeNow = func() time.Time {
		return startTime
	}

	store := &MockStore{}
	ctrl := gomock.NewController(t)
	peersManager := peers.NewMockManager(ctrl)

	numberOfPeers := 5
	numberOfEphemeralPeers := 3
	seedPeers(store, numberOfPeers, numberOfEphemeralPeers)

	// Expect DeletePeers to be called for the one disconnected peer
	peersManager.EXPECT().
		DeletePeers(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), true).
		DoAndReturn(func(ctx context.Context, accountID string, peerIDs []string, userID string, checkConnected bool) error {
			for _, peerID := range peerIDs {
				delete(store.account.Peers, peerID)
			}
			return nil
		}).
		AnyTimes()

	mgr := NewEphemeralManager(store, peersManager)
	mgr.loadEphemeralPeers(context.Background())
	for _, v := range store.account.Peers {
		mgr.OnPeerConnected(context.Background(), v)

	}
	mgr.OnPeerDisconnected(context.Background(), store.account.Peers["ephemeral_peer_0"])

	startTime = startTime.Add(ephemeral.EphemeralLifeTime + 1)
	mgr.cleanup(context.Background())

	expected := numberOfPeers + numberOfEphemeralPeers - 1
	if len(store.account.Peers) != expected {
		t.Errorf("failed to cleanup ephemeral peers, expected: %d, result: %d", expected, len(store.account.Peers))
	}
}

func TestCleanupSchedulingBehaviorIsBatched(t *testing.T) {
	const (
		ephemeralPeers    = 10
		testLifeTime      = 1 * time.Second
		testCleanupWindow = 100 * time.Millisecond
	)

	t.Cleanup(func() {
		timeNow = time.Now
	})
	var clockMu sync.Mutex
	startTime := time.Now()
	timeNow = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return startTime
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		defer clockMu.Unlock()
		startTime = startTime.Add(d)
	}

	mockStore := &MockStore{}
	account := newAccountWithId(context.Background(), "account", "", "", false)
	mockStore.account = account

	wg := &sync.WaitGroup{}
	wg.Add(ephemeralPeers)
	mockAM := &MockAccountManager{
		store: mockStore,
		wg:    wg,
	}

	ctrl := gomock.NewController(t)
	peersManager := peers.NewMockManager(ctrl)

	// Set up expectation that DeletePeers will be called once with all peer IDs
	peersManager.EXPECT().
		DeletePeers(gomock.Any(), account.Id, gomock.Any(), gomock.Any(), true).
		DoAndReturn(func(ctx context.Context, accountID string, peerIDs []string, userID string, checkConnected bool) error {
			// Simulate the actual deletion behavior
			for _, peerID := range peerIDs {
				err := mockAM.DeletePeer(ctx, accountID, peerID, userID)
				if err != nil {
					return err
				}
			}
			mockAM.BufferUpdateAccountPeers(ctx, accountID, types.UpdateReason{})
			return nil
		}).
		Times(1)

	mgr := NewEphemeralManager(mockStore, peersManager)
	mgr.lifeTime = testLifeTime
	mgr.cleanupWindow = testCleanupWindow

	// Add peers and disconnect them at slightly different times (within cleanup window)
	for i := range ephemeralPeers {
		p := &nbpeer.Peer{ID: fmt.Sprintf("peer-%d", i), AccountID: account.Id, Ephemeral: true}
		mockStore.account.Peers[p.ID] = p
		mgr.OnPeerDisconnected(context.Background(), p)
		advance(testCleanupWindow / (ephemeralPeers * 2))
	}

	// Advance time past the lifetime to trigger cleanup
	advance(testLifeTime + testCleanupWindow)

	// Wait for all deletions to complete
	wg.Wait()

	assert.Len(t, mockStore.account.Peers, 0, "all ephemeral peers should be cleaned up after the lifetime")
	assert.Equal(t, 1, mockAM.GetBufferUpdateCalls(account.Id), "buffer update should be called once")
	assert.Equal(t, ephemeralPeers, mockAM.GetDeletePeerCalls(), "should have deleted all peers")
}

func TestCleanupRetriesFailedDelete(t *testing.T) {
	ctrl := gomock.NewController(t)
	peersManager := peers.NewMockManager(ctrl)

	p := &nbpeer.Peer{ID: "peer", AccountID: "account", Ephemeral: true}
	deleted := make(chan struct{}, 1)

	gomock.InOrder(
		peersManager.EXPECT().
			DeletePeers(gomock.Any(), p.AccountID, []string{p.ID}, gomock.Any(), true).
			Return(fmt.Errorf("boom!")),
		peersManager.EXPECT().
			DeletePeers(gomock.Any(), p.AccountID, []string{p.ID}, gomock.Any(), true).
			DoAndReturn(func(ctx context.Context, accountID string, peerIDs []string, userID string, checkConnected bool) error {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				deleted <- struct{}{}
				return nil
			}).
			MinTimes(1),
	)

	mgr := NewEphemeralManager(&MockStore{}, peersManager)
	mgr.lifeTime = 10 * time.Millisecond
	mgr.cleanupWindow = 10 * time.Millisecond
	t.Cleanup(mgr.Stop)

	// the request that registered the peer is over before the cleanup runs
	ctx, cancel := context.WithCancel(context.Background())
	mgr.OnPeerDisconnected(ctx, p)
	cancel()

	select {
	case <-deleted:
	case <-time.After(5 * time.Second):
		t.Fatal("peer was not deleted after a failed cleanup")
	}
}

func TestCleanupDoesNotScheduleRetryAfterStop(t *testing.T) {
	ctrl := gomock.NewController(t)
	peersManager := peers.NewMockManager(ctrl)

	mgr := NewEphemeralManager(&MockStore{}, peersManager)
	mgr.lifeTime = 0

	// the manager is stopped while the cleanup is deleting the peer
	peersManager.EXPECT().
		DeletePeers(gomock.Any(), "account", []string{"peer"}, gomock.Any(), true).
		DoAndReturn(func(context.Context, string, []string, string, bool) error {
			mgr.Stop()
			return fmt.Errorf("boom!")
		})

	mgr.addPeer("account", "peer", mgr.newDeadLine())
	mgr.cleanup(context.Background())

	assert.Nil(t, mgr.timer, "no retry should be scheduled after Stop")
	assert.Nil(t, mgr.headPeer, "the failed peer should not be put back on the list after Stop")
}

func TestStopDropsTrackedPeers(t *testing.T) {
	mgr := NewEphemeralManager(&MockStore{}, peers.NewMockManager(gomock.NewController(t)))
	mgr.OnPeerDisconnected(context.Background(), &nbpeer.Peer{ID: "peer", AccountID: "account", Ephemeral: true})

	mgr.Stop()
	assert.Nil(t, mgr.headPeer, "the list should be empty after Stop")
	assert.Nil(t, mgr.tailPeer, "the list should be empty after Stop")
	assert.Nil(t, mgr.timer, "the timer should be released after Stop")

	mgr.OnPeerDisconnected(context.Background(), &nbpeer.Peer{ID: "other", AccountID: "account", Ephemeral: true})
	assert.Nil(t, mgr.headPeer, "no peer should be tracked after Stop")
}

func TestLoadInitialPeersDoesNotScheduleCleanupAfterStop(t *testing.T) {
	mockStore := &MockStore{}
	seedPeers(mockStore, 0, 1)

	mgr := NewEphemeralManager(mockStore, peers.NewMockManager(gomock.NewController(t)))
	mgr.Stop()
	mgr.LoadInitialPeers(context.Background())

	assert.Nil(t, mgr.headPeer, "no peer should be loaded after Stop")
	assert.Nil(t, mgr.timer, "no cleanup should be scheduled after Stop")
}

func TestCleanupOutlivesTrackingContext(t *testing.T) {
	mockStore := &MockStore{}
	account := newAccountWithId(context.Background(), "account", "", "", false)
	mockStore.account = account

	ctrl := gomock.NewController(t)
	peersManager := peers.NewMockManager(ctrl)

	deleted := make(chan error, 1)
	peersManager.EXPECT().
		DeletePeers(gomock.Any(), account.Id, []string{"peer-0"}, gomock.Any(), true).
		DoAndReturn(func(ctx context.Context, _ string, _ []string, _ string, _ bool) error {
			deleted <- ctx.Err()
			return ctx.Err()
		}).
		Times(1)

	mgr := NewEphemeralManager(mockStore, peersManager)
	mgr.lifeTime = 50 * time.Millisecond
	mgr.cleanupWindow = 10 * time.Millisecond
	t.Cleanup(mgr.Stop)

	// A peer is tracked from a request, its login, whose context is
	// cancelled as soon as the request is answered: long before the
	// cleanup runs.
	requestCtx, cancel := context.WithCancel(context.Background())
	p := &nbpeer.Peer{ID: "peer-0", AccountID: account.Id, Ephemeral: true}
	mgr.OnPeerDisconnected(requestCtx, p)
	cancel()

	select {
	case err := <-deleted:
		assert.NoError(t, err, "the cleanup should not run on the tracking request's context")
	case <-time.After(5 * time.Second):
		t.Fatal("the cleanup did not run")
	}
}

func TestCleanupKeepsItsContextAcrossRuns(t *testing.T) {
	mockStore := &MockStore{}
	account := newAccountWithId(context.Background(), "account", "", "", false)
	mockStore.account = account

	// Which peers a run deletes is decided by this clock, which the test
	// moves, not by when the timers fire: each run deletes exactly one peer
	// and schedules the next, however late it is.
	var clock atomic.Int64
	start := time.Now()
	setClock := func(d time.Duration) { clock.Store(start.Add(d).UnixNano()) }
	setClock(0)
	t.Cleanup(func() { timeNow = time.Now })
	timeNow = func() time.Time { return time.Unix(0, clock.Load()) }

	const lifeTime = 100 * time.Millisecond

	ctrl := gomock.NewController(t)
	peersManager := peers.NewMockManager(ctrl)

	contexts := make(chan context.Context, 3)
	for i := 0; i < 3; i++ {
		peersManager.EXPECT().
			DeletePeers(gomock.Any(), account.Id, []string{fmt.Sprintf("peer-%d", i)}, gomock.Any(), true).
			DoAndReturn(func(ctx context.Context, _ string, _ []string, _ string, _ bool) error {
				// Let the next peer expire before the run this one scheduled.
				setClock(lifeTime + time.Duration(i+1)*50*time.Millisecond)
				contexts <- ctx
				return nil
			})
	}

	mgr := NewEphemeralManager(mockStore, peersManager)
	mgr.lifeTime = lifeTime
	mgr.cleanupWindow = 10 * time.Millisecond
	t.Cleanup(mgr.Stop)

	// Queue all three peers 50ms apart before any run, then let only the
	// first expire: every later run is scheduled by the one before it.
	for i := 0; i < 3; i++ {
		setClock(time.Duration(i) * 50 * time.Millisecond)
		p := &nbpeer.Peer{ID: fmt.Sprintf("peer-%d", i), AccountID: account.Id, Ephemeral: true}
		mgr.OnPeerDisconnected(context.Background(), p)
	}
	setClock(lifeTime)

	var first context.Context
	for i := 0; i < 3; i++ {
		select {
		case ctx := <-contexts:
			if first == nil {
				first = ctx
				continue
			}
			assert.Equal(t, first, ctx, "run %d should use the first run's context, not wrap it again", i+1)
		case <-time.After(5 * time.Second):
			t.Fatalf("cleanup run %d did not happen", i+1)
		}
	}
}

func seedPeers(store *MockStore, numberOfPeers int, numberOfEphemeralPeers int) {
	store.account = newAccountWithId(context.Background(), "my account", "", "", false)

	for i := 0; i < numberOfPeers; i++ {
		peerId := fmt.Sprintf("peer_%d", i)
		p := &nbpeer.Peer{
			ID:        peerId,
			Ephemeral: false,
		}
		store.account.Peers[p.ID] = p
	}

	for i := 0; i < numberOfEphemeralPeers; i++ {
		peerId := fmt.Sprintf("ephemeral_peer_%d", i)
		p := &nbpeer.Peer{
			ID:        peerId,
			Ephemeral: true,
		}
		store.account.Peers[p.ID] = p
	}
}

// newAccountWithId creates a new Account with a default SetupKey (doesn't store in a Store) and provided id
func newAccountWithId(ctx context.Context, accountID, userID, domain string, disableDefaultPolicy bool) *types.Account {
	log.WithContext(ctx).Debugf("creating new account")

	network := types.NewNetwork()
	peers := make(map[string]*nbpeer.Peer)
	users := make(map[string]*types.User)
	routes := make(map[route.ID]*route.Route)
	setupKeys := map[string]*types.SetupKey{}
	nameServersGroups := make(map[string]*nbdns.NameServerGroup)

	owner := types.NewOwnerUser(userID, "", "")
	owner.AccountID = accountID
	users[userID] = owner

	dnsSettings := types.DNSSettings{
		DisabledManagementGroups: make([]string, 0),
	}
	log.WithContext(ctx).Debugf("created new account %s", accountID)

	acc := &types.Account{
		Id:               accountID,
		CreatedAt:        time.Now().UTC(),
		SetupKeys:        setupKeys,
		Network:          network,
		Peers:            peers,
		Users:            users,
		CreatedBy:        userID,
		Domain:           domain,
		Routes:           routes,
		NameServerGroups: nameServersGroups,
		DNSSettings:      dnsSettings,
		Settings: &types.Settings{
			PeerLoginExpirationEnabled: true,
			PeerLoginExpiration:        types.DefaultPeerLoginExpiration,
			GroupsPropagationEnabled:   true,
			RegularUsersViewBlocked:    true,

			PeerInactivityExpirationEnabled: false,
			PeerInactivityExpiration:        types.DefaultPeerInactivityExpiration,
			RoutingPeerDNSResolutionEnabled: true,
		},
		Onboarding: types.AccountOnboarding{
			OnboardingFlowPending: true,
			SignupFormPending:     true,
		},
	}

	if err := acc.AddAllGroup(disableDefaultPolicy); err != nil {
		log.WithContext(ctx).Errorf("error adding all group to account %s: %v", acc.Id, err)
	}
	return acc
}
