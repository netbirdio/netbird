package roundtrip

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"github.com/netbirdio/netbird/client/embed"
	"github.com/netbirdio/netbird/proxy/internal/types"
	"github.com/netbirdio/netbird/shared/management/proto"
)

type mockMgmtClient struct{}

func (m *mockMgmtClient) CreateProxyPeer(_ context.Context, _ *proto.CreateProxyPeerRequest, _ ...grpc.CallOption) (*proto.CreateProxyPeerResponse, error) {
	return &proto.CreateProxyPeerResponse{Success: true}, nil
}

// signalMgmtClient closes entered the first time CreateProxyPeer is called, so
// tests can detect AddPeer reaching client creation.
type signalMgmtClient struct {
	entered chan struct{}
	once    sync.Once
}

func (m *signalMgmtClient) CreateProxyPeer(_ context.Context, _ *proto.CreateProxyPeerRequest, _ ...grpc.CallOption) (*proto.CreateProxyPeerResponse, error) {
	m.once.Do(func() { close(m.entered) })
	return &proto.CreateProxyPeerResponse{Success: true}, nil
}

type mockStatusNotifier struct {
	mu       sync.Mutex
	statuses []statusCall
}

type statusCall struct {
	accountID types.AccountID
	serviceID types.ServiceID
	connected bool
	// ctx is captured so tests can assert the notifier received a
	// fresh background context rather than an inherited request ctx.
	ctx context.Context
}

func (m *mockStatusNotifier) NotifyStatus(ctx context.Context, accountID types.AccountID, serviceID types.ServiceID, connected bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.statuses = append(m.statuses, statusCall{accountID, serviceID, connected, ctx})
	return nil
}

func (m *mockStatusNotifier) calls() []statusCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]statusCall{}, m.statuses...)
}

// mockNetBird creates a NetBird instance for testing without actually connecting.
// It uses an invalid management URL to prevent real connections.
func mockNetBird() *NetBird {
	nb := NewNetBird(context.Background(), "test-proxy", "invalid.test", ClientConfig{
		MgmtAddr:     "http://invalid.test:9999",
		WGPort:       0,
		PreSharedKey: "",
	}, nil, nil, &mockMgmtClient{})
	// Skip the real embed client.Start, which would hang against the unreachable
	// mgmt URL and (now that the lifecycle lock spans startup) serialise removes.
	nb.startClient = func(types.AccountID, *embed.Client) {}
	return nb
}

func TestNetBird_AddPeer_CreatesClientForNewAccount(t *testing.T) {
	nb := mockNetBird()
	accountID := types.AccountID("account-1")

	// Initially no client exists.
	assert.False(t, nb.HasClient(accountID), "should not have client before AddPeer")
	assert.Equal(t, 0, nb.ServiceCount(accountID), "service count should be 0")

	// Add first service - this should create a new client.
	err := nb.AddPeer(context.Background(), accountID, "domain1.test", "setup-key-1", types.ServiceID("proxy-1"))
	require.NoError(t, err)

	assert.True(t, nb.HasClient(accountID), "should have client after AddPeer")
	assert.Equal(t, 1, nb.ServiceCount(accountID), "service count should be 1")
}

func TestNetBird_AddPeer_ReuseClientForSameAccount(t *testing.T) {
	nb := mockNetBird()
	accountID := types.AccountID("account-1")

	// Add first service.
	err := nb.AddPeer(context.Background(), accountID, "domain1.test", "setup-key-1", types.ServiceID("proxy-1"))
	require.NoError(t, err)
	assert.Equal(t, 1, nb.ServiceCount(accountID))

	// Add second service for the same account - should reuse existing client.
	err = nb.AddPeer(context.Background(), accountID, "domain2.test", "setup-key-1", types.ServiceID("proxy-2"))
	require.NoError(t, err)
	assert.Equal(t, 2, nb.ServiceCount(accountID), "service count should be 2 after adding second service")

	// Add third service.
	err = nb.AddPeer(context.Background(), accountID, "domain3.test", "setup-key-1", types.ServiceID("proxy-3"))
	require.NoError(t, err)
	assert.Equal(t, 3, nb.ServiceCount(accountID), "service count should be 3 after adding third service")

	// Still only one client.
	assert.True(t, nb.HasClient(accountID))
}

func TestNetBird_AddPeer_SeparateClientsForDifferentAccounts(t *testing.T) {
	nb := mockNetBird()
	account1 := types.AccountID("account-1")
	account2 := types.AccountID("account-2")

	// Add service for account 1.
	err := nb.AddPeer(context.Background(), account1, "domain1.test", "setup-key-1", types.ServiceID("proxy-1"))
	require.NoError(t, err)

	// Add service for account 2.
	err = nb.AddPeer(context.Background(), account2, "domain2.test", "setup-key-2", types.ServiceID("proxy-2"))
	require.NoError(t, err)

	// Both accounts should have their own clients.
	assert.True(t, nb.HasClient(account1), "account1 should have client")
	assert.True(t, nb.HasClient(account2), "account2 should have client")
	assert.Equal(t, 1, nb.ServiceCount(account1), "account1 service count should be 1")
	assert.Equal(t, 1, nb.ServiceCount(account2), "account2 service count should be 1")
}

func TestNetBird_RemovePeer_KeepsClientWhenServicesRemain(t *testing.T) {
	nb := mockNetBird()
	accountID := types.AccountID("account-1")

	// Add multiple services.
	err := nb.AddPeer(context.Background(), accountID, "domain1.test", "setup-key-1", types.ServiceID("proxy-1"))
	require.NoError(t, err)
	err = nb.AddPeer(context.Background(), accountID, "domain2.test", "setup-key-1", types.ServiceID("proxy-2"))
	require.NoError(t, err)
	err = nb.AddPeer(context.Background(), accountID, "domain3.test", "setup-key-1", types.ServiceID("proxy-3"))
	require.NoError(t, err)
	assert.Equal(t, 3, nb.ServiceCount(accountID))

	// Remove one service - client should remain.
	err = nb.RemovePeer(context.Background(), accountID, "domain1.test")
	require.NoError(t, err)
	assert.True(t, nb.HasClient(accountID), "client should remain after removing one service")
	assert.Equal(t, 2, nb.ServiceCount(accountID), "service count should be 2")

	// Remove another service - client should still remain.
	err = nb.RemovePeer(context.Background(), accountID, "domain2.test")
	require.NoError(t, err)
	assert.True(t, nb.HasClient(accountID), "client should remain after removing second service")
	assert.Equal(t, 1, nb.ServiceCount(accountID), "service count should be 1")
}

func TestNetBird_RemovePeer_RemovesClientWhenLastServiceRemoved(t *testing.T) {
	nb := mockNetBird()
	accountID := types.AccountID("account-1")

	// Add single service.
	err := nb.AddPeer(context.Background(), accountID, "domain1.test", "setup-key-1", types.ServiceID("proxy-1"))
	require.NoError(t, err)
	assert.True(t, nb.HasClient(accountID))

	// Remove the only service - client should be removed.
	_ = nb.RemovePeer(context.Background(), accountID, "domain1.test")

	// After removing all services, client should be gone.
	assert.False(t, nb.HasClient(accountID), "client should be removed after removing last service")
	assert.Equal(t, 0, nb.ServiceCount(accountID), "service count should be 0")
}

func TestNetBird_RemovePeer_NonExistentAccountIsNoop(t *testing.T) {
	nb := mockNetBird()
	accountID := types.AccountID("nonexistent-account")

	// Removing from non-existent account should not error.
	err := nb.RemovePeer(context.Background(), accountID, "domain1.test")
	assert.NoError(t, err, "removing from non-existent account should not error")
}

func TestNetBird_RemovePeer_NonExistentServiceIsNoop(t *testing.T) {
	nb := mockNetBird()
	accountID := types.AccountID("account-1")

	// Add one service.
	err := nb.AddPeer(context.Background(), accountID, "domain1.test", "setup-key-1", types.ServiceID("proxy-1"))
	require.NoError(t, err)

	// Remove non-existent service - should not affect existing service.
	err = nb.RemovePeer(context.Background(), accountID, "nonexistent.test")
	require.NoError(t, err)

	// Original service should still be registered.
	assert.True(t, nb.HasClient(accountID))
	assert.Equal(t, 1, nb.ServiceCount(accountID), "original service should remain")
}

func TestWithAccountID_AndAccountIDFromContext(t *testing.T) {
	ctx := context.Background()
	accountID := types.AccountID("test-account")

	// Initially no account ID in context.
	retrieved := AccountIDFromContext(ctx)
	assert.True(t, retrieved == "", "should be empty when not set")

	// Add account ID to context.
	ctx = WithAccountID(ctx, accountID)
	retrieved = AccountIDFromContext(ctx)
	assert.Equal(t, accountID, retrieved, "should retrieve the same account ID")
}

func TestAccountIDFromContext_ReturnsEmptyForWrongType(t *testing.T) {
	// Create context with wrong type for account ID key.
	ctx := context.WithValue(context.Background(), accountIDContextKey{}, "wrong-type-string")

	retrieved := AccountIDFromContext(ctx)
	assert.True(t, retrieved == "", "should return empty for wrong type")
}

func TestNetBird_StopAll_StopsAllClients(t *testing.T) {
	nb := mockNetBird()
	account1 := types.AccountID("account-1")
	account2 := types.AccountID("account-2")
	account3 := types.AccountID("account-3")

	// Add services for multiple accounts.
	err := nb.AddPeer(context.Background(), account1, "domain1.test", "key-1", types.ServiceID("proxy-1"))
	require.NoError(t, err)
	err = nb.AddPeer(context.Background(), account2, "domain2.test", "key-2", types.ServiceID("proxy-2"))
	require.NoError(t, err)
	err = nb.AddPeer(context.Background(), account3, "domain3.test", "key-3", types.ServiceID("proxy-3"))
	require.NoError(t, err)

	assert.Equal(t, 3, nb.ClientCount(), "should have 3 clients")

	// Stop all clients.
	_ = nb.StopAll(context.Background())

	assert.Equal(t, 0, nb.ClientCount(), "should have 0 clients after StopAll")
	assert.False(t, nb.HasClient(account1), "account1 should not have client")
	assert.False(t, nb.HasClient(account2), "account2 should not have client")
	assert.False(t, nb.HasClient(account3), "account3 should not have client")
}

func TestNetBird_ClientCount(t *testing.T) {
	nb := mockNetBird()

	assert.Equal(t, 0, nb.ClientCount(), "should start with 0 clients")

	// Add clients for different accounts.
	err := nb.AddPeer(context.Background(), types.AccountID("account-1"), "domain1.test", "key-1", types.ServiceID("proxy-1"))
	require.NoError(t, err)
	assert.Equal(t, 1, nb.ClientCount())

	err = nb.AddPeer(context.Background(), types.AccountID("account-2"), "domain2.test", "key-2", types.ServiceID("proxy-2"))
	require.NoError(t, err)
	assert.Equal(t, 2, nb.ClientCount())

	// Adding service to existing account should not increase count.
	err = nb.AddPeer(context.Background(), types.AccountID("account-1"), "domain1b.test", "key-1", types.ServiceID("proxy-1b"))
	require.NoError(t, err)
	assert.Equal(t, 2, nb.ClientCount(), "adding service to existing account should not increase client count")
}

func TestNetBird_RoundTrip_RequiresAccountIDInContext(t *testing.T) {
	nb := mockNetBird()

	// Create a request without account ID in context.
	req, err := http.NewRequest("GET", "http://example.com/", nil)
	require.NoError(t, err)

	// RoundTrip should fail because no account ID in context.
	_, err = nb.RoundTrip(req) //nolint:bodyclose
	require.ErrorIs(t, err, ErrNoAccountID)
}

func TestNetBird_RoundTrip_RequiresExistingClient(t *testing.T) {
	nb := mockNetBird()
	accountID := types.AccountID("nonexistent-account")

	// Create a request with account ID but no client exists.
	req, err := http.NewRequest("GET", "http://example.com/", nil)
	require.NoError(t, err)
	req = req.WithContext(WithAccountID(req.Context(), accountID))

	// RoundTrip should fail because no client for this account.
	_, err = nb.RoundTrip(req) //nolint:bodyclose // Error case, no response body
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "no peer connection found for account")
}

func TestNetBird_AddPeer_ExistingStartedClient_NotifiesStatus(t *testing.T) {
	notifier := &mockStatusNotifier{}
	nb := NewNetBird(context.Background(), "test-proxy", "invalid.test", ClientConfig{
		MgmtAddr:     "http://invalid.test:9999",
		WGPort:       0,
		PreSharedKey: "",
	}, nil, notifier, &mockMgmtClient{})
	nb.startClient = func(types.AccountID, *embed.Client) {}
	accountID := types.AccountID("account-1")

	// Add first service — creates a new client entry.
	err := nb.AddPeer(context.Background(), accountID, "domain1.test", "key-1", types.ServiceID("svc-1"))
	require.NoError(t, err)

	// Manually mark client as started to simulate background startup completing.
	nb.clientsMux.Lock()
	nb.clients[accountID].started = true
	nb.clientsMux.Unlock()

	// Add second service with an already-cancelled caller context —
	// should notify immediately (client is started) AND the notification
	// must not inherit the cancelled ctx.
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	err = nb.AddPeer(cancelledCtx, accountID, "domain2.test", "key-1", types.ServiceID("svc-2"))
	require.NoError(t, err)

	calls := notifier.calls()
	require.Len(t, calls, 1)
	assert.Equal(t, accountID, calls[0].accountID)
	assert.Equal(t, types.ServiceID("svc-2"), calls[0].serviceID)
	assert.True(t, calls[0].connected)
	require.NotNil(t, calls[0].ctx, "NotifyStatus must receive a context")
	require.NoError(t, calls[0].ctx.Err(),
		"already-started NotifyStatus must use a background ctx, not the cancelled caller ctx")
}

// countingMgmtClient counts CreateProxyPeer calls, so tests can tell a reused client from
// a newly created peer.
type countingMgmtClient struct {
	mu        sync.Mutex
	calls     int
	lastToken string
}

func (m *countingMgmtClient) CreateProxyPeer(_ context.Context, req *proto.CreateProxyPeerRequest, _ ...grpc.CallOption) (*proto.CreateProxyPeerResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	m.lastToken = req.GetToken()
	return &proto.CreateProxyPeerResponse{Success: true}, nil
}

func (m *countingMgmtClient) token() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastToken
}

func (m *countingMgmtClient) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

// TestNetBird_AddPeer_ReplacesExitedClient covers a proxy peer deleted by Management (an
// ephemeral peer offline past its lifetime). Its embedded client stops for good, and the
// next mapping must create a new peer from its fresh token instead of reusing the dead
// client, keeping every service registered on the old one.
func TestNetBird_AddPeer_ReplacesExitedClient(t *testing.T) {
	mgmt := &countingMgmtClient{}
	nb := NewNetBird(context.Background(), "test-proxy", "invalid.test", ClientConfig{
		MgmtAddr: "http://invalid.test:9999",
	}, nil, nil, mgmt)
	nb.startClient = func(types.AccountID, *embed.Client) {}

	var deadMu sync.Mutex
	var dead *embed.Client
	nb.clientRunErr = func(c *embed.Client) error {
		deadMu.Lock()
		defer deadMu.Unlock()
		if c == dead {
			return errors.New("peer is not registered")
		}
		return nil
	}

	accountID := types.AccountID("account-1")
	require.NoError(t, nb.AddPeer(context.Background(), accountID, "domain1.test", "token-1", types.ServiceID("svc-1")))
	require.NoError(t, nb.AddPeer(context.Background(), accountID, "domain2.test", "token-2", types.ServiceID("svc-2")))
	require.Equal(t, 1, mgmt.count(), "a running client is reused")

	nb.clientsMux.RLock()
	old := nb.clients[accountID].client
	nb.clientsMux.RUnlock()
	deadMu.Lock()
	dead = old
	deadMu.Unlock()

	require.NoError(t, nb.AddPeer(context.Background(), accountID, "domain1.test", "token-3", types.ServiceID("svc-1")))

	assert.Equal(t, 2, mgmt.count(), "an exited client must be replaced by a new peer")
	assert.Equal(t, "token-3", mgmt.token(), "the fresh mapping token must create the new peer")
	nb.clientsMux.RLock()
	current := nb.clients[accountID]
	nb.clientsMux.RUnlock()
	require.NotNil(t, current, "the account must still have a client")
	assert.NotSame(t, old, current.client, "the dead client must not stay in place")
	assert.Equal(t, 2, nb.ServiceCount(accountID), "services of the dead client must move to the new one")
}

// TestNetBird_IdentityForIP_UnknownAccountReturnsFalse confirms that the
// public lookup short-circuits when no client has been registered for
// the queried account. The auth middleware uses ok=false as a fast deny.
func TestNetBird_IdentityForIP_UnknownAccountReturnsFalse(t *testing.T) {
	nb := mockNetBird()
	_, _, ok := nb.IdentityForIP("acct-missing", netip.MustParseAddr("100.64.0.10"))
	assert.False(t, ok, "unknown account must yield ok=false")
}

// TestClientEntry_IdentityForIP_NilClientGuard ensures the receiver
// methods stay safe when called on partially-initialized state, which
// can happen briefly during AddPeer setup or test fixtures.
func TestClientEntry_IdentityForIP_NilClientGuard(t *testing.T) {
	var e *clientEntry
	_, _, ok := e.IdentityForIP(netip.MustParseAddr("100.64.0.10"))
	assert.False(t, ok, "nil clientEntry must yield ok=false")

	e = &clientEntry{}
	_, _, ok = e.IdentityForIP(netip.MustParseAddr("100.64.0.10"))
	assert.False(t, ok, "clientEntry with nil embed.Client must yield ok=false")
}

// TestClientEntry_IdentityForIP_InvalidIPReturnsFalse covers the input
// guard so callers don't have to repeat the check.
func TestClientEntry_IdentityForIP_InvalidIPReturnsFalse(t *testing.T) {
	e := &clientEntry{}
	_, _, ok := e.IdentityForIP(netip.Addr{})
	assert.False(t, ok, "invalid IP must yield ok=false")
}

func TestNetBird_RemovePeer_NotifiesDisconnection(t *testing.T) {
	notifier := &mockStatusNotifier{}
	nb := NewNetBird(context.Background(), "test-proxy", "invalid.test", ClientConfig{
		MgmtAddr:     "http://invalid.test:9999",
		WGPort:       0,
		PreSharedKey: "",
	}, nil, notifier, &mockMgmtClient{})
	accountID := types.AccountID("account-1")

	err := nb.AddPeer(context.Background(), accountID, "domain1.test", "key-1", types.ServiceID("svc-1"))
	require.NoError(t, err)
	err = nb.AddPeer(context.Background(), accountID, "domain2.test", "key-1", types.ServiceID("svc-2"))
	require.NoError(t, err)

	// Remove one service — client stays, but disconnection notification fires.
	err = nb.RemovePeer(context.Background(), accountID, "domain1.test")
	require.NoError(t, err)
	assert.True(t, nb.HasClient(accountID))

	calls := notifier.calls()
	require.Len(t, calls, 1)
	assert.Equal(t, types.ServiceID("svc-1"), calls[0].serviceID)
	assert.False(t, calls[0].connected)
}

// TestNetBird_RemovePeer_TeardownIsAsync proves the fix for the receive-loop
// stall: RemovePeer must return promptly even when the client teardown blocks,
// because teardown runs off the caller's goroutine. The receive loop calls
// RemovePeer synchronously, so a blocking teardown inline would wedge it.
func TestNetBird_RemovePeer_TeardownIsAsync(t *testing.T) {
	nb := NewNetBird(context.Background(), "test-proxy", "invalid.test", ClientConfig{
		MgmtAddr: "http://invalid.test:9999",
	}, nil, &mockStatusNotifier{}, &mockMgmtClient{})

	accountID := types.AccountID("acct-async-teardown")
	key := DomainServiceKey("svc.example")

	teardownEntered := make(chan struct{})
	releaseTeardown := make(chan struct{})
	nb.SetClientLifecycle(nil, func(types.AccountID, any) {
		close(teardownEntered)
		<-releaseTeardown
	})

	nb.clientsMux.Lock()
	nb.clients[accountID] = &clientEntry{
		services: map[ServiceKey]serviceInfo{key: {serviceID: types.ServiceID("svc-1")}},
		started:  true,
		inbound:  struct{}{},
	}
	nb.clientsMux.Unlock()

	done := make(chan error, 1)
	go func() { done <- nb.RemovePeer(context.Background(), accountID, key) }()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("RemovePeer did not return while teardown was blocked — teardown is not async")
	}

	select {
	case <-teardownEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("teardown never ran")
	}

	close(releaseTeardown)
}

// TestNetBird_AddPeer_WaitsForTeardown proves the lifecycle lock serialises a
// new client bringup behind an in-flight teardown for the same account, so a
// slow client.Stop can never race a new client.Start for that account.
//
// It targets the handoff race specifically: AddPeer is launched immediately
// after RemovePeer returns, WITHOUT waiting for the teardown goroutine to start.
// This only passes if RemovePeer acquires the lifecycle lock synchronously
// (before returning) and hands it to the teardown goroutine — if the goroutine
// acquired the lock itself, AddPeer could win the lock in this window and start
// a replacement client while the old teardown is still pending.
func TestNetBird_AddPeer_WaitsForTeardown(t *testing.T) {
	nb := NewNetBird(context.Background(), "test-proxy", "invalid.test", ClientConfig{
		MgmtAddr: "http://invalid.test:9999",
	}, nil, &mockStatusNotifier{}, &mockMgmtClient{})
	nb.startClient = func(types.AccountID, *embed.Client) {}

	accountID := types.AccountID("acct-serialize")
	key := DomainServiceKey("svc.example")

	addEntered := make(chan struct{})
	releaseTeardown := make(chan struct{})
	nb.SetClientLifecycle(nil, func(types.AccountID, any) {
		// Block teardown until released. If AddPeer ever reaches createClientEntry
		// (signalled via the mgmt client below) while we hold the lock, the lock
		// failed to serialise and the test fails before we release.
		<-releaseTeardown
	})

	nb.clientsMux.Lock()
	nb.clients[accountID] = &clientEntry{
		services: map[ServiceKey]serviceInfo{key: {serviceID: types.ServiceID("svc-1")}},
		started:  true,
		inbound:  struct{}{},
	}
	nb.clientsMux.Unlock()

	// createClientEntry calls CreateProxyPeer; closing addEntered there tells us
	// AddPeer got past the lifecycle lock and into client creation.
	nb.mgmtClient = &signalMgmtClient{entered: addEntered}

	require.NoError(t, nb.RemovePeer(context.Background(), accountID, key))

	// Launch AddPeer with NO synchronisation against the teardown goroutine.
	addReturned := make(chan struct{})
	go func() {
		_ = nb.AddPeer(context.Background(), accountID, DomainServiceKey("svc2.example"), "key-2", types.ServiceID("svc-2"))
		close(addReturned)
	}()

	select {
	case <-addEntered:
		t.Fatal("AddPeer entered client creation while teardown held the lifecycle lock — handoff race not closed")
	case <-addReturned:
		t.Fatal("AddPeer completed while teardown held the lifecycle lock — not serialised")
	case <-time.After(300 * time.Millisecond):
	}

	close(releaseTeardown)
	select {
	case <-addReturned:
	case <-time.After(2 * time.Second):
		t.Fatal("AddPeer never completed after teardown released the lifecycle lock")
	}
}

// TestNotifyClientReady_UsesBackgroundCtx pins the contract that the
// post-Start hooks (readyHandler + statusNotifier.NotifyStatus) run on
// a fresh context.Background() rather than inheriting the AddPeer
// caller's request- or stream-scoped ctx. Without this, a cancelled
// caller ctx could abort the inbound listener bring-up or cause the
// management status notification to fail spuriously and leave the
// account in a half-connected state.
func TestNotifyClientReady_UsesBackgroundCtx(t *testing.T) {
	notifier := &mockStatusNotifier{}
	nb := NewNetBird(context.Background(), "test-proxy", "invalid.test", ClientConfig{
		MgmtAddr: "http://invalid.test:9999",
	}, nil, notifier, &mockMgmtClient{})

	accountID := types.AccountID("acct-async")
	// Pre-populate a client entry so notifyClientReady has something
	// to mark started + something to enumerate for NotifyStatus.
	nb.clientsMux.Lock()
	nb.clients[accountID] = &clientEntry{
		services: map[ServiceKey]serviceInfo{
			DomainServiceKey("svc.example"): {serviceID: types.ServiceID("svc-1")},
		},
	}
	nb.clientsMux.Unlock()

	var capturedReadyCtx context.Context
	nb.SetClientLifecycle(
		func(ctx context.Context, _ types.AccountID, _ *embed.Client) any {
			capturedReadyCtx = ctx
			return nil
		},
		nil,
	)

	// Drive the post-Start path directly; a real client.Start would
	// need a working management URL.
	nb.notifyClientReady(accountID, nil)

	require.NotNil(t, capturedReadyCtx, "readyHandler must have been invoked")
	require.NoError(t, capturedReadyCtx.Err(),
		"readyHandler must receive a background context, not an inherited cancelled one")
	deadline, ok := capturedReadyCtx.Deadline()
	assert.False(t, ok, "readyHandler ctx must have no deadline (background); got %v", deadline)

	calls := notifier.calls()
	require.Len(t, calls, 1, "NotifyStatus must be invoked once per registered service")
	require.NotNil(t, calls[0].ctx, "NotifyStatus must receive a context")
	require.NoError(t, calls[0].ctx.Err(),
		"NotifyStatus must receive a background context, not an inherited cancelled one")
}

// TestNetBird_ReplaceExitedClient_UsesSpareToken covers the client dying right after a
// mapping reused it, with no further mapping coming. The token that mapping carried is
// kept and spent once to create a new peer.
func TestNetBird_ReplaceExitedClient_UsesSpareToken(t *testing.T) {
	mgmt := &countingMgmtClient{}
	nb := NewNetBird(context.Background(), "test-proxy", "invalid.test", ClientConfig{
		MgmtAddr: "http://invalid.test:9999",
	}, nil, nil, mgmt)
	nb.startClient = func(types.AccountID, *embed.Client) {}

	var deadMu sync.Mutex
	var dead *embed.Client
	nb.clientRunErr = func(c *embed.Client) error {
		deadMu.Lock()
		defer deadMu.Unlock()
		if c == dead {
			return errors.New("peer is not registered")
		}
		return nil
	}

	accountID := types.AccountID("account-1")
	require.NoError(t, nb.AddPeer(context.Background(), accountID, "domain1.test", "token-1", types.ServiceID("svc-1")))
	// A snapshot arrives while the client still runs: it is reused and token-2 is kept.
	require.NoError(t, nb.AddPeer(context.Background(), accountID, "domain1.test", "token-2", types.ServiceID("svc-1")))
	require.Equal(t, 1, mgmt.count(), "a running client is reused")

	nb.clientsMux.RLock()
	oldEntry := nb.clients[accountID]
	nb.clientsMux.RUnlock()
	old := oldEntry.client
	deadMu.Lock()
	dead = old
	deadMu.Unlock()

	nb.replaceExitedClient(accountID, oldEntry)
	nb.replaceExitedClient(accountID, oldEntry)

	require.Eventually(t, func() bool {
		nb.clientsMux.RLock()
		defer nb.clientsMux.RUnlock()
		e, ok := nb.clients[accountID]
		return ok && e.client != old
	}, 10*time.Second, 10*time.Millisecond, "the dead client must be replaced using the spare token")
	assert.Equal(t, "token-2", mgmt.token(), "the kept token must create the new peer")
	assert.Equal(t, 2, mgmt.count(), "the spare token is spent once, even when asked twice")
}

// TestNetBird_RemovePeer_DropsSpareTokenOfRemovedService covers a service removed while
// its client keeps serving another one. The token kept from that service's mapping must
// be dropped, or a later client death would register the removed service again.
func TestNetBird_RemovePeer_DropsSpareTokenOfRemovedService(t *testing.T) {
	mgmt := &countingMgmtClient{}
	nb := NewNetBird(context.Background(), "test-proxy", "invalid.test", ClientConfig{
		MgmtAddr: "http://invalid.test:9999",
	}, nil, nil, mgmt)
	nb.startClient = func(types.AccountID, *embed.Client) {}

	accountID := types.AccountID("account-1")
	require.NoError(t, nb.AddPeer(context.Background(), accountID, "domain1.test", "token-1", types.ServiceID("svc-1")))
	// svc-2 reuses the running client, so its token-2 is kept as the spare.
	require.NoError(t, nb.AddPeer(context.Background(), accountID, "domain2.test", "token-2", types.ServiceID("svc-2")))
	require.NoError(t, nb.RemovePeer(context.Background(), accountID, "domain2.test"))
	require.Equal(t, 1, nb.ServiceCount(accountID), "svc-1 must still be served")

	nb.clientsMux.RLock()
	spare := nb.clients[accountID].spare
	nb.clientsMux.RUnlock()
	assert.Nil(t, spare, "the removed service's token must not stay as the spare")
}

// TestNetBird_ReplaceExitedClient_IgnoresStaleEntry covers a request that saw a client
// die after the account already moved to a new client. It must not spend the new
// client's spare token, or create another peer.
func TestNetBird_ReplaceExitedClient_IgnoresStaleEntry(t *testing.T) {
	mgmt := &countingMgmtClient{}
	nb := NewNetBird(context.Background(), "test-proxy", "invalid.test", ClientConfig{
		MgmtAddr: "http://invalid.test:9999",
	}, nil, nil, mgmt)
	nb.startClient = func(types.AccountID, *embed.Client) {}

	var deadMu sync.Mutex
	var dead *embed.Client
	nb.clientRunErr = func(c *embed.Client) error {
		deadMu.Lock()
		defer deadMu.Unlock()
		if c == dead {
			return errors.New("peer is not registered")
		}
		return nil
	}

	accountID := types.AccountID("account-1")
	require.NoError(t, nb.AddPeer(context.Background(), accountID, "domain1.test", "token-1", types.ServiceID("svc-1")))
	nb.clientsMux.RLock()
	stale := nb.clients[accountID]
	nb.clientsMux.RUnlock()
	deadMu.Lock()
	dead = stale.client
	deadMu.Unlock()

	// A mapping replaces the dead client, then another one leaves token-3 as the spare.
	require.NoError(t, nb.AddPeer(context.Background(), accountID, "domain1.test", "token-2", types.ServiceID("svc-1")))
	require.NoError(t, nb.AddPeer(context.Background(), accountID, "domain1.test", "token-3", types.ServiceID("svc-1")))
	require.Equal(t, 2, mgmt.count(), "the dead client must have been replaced once")

	nb.replaceExitedClient(accountID, stale)

	nb.clientsMux.RLock()
	current := nb.clients[accountID]
	spare := current.spare
	nb.clientsMux.RUnlock()
	assert.NotSame(t, stale, current, "the stale entry must not come back")
	require.NotNil(t, spare, "the current client's spare must not be spent")
	assert.Equal(t, "token-3", spare.token, "the current client's spare must be untouched")
}

// TestNetBird_DialContext_UsesCurrentClient covers an L4 service whose client is replaced
// while the service stays. The UDP relay keeps one dial function for its lifetime, so a
// dial after the replacement must go through the new client, not the stopped one.
func TestNetBird_DialContext_UsesCurrentClient(t *testing.T) {
	mgmt := &countingMgmtClient{}
	nb := NewNetBird(context.Background(), "test-proxy", "invalid.test", ClientConfig{
		MgmtAddr: "http://invalid.test:9999",
	}, nil, nil, mgmt)
	nb.startClient = func(types.AccountID, *embed.Client) {}

	var mu sync.Mutex
	var dead, dialed *embed.Client
	nb.clientRunErr = func(c *embed.Client) error {
		mu.Lock()
		defer mu.Unlock()
		if c == dead {
			return errors.New("peer is not registered")
		}
		return nil
	}
	nb.clientStart = func(context.Context, *embed.Client) error { return embed.ErrClientAlreadyStarted }
	errDialed := errors.New("dial recorded")
	nb.clientDial = func(_ context.Context, c *embed.Client, _, _ string) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		dialed = c
		return nil, errDialed
	}

	accountID := types.AccountID("account-1")
	svcKey := L4ServiceKey("svc-udp")
	require.NoError(t, nb.AddPeer(context.Background(), accountID, svcKey, "token-1", types.ServiceID("svc-udp")))
	old, ok := nb.GetClient(accountID)
	require.True(t, ok, "the account must have a client")
	mu.Lock()
	dead = old
	mu.Unlock()

	require.NoError(t, nb.AddPeer(context.Background(), accountID, svcKey, "token-2", types.ServiceID("svc-udp")))
	current, ok := nb.GetClient(accountID)
	require.True(t, ok, "the account must still have a client")
	require.NotSame(t, old, current, "the dead client must have been replaced")

	_, err := nb.DialContext(context.Background(), accountID, "udp", "10.0.0.1:53")
	require.ErrorIs(t, err, errDialed)
	mu.Lock()
	defer mu.Unlock()
	assert.Same(t, current, dialed, "the dial must go through the replacement client")
}

func TestNetBird_DialContext_RequiresExistingClient(t *testing.T) {
	nb := mockNetBird()
	_, err := nb.DialContext(context.Background(), "unknown", "tcp", "10.0.0.1:80")
	assert.ErrorIs(t, err, ErrNoPeerConnection)
}

// TestNetBird_DialContext_ReplacesExitedClient covers an account with only L4 services.
// No HTTP request ever reaches RoundTrip, so a TCP or UDP dial must notice the dead
// client itself and spend the spare token to replace it.
func TestNetBird_DialContext_ReplacesExitedClient(t *testing.T) {
	mgmt := &countingMgmtClient{}
	nb := NewNetBird(context.Background(), "test-proxy", "invalid.test", ClientConfig{
		MgmtAddr: "http://invalid.test:9999",
	}, nil, nil, mgmt)
	nb.startClient = func(types.AccountID, *embed.Client) {}

	var mu sync.Mutex
	var dead *embed.Client
	nb.clientRunErr = func(c *embed.Client) error {
		mu.Lock()
		defer mu.Unlock()
		if c == dead {
			return errors.New("peer is not registered")
		}
		return nil
	}
	nb.clientStart = func(_ context.Context, c *embed.Client) error {
		mu.Lock()
		defer mu.Unlock()
		if c == dead {
			return embed.ErrClientRunExited
		}
		return embed.ErrClientAlreadyStarted
	}
	nb.clientDial = func(context.Context, *embed.Client, string, string) (net.Conn, error) {
		return nil, errors.New("engine not started")
	}

	accountID := types.AccountID("account-1")
	svcKey := L4ServiceKey("svc-tcp")
	require.NoError(t, nb.AddPeer(context.Background(), accountID, svcKey, "token-1", types.ServiceID("svc-tcp")))
	// A snapshot arrives while the client still runs: it is reused and token-2 is kept.
	require.NoError(t, nb.AddPeer(context.Background(), accountID, svcKey, "token-2", types.ServiceID("svc-tcp")))
	require.Equal(t, 1, mgmt.count(), "a running client is reused")

	old, ok := nb.GetClient(accountID)
	require.True(t, ok, "the account must have a client")
	mu.Lock()
	dead = old
	mu.Unlock()

	_, err := nb.DialContext(context.Background(), accountID, "tcp", "10.0.0.1:22")
	assert.ErrorIs(t, err, embed.ErrClientRunExited, "a dial through a dead client must report it")

	require.Eventually(t, func() bool {
		c, ok := nb.GetClient(accountID)
		return ok && c != old
	}, 10*time.Second, 10*time.Millisecond, "an L4 dial must replace the dead client using the spare token")
	assert.Equal(t, "token-2", mgmt.token(), "the kept token must create the new peer")
	assert.Equal(t, 1, nb.ServiceCount(accountID), "the L4 service must move to the new client")
}

// TestNetBird_DialContext_StartsClient covers an L4-only account whose client startup
// timed out. No HTTP request will retry Start, so the next TCP or UDP dial must start
// the client before dialing through it.
func TestNetBird_DialContext_StartsClient(t *testing.T) {
	nb := mockNetBird()

	var mu sync.Mutex
	var started, dialed *embed.Client
	nb.clientStart = func(_ context.Context, c *embed.Client) error {
		mu.Lock()
		defer mu.Unlock()
		started = c
		return nil
	}
	errDialed := errors.New("dial recorded")
	nb.clientDial = func(_ context.Context, c *embed.Client, _, _ string) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		dialed = c
		return nil, errDialed
	}

	accountID := types.AccountID("account-1")
	require.NoError(t, nb.AddPeer(context.Background(), accountID, L4ServiceKey("svc-tcp"), "token-1", types.ServiceID("svc-tcp")))
	client, ok := nb.GetClient(accountID)
	require.True(t, ok, "the account must have a client")

	_, err := nb.DialContext(context.Background(), accountID, "tcp", "10.0.0.1:22")
	require.ErrorIs(t, err, errDialed)
	mu.Lock()
	defer mu.Unlock()
	assert.Same(t, client, started, "the dial must start the account's client")
	assert.Same(t, client, dialed, "the dial must go through the started client")
}

// TestNetBird_DialContext_StartFailure covers a startup that fails again on the dial.
// The dial must report the start failure instead of dialing a client that is not up.
func TestNetBird_DialContext_StartFailure(t *testing.T) {
	nb := mockNetBird()
	nb.clientStart = func(context.Context, *embed.Client) error { return context.DeadlineExceeded }
	nb.clientDial = func(context.Context, *embed.Client, string, string) (net.Conn, error) {
		t.Error("a client that failed to start must not be dialed")
		return nil, errors.New("unexpected dial")
	}

	accountID := types.AccountID("account-1")
	require.NoError(t, nb.AddPeer(context.Background(), accountID, L4ServiceKey("svc-tcp"), "token-1", types.ServiceID("svc-tcp")))

	_, err := nb.DialContext(context.Background(), accountID, "tcp", "10.0.0.1:22")
	assert.ErrorIs(t, err, ErrClientStartFailed)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
}

// TestNetBird_DialContext_StartCompletesReadiness covers a background startup that timed
// out, followed by a dial that starts the client. The dial started it, so it must mark the
// client started and tell Management the service is connected, exactly once.
func TestNetBird_DialContext_StartCompletesReadiness(t *testing.T) {
	notifier := &mockStatusNotifier{}
	nb := NewNetBird(context.Background(), "test-proxy", "invalid.test", ClientConfig{
		MgmtAddr: "http://invalid.test:9999",
	}, nil, notifier, &mockMgmtClient{})
	// The background startup timed out: it neither started the client nor ran readiness.
	nb.startClient = func(types.AccountID, *embed.Client) {}

	var mu sync.Mutex
	running := false
	nb.clientStart = func(context.Context, *embed.Client) error {
		mu.Lock()
		defer mu.Unlock()
		if running {
			return embed.ErrClientAlreadyStarted
		}
		running = true
		return nil
	}
	nb.clientDial = func(context.Context, *embed.Client, string, string) (net.Conn, error) {
		return nil, errors.New("dial recorded")
	}

	accountID := types.AccountID("account-1")
	require.NoError(t, nb.AddPeer(context.Background(), accountID, L4ServiceKey("svc-tcp"), "token-1", types.ServiceID("svc-tcp")))
	require.Empty(t, notifier.calls(), "no readiness before the client starts")

	_, _ = nb.DialContext(context.Background(), accountID, "tcp", "10.0.0.1:22")
	_, _ = nb.DialContext(context.Background(), accountID, "tcp", "10.0.0.1:22")

	require.Eventually(t, func() bool {
		nb.clientsMux.RLock()
		defer nb.clientsMux.RUnlock()
		return nb.clients[accountID].started
	}, 5*time.Second, 10*time.Millisecond, "the dial that started the client must mark it started")
	require.Eventually(t, func() bool { return len(notifier.calls()) == 1 },
		5*time.Second, 10*time.Millisecond, "readiness must report the service connected")
	require.Never(t, func() bool { return len(notifier.calls()) > 1 },
		200*time.Millisecond, 10*time.Millisecond, "readiness must run once, from the dial that started the client")
	calls := notifier.calls()
	assert.Equal(t, types.ServiceID("svc-tcp"), calls[0].serviceID, "the L4 service must be reported")
	assert.True(t, calls[0].connected, "the service must be reported connected")
}

// TestNetBird_RunClientStartup_SkipsReadinessWhenStartedElsewhere covers a request or dial
// that started the client before the background startup got the lock. That caller ran
// readiness already, so the background startup must not run it a second time.
func TestNetBird_RunClientStartup_SkipsReadinessWhenStartedElsewhere(t *testing.T) {
	notifier := &mockStatusNotifier{}
	nb := NewNetBird(context.Background(), "test-proxy", "invalid.test", ClientConfig{
		MgmtAddr: "http://invalid.test:9999",
	}, nil, notifier, &mockMgmtClient{})
	nb.startClient = func(types.AccountID, *embed.Client) {}
	nb.clientStart = func(context.Context, *embed.Client) error { return embed.ErrClientAlreadyStarted }

	accountID := types.AccountID("account-1")
	require.NoError(t, nb.AddPeer(context.Background(), accountID, L4ServiceKey("svc-tcp"), "token-1", types.ServiceID("svc-tcp")))
	client, ok := nb.GetClient(accountID)
	require.True(t, ok, "the account must have a client")

	nb.runClientStartup(accountID, client)

	assert.Empty(t, notifier.calls(), "readiness belongs to the caller whose Start started the client")
}

// TestNetBird_DialContext_ReadinessSkipsReplacedEntry covers an entry replaced while the
// request-driven readiness waited for the account lifecycle lock. Readiness belongs to the
// client that was started, so it must not mark the replacement started or report it.
func TestNetBird_DialContext_ReadinessSkipsReplacedEntry(t *testing.T) {
	notifier := &mockStatusNotifier{}
	nb := NewNetBird(context.Background(), "test-proxy", "invalid.test", ClientConfig{
		MgmtAddr: "http://invalid.test:9999",
	}, nil, notifier, &mockMgmtClient{})
	nb.startClient = func(types.AccountID, *embed.Client) {}
	nb.clientStart = func(context.Context, *embed.Client) error { return nil }
	nb.clientDial = func(context.Context, *embed.Client, string, string) (net.Conn, error) {
		return nil, errors.New("dial recorded")
	}

	accountID := types.AccountID("account-1")
	require.NoError(t, nb.AddPeer(context.Background(), accountID, L4ServiceKey("svc-tcp"), "token-1", types.ServiceID("svc-tcp")))

	// Hold the lifecycle lock, as a RemovePeer/AddPeer pair would, so readiness has to wait.
	lifecycle := nb.accountLifecycle(accountID)
	lifecycle.Lock()
	_, _ = nb.DialContext(context.Background(), accountID, "tcp", "10.0.0.1:22")

	nb.clientsMux.Lock()
	old := nb.clients[accountID]
	replacement := &clientEntry{client: old.client, services: old.services}
	nb.clients[accountID] = replacement
	nb.clientsMux.Unlock()
	lifecycle.Unlock()

	require.Never(t, func() bool {
		nb.clientsMux.RLock()
		defer nb.clientsMux.RUnlock()
		return replacement.started || len(notifier.calls()) > 0
	}, 300*time.Millisecond, 10*time.Millisecond, "readiness must not run for a replaced entry")
}
