package client

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/iface"
	"github.com/netbirdio/netbird/relay/server"
	"github.com/netbirdio/netbird/shared/relay/messages"
)

type openResult struct {
	conn *Conn
	err  error
}

func startStaleTestRelay(t *testing.T, address string) server.ListenerConfig {
	t.Helper()

	cfg := server.ListenerConfig{Address: address}
	srv, err := server.NewServer(newManagerTestServerConfig(address))
	require.NoError(t, err)

	errChan := make(chan error, 1)
	go func() {
		if err := srv.Listen(cfg); err != nil {
			errChan <- err
		}
	}()
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	require.NoError(t, waitForServerToStart(errChan))
	return cfg
}

func serveStaleTestManager(t *testing.T, ctx context.Context, peerID string, relay server.ListenerConfig) *Manager {
	t.Helper()

	m := NewManager(ctx, toURL(relay), peerID, iface.DefaultMTU)
	require.NoError(t, m.Serve())
	return m
}

func waitOpenResult(t *testing.T, results <-chan openResult) openResult {
	t.Helper()

	select {
	case res := <-results:
		return res
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the open to return")
		return openResult{}
	}
}

func isClosed(conn *Conn) bool {
	select {
	case <-conn.Context().Done():
		return true
	default:
		return false
	}
}

// A peer first reached through relay R1 that is later reached through R2 has
// restarted onto R2: the R1 connection is dead and must be released.
func TestOpenConn_ClosesStaleConnOnOtherRelay(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	r1 := startStaleTestRelay(t, "localhost:52301")
	r2 := startStaleTestRelay(t, "localhost:52302")

	alice := serveStaleTestManager(t, ctx, "alice", r1)
	serveStaleTestManager(t, ctx, "bob", r1)
	serveStaleTestManager(t, ctx, "carol", r1)
	bobOnR2 := serveStaleTestManager(t, ctx, "bob", r2)
	bobR2Addr, _, err := bobOnR2.RelayInstanceAddress()
	require.NoError(t, err)
	r1Addr, _, err := alice.RelayInstanceAddress()
	require.NoError(t, err)

	viaR1, err := alice.OpenConn(ctx, r1Addr, "bob", netip.Addr{})
	require.NoError(t, err)
	carolConn, err := alice.OpenConn(ctx, r1Addr, "carol", netip.Addr{})
	require.NoError(t, err)

	viaR2, err := alice.OpenConn(ctx, bobR2Addr, "bob", netip.Addr{})
	require.NoError(t, err)

	assert.True(t, isClosed(viaR1), "the connection to the peer on the previous relay must be closed")
	assert.False(t, isClosed(viaR2), "the new connection must stay open")
	assert.False(t, isClosed(carolConn), "an unrelated peer's connection on the same relay must be untouched")
	session := alice.relayClient.CurrentSession()
	require.NotNil(t, session, "the home client must have a session")
	session.mu.Lock()
	_, tracked := session.conns[messages.HashID("bob")]
	session.mu.Unlock()
	assert.False(t, tracked, "the home client must no longer track the peer")
}

// The same cleanup applies when the peer moves from a foreign relay to the home relay.
func TestOpenConn_ClosesStaleForeignConnWhenPeerReturnsHome(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	r1 := startStaleTestRelay(t, "localhost:52311")
	r2 := startStaleTestRelay(t, "localhost:52312")

	alice := serveStaleTestManager(t, ctx, "alice", r1)
	serveStaleTestManager(t, ctx, "bob", r1)
	bobOnR2 := serveStaleTestManager(t, ctx, "bob", r2)
	bobR2Addr, _, err := bobOnR2.RelayInstanceAddress()
	require.NoError(t, err)
	r1Addr, _, err := alice.RelayInstanceAddress()
	require.NoError(t, err)

	viaR2, err := alice.OpenConn(ctx, bobR2Addr, "bob", netip.Addr{})
	require.NoError(t, err)
	viaR1, err := alice.OpenConn(ctx, r1Addr, "bob", netip.Addr{})
	require.NoError(t, err)

	assert.True(t, isClosed(viaR2), "the foreign relay connection must be closed")
	assert.False(t, isClosed(viaR1), "the home relay connection must stay open")
}

// A failed dial through the new relay must not discard the working connection.
func TestOpenConn_KeepsConnWhenOpenOnOtherRelayFails(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	r1 := startStaleTestRelay(t, "localhost:52321")
	r2 := startStaleTestRelay(t, "localhost:52322")

	alice := serveStaleTestManager(t, ctx, "alice", r1)
	serveStaleTestManager(t, ctx, "bob", r1)
	// A peer on R2 so the R2 address is known, but not bob.
	other := serveStaleTestManager(t, ctx, "other", r2)
	r2Addr, _, err := other.RelayInstanceAddress()
	require.NoError(t, err)
	r1Addr, _, err := alice.RelayInstanceAddress()
	require.NoError(t, err)

	viaR1, err := alice.OpenConn(ctx, r1Addr, "bob", netip.Addr{})
	require.NoError(t, err)

	failCtx, failCancel := context.WithTimeout(ctx, 2*time.Second)
	t.Cleanup(failCancel)
	_, err = alice.OpenConn(failCtx, r2Addr, "bob", netip.Addr{})
	require.Error(t, err)

	assert.False(t, isClosed(viaR1), "the connection must survive a failed open on another relay")
}

// Opening the same peer again on the same relay is rejected and leaves the
// existing connection in place.
func TestOpenConn_SameRelayKeepsExistingConn(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	r1 := startStaleTestRelay(t, "localhost:52331")

	alice := serveStaleTestManager(t, ctx, "alice", r1)
	serveStaleTestManager(t, ctx, "bob", r1)
	r1Addr, _, err := alice.RelayInstanceAddress()
	require.NoError(t, err)

	first, err := alice.OpenConn(ctx, r1Addr, "bob", netip.Addr{})
	require.NoError(t, err)

	_, err = alice.OpenConn(ctx, r1Addr, "bob", netip.Addr{})
	require.True(t, errors.Is(err, ErrConnAlreadyExists), "got %v", err)

	assert.False(t, isClosed(first), "the existing connection must stay open")
}

// Two opens for the same peer on different relays run one after the other, so
// the later one closes the connection of the earlier one and exactly one survives.
func TestOpenConn_OverlappingOpensLeaveOneConn(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	r1 := startStaleTestRelay(t, "localhost:52341")
	r2 := startStaleTestRelay(t, "localhost:52342")

	alice := serveStaleTestManager(t, ctx, "alice", r1)
	serveStaleTestManager(t, ctx, "bob", r1)
	bobOnR2 := serveStaleTestManager(t, ctx, "bob", r2)
	bobR2Addr, _, err := bobOnR2.RelayInstanceAddress()
	require.NoError(t, err)
	r1Addr, _, err := alice.RelayInstanceAddress()
	require.NoError(t, err)

	results := make(chan openResult, 2)
	for _, addr := range []string{r1Addr, bobR2Addr} {
		go func(addr string) {
			conn, err := alice.OpenConn(ctx, addr, "bob", netip.Addr{})
			results <- openResult{conn: conn, err: err}
		}(addr)
	}

	conns := make([]*Conn, 0, 2)
	for range 2 {
		res := waitOpenResult(t, results)
		require.NoError(t, res.err)
		conns = append(conns, res.conn)
	}

	open := 0
	for _, conn := range conns {
		if !isClosed(conn) {
			open++
		}
	}
	assert.Equal(t, 1, open, "exactly one connection to the peer must stay open")
}

// An open waits while another open for the same peer is running, and opens for
// other peers go on meanwhile.
func TestOpenConn_WaitsForRunningOpenOfSamePeer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	r1 := startStaleTestRelay(t, "localhost:52351")

	alice := serveStaleTestManager(t, ctx, "alice", r1)
	serveStaleTestManager(t, ctx, "bob", r1)
	serveStaleTestManager(t, ctx, "carol", r1)
	r1Addr, _, err := alice.RelayInstanceAddress()
	require.NoError(t, err)

	// Stands in for an open to bob that is still dialing.
	require.NoError(t, alice.peerOpens.Lock(ctx, "bob"))

	results := make(chan openResult, 1)
	go func() {
		conn, err := alice.OpenConn(ctx, r1Addr, "bob", netip.Addr{})
		results <- openResult{conn: conn, err: err}
	}()

	carolConn, err := alice.OpenConn(ctx, r1Addr, "carol", netip.Addr{})
	require.NoError(t, err, "an open for another peer must not wait")
	assert.False(t, isClosed(carolConn), "the connection to the other peer must be open")

	select {
	case <-results:
		t.Fatal("the open must wait for the running open of the same peer")
	case <-time.After(200 * time.Millisecond):
	}

	alice.peerOpens.Unlock("bob")

	res := waitOpenResult(t, results)
	require.NoError(t, res.err)
	assert.False(t, isClosed(res.conn), "the connection must be open once the earlier open is done")
}

// A caller that is cancelled while it waits for the running open of the same
// peer returns without opening a connection.
func TestOpenConn_CancelledWhileWaitingDoesNotOpen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	r1 := startStaleTestRelay(t, "localhost:52361")

	alice := serveStaleTestManager(t, ctx, "alice", r1)
	serveStaleTestManager(t, ctx, "bob", r1)
	r1Addr, _, err := alice.RelayInstanceAddress()
	require.NoError(t, err)

	require.NoError(t, alice.peerOpens.Lock(ctx, "bob"))

	waitCtx, waitCancel := context.WithCancel(ctx)
	t.Cleanup(waitCancel)
	results := make(chan openResult, 1)
	go func() {
		conn, err := alice.OpenConn(waitCtx, r1Addr, "bob", netip.Addr{})
		results <- openResult{conn: conn, err: err}
	}()

	select {
	case <-results:
		t.Fatal("the open must wait for the running open of the same peer")
	case <-time.After(200 * time.Millisecond):
	}
	waitCancel()

	res := waitOpenResult(t, results)
	require.ErrorIs(t, res.err, context.Canceled)

	alice.peerOpens.Unlock("bob")

	session := alice.relayClient.CurrentSession()
	require.NotNil(t, session, "the home client must have a session")
	session.mu.Lock()
	_, tracked := session.conns[messages.HashID("bob")]
	session.mu.Unlock()
	assert.False(t, tracked, "a cancelled open must not leave a connection to the peer")
}

// A caller that is cancelled while its foreign relay dial is still running returns
// right away, so the next open for the same peer does not wait for that dial.
func TestOpenConn_CancelledForeignDialDoesNotHoldNextOpen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	r1 := startStaleTestRelay(t, "localhost:52371")

	alice := serveStaleTestManager(t, ctx, "alice", r1)
	serveStaleTestManager(t, ctx, "bob", r1)
	r1Addr, _, err := alice.RelayInstanceAddress()
	require.NoError(t, err)
	stalling := stallingRelayListener(t)

	dialCtx, dialCancel := context.WithCancel(ctx)
	t.Cleanup(dialCancel)
	results := make(chan openResult, 1)
	go func() {
		conn, err := alice.OpenConn(dialCtx, stalling, "bob", netip.Addr{})
		results <- openResult{conn: conn, err: err}
	}()

	// The track is published before the dial starts, so its presence means the
	// dial is in flight.
	require.Eventually(t, func() bool {
		alice.relayClientsMutex.RLock()
		defer alice.relayClientsMutex.RUnlock()
		_, ok := alice.relayClients[stalling]
		return ok
	}, 5*time.Second, 5*time.Millisecond, "the foreign relay dial did not start")

	dialCancel()

	select {
	case res := <-results:
		require.ErrorIs(t, res.err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("a cancelled open must not wait for the foreign relay dial")
	}

	openCtx, openCancel := context.WithTimeout(ctx, 2*time.Second)
	t.Cleanup(openCancel)
	conn, err := alice.OpenConn(openCtx, r1Addr, "bob", netip.Addr{})
	require.NoError(t, err, "the next open for the peer must not wait for the cancelled one")
	assert.False(t, isClosed(conn), "the connection of the next open must be open")
}

// A relay that stopped taking writes must not delay opens. The stale connection on
// it is closed locally, and its unsubscribe stays behind in the background.
func TestOpenConn_StuckRelayDoesNotDelayOpens(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	r1 := startStaleTestRelay(t, "localhost:52381")
	r2 := startStaleTestRelay(t, "localhost:52382")

	alice := serveStaleTestManager(t, ctx, "alice", r1)
	serveStaleTestManager(t, ctx, "bob", r1)
	bobOnR2 := serveStaleTestManager(t, ctx, "bob", r2)
	serveStaleTestManager(t, ctx, "carol", r2)
	r2Addr, _, err := bobOnR2.RelayInstanceAddress()
	require.NoError(t, err)
	r1Addr, _, err := alice.RelayInstanceAddress()
	require.NoError(t, err)

	viaR1, err := alice.OpenConn(ctx, r1Addr, "bob", netip.Addr{})
	require.NoError(t, err)

	// From here R1 takes no subscription message from alice.
	home := alice.relayClient.CurrentSession()
	require.NotNil(t, home, "the home client must have a session")
	gate := newGatedRelayedConn(t, home.stateSubscription.relayConn)
	home.stateSubscription.relayConn = gate

	results := make(chan openResult, 1)
	go func() {
		conn, err := alice.OpenConn(ctx, r2Addr, "bob", netip.Addr{})
		results <- openResult{conn: conn, err: err}
	}()
	res := waitOpenResult(t, results)
	require.NoError(t, res.err, "the open of the moved peer must not wait for the stuck relay")
	assert.True(t, isClosed(viaR1), "the connection on the stuck relay must be closed")
	assert.False(t, isClosed(res.conn), "the new connection must be open")

	require.Eventually(t, func() bool {
		return gate.attempted() == 1
	}, 2*time.Second, 5*time.Millisecond, "the unsubscribe write to the stuck relay must start")

	// Carol never used R1, her open only looks for stale connections there.
	go func() {
		conn, err := alice.OpenConn(ctx, r2Addr, "carol", netip.Addr{})
		results <- openResult{conn: conn, err: err}
	}()
	res = waitOpenResult(t, results)
	require.NoError(t, res.err, "the open of another peer must not wait for the stuck relay")
	assert.False(t, isClosed(res.conn), "the connection to the other peer must be open")

	assert.Empty(t, gate.written(), "the unsubscribe must still be stuck when the opens returned")
}
