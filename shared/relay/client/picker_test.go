package client

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/relay/server"
	"github.com/netbirdio/netbird/shared/relay/auth/allow"
	relayAuth "github.com/netbirdio/netbird/shared/relay/auth/hmac"
)

func TestServerPicker_UnavailableServers(t *testing.T) {
	const (
		timeout = 5 * time.Second
		margin  = 5 * time.Second
	)
	sp := ServerPicker{
		TokenStore:        nil,
		PeerID:            "test",
		ConnectionTimeout: timeout,
	}
	// A name under .invalid never resolves (RFC 6761 section 6.4), so the dials
	// fail without depending on how fast a DNS server answers.
	sp.ServerURLs.Store([]string{"rel://dummy1.invalid", "rel://dummy2.invalid"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	picked := make(chan error, 1)
	go func() {
		_, err := sp.Pick(ctx)
		picked <- err
	}()

	// Pick gives up at its connection timeout when a dial hangs, so the wait
	// needs room beyond it.
	select {
	case err := <-picked:
		require.Error(t, err, "Pick must fail when no server is reachable")
	case <-time.After(timeout + margin):
		t.Fatal("Pick() took too long to complete")
	}
}

// countingAuth counts the auth messages a relay server receives. The server
// validates an auth message before it registers the peer, so the count is the
// number of times a peer was registered on that relay.
type countingAuth struct {
	allow.Auth
	count atomic.Int32
}

func (a *countingAuth) Validate(data any) error {
	a.count.Add(1)
	return a.Auth.Validate(data)
}

func startCountingRelayServer(t *testing.T) (server.ListenerConfig, *countingAuth) {
	t.Helper()

	address, _ := freeAddr(t)
	cfg := server.ListenerConfig{Address: address}
	counter := &countingAuth{}
	srvCfg := newManagerTestServerConfig(cfg.Address)
	srvCfg.AuthValidator = counter
	srv, err := server.NewServer(srvCfg)
	require.NoError(t, err, "create relay server")

	errChan := make(chan error, 1)
	go func() {
		if err := srv.Listen(cfg); err != nil {
			errChan <- err
		}
	}()
	t.Cleanup(func() {
		_ = srv.Shutdown(context.Background())
	})
	require.NoError(t, waitForServerToStart(errChan), "start relay server")
	return cfg, counter
}

func TestServerPicker_LosingDialNeverRegistersPeer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	sp := &ServerPicker{
		TokenStore:        &relayAuth.TokenStore{},
		PeerID:            "alice",
		ConnectionTimeout: lifecycleTestTimeout,
	}
	winnerCfg, winnerAuths := startCountingRelayServer(t)
	loserCfg, loserAuths := startCountingRelayServer(t)

	// Both transport connections are up before the picker sees either result,
	// so the loser is past the dial step when the winner is chosen.
	urls := []string{"rel://" + winnerCfg.Address, "rel://" + loserCfg.Address}
	results := make(chan connResult, len(urls))
	for i, url := range urls {
		connected := make(chan connResult, 1)
		sp.startConnection(ctx, connected, url, i)
		cr := <-connected
		require.NoError(t, cr.Err, "dial %s", url)
		results <- cr
	}

	picked := make(chan connResult)
	processed := make(chan struct{})
	go func() {
		defer close(processed)
		sp.processConnResults(ctx, ctx, results, picked, make(chan struct{}, maxConcurrentServers), func() {})
	}()

	var winner connResult
	select {
	case winner = <-picked:
	case <-time.After(lifecycleTestTimeout):
		t.Fatal("the picker did not hand over a session")
	}
	require.NoError(t, winner.Err, "the pick must succeed")
	require.NotNil(t, winner.Session, "the winner must carry its session")
	t.Cleanup(func() { _ = winner.Client.Close() })

	// Wait until the picker has dealt with the loser as well.
	select {
	case <-processed:
	case <-time.After(lifecycleTestTimeout):
		t.Fatal("the picker did not finish handling the results")
	}

	// The loser's connection is dropped, which is closed from the relay's side
	// of the wire too, but it was never authenticated.
	assert.Equal(t, int32(1), winnerAuths.count.Load(), "the chosen relay must be authenticated once")
	assert.Zero(t, loserAuths.count.Load(), "a relay whose dial lost must never receive the auth message")
}

func TestServerPicker_PickDoesNotWaitForSlowLoser(t *testing.T) {
	// The proxy forwards TCP only, so keep the relay client off QUIC.
	t.Setenv(EnvRelayTransport, string(TransportModeWS))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	fastCfg := startRelayServer(t)
	slowCfg, slowAuths := startCountingRelayServer(t)
	fast := startRelayProxy(t, fastCfg.Address)
	slow := startRelayProxy(t, slowCfg.Address)

	// Both proxies hold their dial in the transport step. The fast one is only
	// released once the slow dial is in flight, so the slow dial is cancelled
	// by the pick and not before it started.
	fast.pause()
	slow.pause()
	sp := &ServerPicker{
		TokenStore:        &relayAuth.TokenStore{},
		PeerID:            "alice",
		ConnectionTimeout: lifecycleTestTimeout,
	}
	sp.ServerURLs.Store([]string{"rel://" + slow.addr, "rel://" + fast.addr})

	type pickResult struct {
		s   *session
		err error
	}
	picked := make(chan pickResult, 1)
	go func() {
		s, err := sp.Pick(ctx)
		picked <- pickResult{s, err}
	}()

	require.Eventually(t, func() bool {
		return slow.acceptedConns() == 1 && fast.acceptedConns() == 1
	}, lifecycleTestTimeout, 5*time.Millisecond, "both dials must be in flight before the fast relay is released")
	fast.resume()

	var res pickResult
	select {
	case res = <-picked:
	case <-time.After(lifecycleTestTimeout):
		t.Fatal("the pick waited for the held slow dial")
	}
	require.NoError(t, res.err, "the fast relay must win while the slow dial is held")
	t.Cleanup(func() { _ = res.s.Close(true) })

	// Once the held dial is released it must not register the peer.
	slow.resume()
	require.Eventually(t, func() bool {
		return slow.liveConns() == 0
	}, lifecycleTestTimeout, 5*time.Millisecond, "the aborted dial must not leave a connection behind")
	assert.Zero(t, slowAuths.count.Load(), "the slow relay must never receive the auth message")
}

func TestServerPicker_TimesOutWithMoreServersThanDialSlots(t *testing.T) {
	// The proxy forwards TCP only, so keep the relay client off QUIC.
	t.Setenv(EnvRelayTransport, string(TransportModeWS))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	// The paused proxy holds every dial, so the dial slots stay taken and the
	// servers beyond them are never started.
	proxy := startRelayProxy(t, startRelayServer(t).Address)
	proxy.pause()
	t.Cleanup(proxy.resume)

	urls := make([]string, 2*maxConcurrentServers+1)
	for i := range urls {
		urls[i] = "rel://" + proxy.addr
	}
	sp := &ServerPicker{
		TokenStore:        &relayAuth.TokenStore{},
		PeerID:            "alice",
		ConnectionTimeout: 300 * time.Millisecond,
	}
	sp.ServerURLs.Store(urls)

	done := make(chan error, 1)
	go func() {
		_, err := sp.Pick(ctx)
		done <- err
	}()

	select {
	case err := <-done:
		require.Error(t, err, "no relay answers, so the pick must fail")
	case <-time.After(lifecycleTestTimeout):
		t.Fatal("the pick did not return after its timeout")
	}
}

func TestServerPicker_ClosesSessionNobodyTook(t *testing.T) {
	// The proxy forwards TCP only, so keep the relay client off QUIC.
	t.Setenv(EnvRelayTransport, string(TransportModeWS))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	proxy := startRelayProxy(t, startRelayServer(t).Address)
	sp := &ServerPicker{
		TokenStore:        &relayAuth.TokenStore{},
		PeerID:            "alice",
		ConnectionTimeout: 200 * time.Millisecond,
	}
	sp.ServerURLs.Store([]string{"rel://" + proxy.addr})

	// The paused proxy keeps the handshake in flight past the pick timeout, so
	// the connection can only complete after the caller has given up.
	proxy.pause()
	_, err := sp.Pick(ctx)
	require.Error(t, err, "the pick must give up while the handshake is held")
	require.Eventually(t, func() bool {
		return proxy.liveConns() == 1
	}, lifecycleTestTimeout, 5*time.Millisecond, "the candidate must still be connecting after the pick gave up")
	proxy.resume()

	require.Eventually(t, func() bool {
		return proxy.liveConns() == 0
	}, lifecycleTestTimeout, 5*time.Millisecond, "a connection that completes after the pick gave up must be closed")
	assert.Equal(t, 1, proxy.acceptedConns(), "the candidate must have dialed once")
}

// A relay closes a connection that does not authenticate in time, which can
// happen to a transport waiting behind stalled attempts. The picker must not
// lose such a server.
func TestServerPicker_RedialsTransportThatWaitedTooLong(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	sp := &ServerPicker{
		TokenStore:        &relayAuth.TokenStore{},
		PeerID:            "alice",
		ConnectionTimeout: lifecycleTestTimeout,
	}
	cfg, auths := startCountingRelayServer(t)

	results := make(chan connResult, 1)
	sp.startConnection(ctx, results, "rel://"+cfg.Address, 0)
	cr := <-results
	require.NoError(t, cr.Err, "dial")

	// Stand in for the relay giving up on the queued connection.
	require.NoError(t, cr.transport.conn.Close())
	cr.transport.dialedAt = time.Now().Add(-maxQueuedTransportAge)
	results <- cr

	picked := make(chan connResult)
	go sp.processConnResults(ctx, ctx, results, picked, make(chan struct{}, maxConcurrentServers), func() {})

	select {
	case winner := <-picked:
		require.NoError(t, winner.Err, "the server must still be picked")
		t.Cleanup(func() { _ = winner.Client.Close() })
	case <-time.After(lifecycleTestTimeout):
		t.Fatal("the picker did not hand over a result")
	}
	assert.Equal(t, int32(1), auths.count.Load(), "the relay must be authenticated once")
}

// A queued transport that has to be dialed again must not hold back the servers
// queued behind it.
func TestServerPicker_RedialDoesNotHoldBackOtherServers(t *testing.T) {
	// The proxy forwards TCP only, so keep the relay client off QUIC.
	t.Setenv(EnvRelayTransport, string(TransportModeWS))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	sp := &ServerPicker{
		TokenStore:        &relayAuth.TokenStore{},
		PeerID:            "alice",
		ConnectionTimeout: lifecycleTestTimeout,
	}
	stale := startRelayProxy(t, startRelayServer(t).Address)
	healthyCfg := startRelayServer(t)

	urls := []string{"rel://" + stale.addr, "rel://" + healthyCfg.Address}
	results := make(chan connResult, len(urls))
	for i, url := range urls {
		connected := make(chan connResult, 1)
		sp.startConnection(ctx, connected, url, i)
		cr := <-connected
		require.NoError(t, cr.Err, "dial %s", url)
		results <- cr
	}

	// The first candidate waited too long, and its replacement dial hangs.
	first := <-results
	first.transport.dialedAt = time.Now().Add(-maxQueuedTransportAge)
	second := <-results
	results <- first
	results <- second
	stale.pause()
	t.Cleanup(stale.resume)

	picked := make(chan connResult)
	go sp.processConnResults(ctx, ctx, results, picked, make(chan struct{}, maxConcurrentServers), func() {})

	select {
	case winner := <-picked:
		require.NoError(t, winner.Err, "the healthy server must be picked")
		t.Cleanup(func() { _ = winner.Client.Close() })
		assert.Equal(t, urls[1], winner.Url, "the server behind the stale one must win")
	case <-time.After(2 * time.Second):
		t.Fatal("the replacement dial held back the healthy server")
	}
}
