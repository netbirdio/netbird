package peer

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/iface"
	"github.com/netbirdio/netbird/client/iface/configurer"
	"github.com/netbirdio/netbird/client/iface/wgaddr"
	"github.com/netbirdio/netbird/client/iface/wgproxy"
	"github.com/netbirdio/netbird/client/internal/metrics"
	"github.com/netbirdio/netbird/client/internal/peer/conntype"
	"github.com/netbirdio/netbird/client/internal/peer/dispatcher"
	"github.com/netbirdio/netbird/client/internal/peer/guard"
	"github.com/netbirdio/netbird/client/internal/peer/ice"
	"github.com/netbirdio/netbird/client/internal/peer/worker"
	"github.com/netbirdio/netbird/client/internal/stdnet"
	"github.com/netbirdio/netbird/monotime"
	"github.com/netbirdio/netbird/util"
)

var testDispatcher = dispatcher.NewConnectionDispatcher()

var connConf = ConnConfig{
	Key:         "LLHf3Ma6z6mdLbriAJbqhX7+nM/B71lgw2+91q3LfhU=",
	LocalKey:    "RRHf3Ma6z6mdLbriAJbqhX7+nM/B71lgw2+91q3LfhU=",
	Timeout:     time.Second,
	LocalWgPort: 51820,
	ICEConfig: ice.Config{
		InterfaceBlackList: nil,
	},
}

func TestMain(m *testing.M) {
	_ = util.InitLog("trace", util.LogConsole)
	code := m.Run()
	os.Exit(code)
}

func TestNewConn_interfaceFilter(t *testing.T) {
	ignore := []string{iface.WgInterfaceDefault, "tun0", "zt", "ZeroTier", "utun", "wg", "ts",
		"Tailscale", "tailscale"}

	filter := stdnet.InterfaceFilter(ignore, nil)

	for _, s := range ignore {
		assert.Equal(t, filter(s), false)
	}

}

func TestConn_GetKey(t *testing.T) {
	swWatcher := guard.NewSRWatcher(nil, nil, nil, connConf.ICEConfig)

	sd := ServiceDependencies{
		SrWatcher:          swWatcher,
		PeerConnDispatcher: testDispatcher,
	}
	conn, err := NewConn(connConf, sd)
	if err != nil {
		return
	}

	got := conn.GetKey()

	assert.Equal(t, got, connConf.Key, "they should be equal")
}

func TestConn_OnRemoteOffer(t *testing.T) {
	swWatcher := guard.NewSRWatcher(nil, nil, nil, connConf.ICEConfig)
	sd := ServiceDependencies{
		StatusRecorder:     NewRecorder("https://mgm"),
		SrWatcher:          swWatcher,
		PeerConnDispatcher: testDispatcher,
	}
	conn, err := NewConn(connConf, sd)
	if err != nil {
		return
	}

	onNewOfferChan := make(chan struct{})

	conn.handshaker.AddRelayListener(func(remoteOfferAnswer *OfferAnswer) {
		onNewOfferChan <- struct{}{}
	})

	conn.OnRemoteOffer(OfferAnswer{
		IceCredentials: IceCredentials{
			UFrag: "test",
			Pwd:   "test",
		},
		WgListenPort: 0,
		Version:      "",
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	select {
	case <-onNewOfferChan:
		// success
	case <-ctx.Done():
		t.Error("expected to receive a new offer notification, but timed out")
	}
}

func TestConn_OnRemoteAnswer(t *testing.T) {
	swWatcher := guard.NewSRWatcher(nil, nil, nil, connConf.ICEConfig)
	sd := ServiceDependencies{
		StatusRecorder:     NewRecorder("https://mgm"),
		SrWatcher:          swWatcher,
		PeerConnDispatcher: testDispatcher,
	}
	conn, err := NewConn(connConf, sd)
	if err != nil {
		return
	}

	onNewOfferChan := make(chan struct{})

	conn.handshaker.AddRelayListener(func(remoteOfferAnswer *OfferAnswer) {
		onNewOfferChan <- struct{}{}
	})

	conn.OnRemoteAnswer(OfferAnswer{
		IceCredentials: IceCredentials{
			UFrag: "test",
			Pwd:   "test",
		},
		WgListenPort: 0,
		Version:      "",
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	select {
	case <-onNewOfferChan:
		// success
	case <-ctx.Done():
		t.Error("expected to receive a new offer notification, but timed out")
	}
}

func TestConn_presharedKey(t *testing.T) {
	conn1 := Conn{
		config: ConnConfig{
			Key:             "LLHf3Ma6z6mdLbriAJbqhX7+nM/B71lgw2+91q3LfhU=",
			LocalKey:        "RRHf3Ma6z6mdLbriAJbqhX7+nM/B71lgw2+91q3LfhU=",
			RosenpassConfig: RosenpassConfig{},
		},
	}
	conn2 := Conn{
		config: ConnConfig{
			Key:             "RRHf3Ma6z6mdLbriAJbqhX7+nM/B71lgw2+91q3LfhU=",
			LocalKey:        "LLHf3Ma6z6mdLbriAJbqhX7+nM/B71lgw2+91q3LfhU=",
			RosenpassConfig: RosenpassConfig{},
		},
	}

	tests := []struct {
		conn1Permissive         bool
		conn1RosenpassEnabled   bool
		conn2Permissive         bool
		conn2RosenpassEnabled   bool
		conn1ExpectedInitialKey bool
		conn2ExpectedInitialKey bool
	}{
		{
			conn1Permissive:         false,
			conn1RosenpassEnabled:   false,
			conn2Permissive:         false,
			conn2RosenpassEnabled:   false,
			conn1ExpectedInitialKey: false,
			conn2ExpectedInitialKey: false,
		},
		{
			conn1Permissive:         false,
			conn1RosenpassEnabled:   true,
			conn2Permissive:         false,
			conn2RosenpassEnabled:   true,
			conn1ExpectedInitialKey: true,
			conn2ExpectedInitialKey: true,
		},
		{
			conn1Permissive:         false,
			conn1RosenpassEnabled:   true,
			conn2Permissive:         false,
			conn2RosenpassEnabled:   false,
			conn1ExpectedInitialKey: true,
			conn2ExpectedInitialKey: false,
		},
		{
			conn1Permissive:         false,
			conn1RosenpassEnabled:   false,
			conn2Permissive:         false,
			conn2RosenpassEnabled:   true,
			conn1ExpectedInitialKey: false,
			conn2ExpectedInitialKey: true,
		},
		{
			conn1Permissive:         true,
			conn1RosenpassEnabled:   true,
			conn2Permissive:         false,
			conn2RosenpassEnabled:   false,
			conn1ExpectedInitialKey: false,
			conn2ExpectedInitialKey: false,
		},
		{
			conn1Permissive:         false,
			conn1RosenpassEnabled:   false,
			conn2Permissive:         true,
			conn2RosenpassEnabled:   true,
			conn1ExpectedInitialKey: false,
			conn2ExpectedInitialKey: false,
		},
		{
			conn1Permissive:         true,
			conn1RosenpassEnabled:   true,
			conn2Permissive:         true,
			conn2RosenpassEnabled:   true,
			conn1ExpectedInitialKey: true,
			conn2ExpectedInitialKey: true,
		},
		{
			conn1Permissive:         false,
			conn1RosenpassEnabled:   false,
			conn2Permissive:         false,
			conn2RosenpassEnabled:   true,
			conn1ExpectedInitialKey: false,
			conn2ExpectedInitialKey: true,
		},
		{
			conn1Permissive:         false,
			conn1RosenpassEnabled:   true,
			conn2Permissive:         true,
			conn2RosenpassEnabled:   true,
			conn1ExpectedInitialKey: true,
			conn2ExpectedInitialKey: true,
		},
	}

	conn1.config.RosenpassConfig.PermissiveMode = true
	for i, test := range tests {
		tcase := i + 1
		t.Run(fmt.Sprintf("Rosenpass test case %d", tcase), func(t *testing.T) {
			conn1.config.RosenpassConfig = RosenpassConfig{}
			conn2.config.RosenpassConfig = RosenpassConfig{}

			if test.conn1RosenpassEnabled {
				conn1.config.RosenpassConfig.PubKey = []byte("dummykey")
			}
			conn1.config.RosenpassConfig.PermissiveMode = test.conn1Permissive

			if test.conn2RosenpassEnabled {
				conn2.config.RosenpassConfig.PubKey = []byte("dummykey")
			}
			conn2.config.RosenpassConfig.PermissiveMode = test.conn2Permissive

			conn1PresharedKey := conn1.presharedKey(conn2.config.RosenpassConfig.PubKey, nil)
			conn2PresharedKey := conn2.presharedKey(conn1.config.RosenpassConfig.PubKey, nil)

			if test.conn1ExpectedInitialKey {
				if conn1PresharedKey == nil {
					t.Errorf("Case %d: Expected conn1 to have a non-nil key, but got nil", tcase)
				}
			} else {
				if conn1PresharedKey != nil {
					t.Errorf("Case %d: Expected conn1 to have a nil key, but got %v", tcase, conn1PresharedKey)
				}
			}

			// Assert conn2's key expectation
			if test.conn2ExpectedInitialKey {
				if conn2PresharedKey == nil {
					t.Errorf("Case %d: Expected conn2 to have a non-nil key, but got nil", tcase)
				}
			} else {
				if conn2PresharedKey != nil {
					t.Errorf("Case %d: Expected conn2 to have a nil key, but got %v", tcase, conn2PresharedKey)
				}
			}
		})
	}
}

func TestConn_presharedKey_RosenpassManaged(t *testing.T) {
	conn := Conn{
		config: ConnConfig{
			Key:             "LLHf3Ma6z6mdLbriAJbqhX7+nM/B71lgw2+91q3LfhU=",
			LocalKey:        "RRHf3Ma6z6mdLbriAJbqhX7+nM/B71lgw2+91q3LfhU=",
			RosenpassConfig: RosenpassConfig{PubKey: []byte("dummykey")},
		},
	}

	// When Rosenpass has already initialized the PSK for this peer,
	// presharedKey must return nil to avoid UpdatePeer overwriting it.
	conn.rosenpassInitializedPresharedKeyValidator = func(peerKey string) bool { return true }
	assert.Nil(t, conn.presharedKey([]byte("remote"), nil), "expected nil presharedKey when Rosenpass manages PSK")

	// When Rosenpass hasn't taken over yet, presharedKey should provide
	// a non-nil initial key (deterministic or from NetBird PSK).
	conn.rosenpassInitializedPresharedKeyValidator = func(peerKey string) bool { return false }
	assert.NotNil(t, conn.presharedKey([]byte("remote"), nil), "expected non-nil presharedKey before Rosenpass manages PSK")
}

func newWGTimeoutTestConn(rosenpassEnabled bool, disconnected *[]string) *Conn {
	cfg := ConnConfig{
		Key:      "LLHf3Ma6z6mdLbriAJbqhX7+nM/B71lgw2+91q3LfhU=",
		LocalKey: "RRHf3Ma6z6mdLbriAJbqhX7+nM/B71lgw2+91q3LfhU=",
		WgConfig: WgConfig{RemoteKey: "LLHf3Ma6z6mdLbriAJbqhX7+nM/B71lgw2+91q3LfhU="},
	}
	if rosenpassEnabled {
		cfg.RosenpassConfig = RosenpassConfig{PubKey: []byte("dummykey")}
	}

	conn := &Conn{
		ctx:           context.Background(),
		config:        cfg,
		Log:           log.WithField("peer", cfg.Key),
		metricsStages: &MetricsStages{},
	}
	conn.SetOnDisconnected(func(remotePeer string) {
		*disconnected = append(*disconnected, remotePeer)
	})
	return conn
}

// TestConn_onWGDisconnected_EscalatesToRosenpassReset: repeated handshake
// timeouts with rosenpass enabled mean the preshared keys have desynced. The
// renewal exchange runs over the dead tunnel and cannot resync them, so after
// wgTimeoutEscalationThreshold consecutive timeouts the conn must report the
// peer disconnected, dropping its rosenpass state so the next configuration
// programs the rendezvous key.
func TestConn_onWGDisconnected_EscalatesToRosenpassReset(t *testing.T) {
	var disconnected []string
	conn := newWGTimeoutTestConn(true, &disconnected)

	for i := 0; i < wgTimeoutEscalationThreshold-1; i++ {
		conn.onWGDisconnected(conn.ctx)
	}
	assert.Empty(t, disconnected, "escalation must not fire below the threshold")

	conn.onWGDisconnected(conn.ctx)
	assert.Equal(t, []string{conn.config.WgConfig.RemoteKey}, disconnected,
		"reaching the threshold must report the peer disconnected once")

	for i := 0; i < wgTimeoutEscalationThreshold-1; i++ {
		conn.onWGDisconnected(conn.ctx)
	}
	assert.Len(t, disconnected, 1, "escalation must restart counting after firing")

	conn.onWGDisconnected(conn.ctx)
	assert.Len(t, disconnected, 2, "continued timeouts must escalate again")
}

// TestConn_onWGDisconnected_CheckSuccessResetsEscalation: a successful
// handshake between timeouts means the tunnel recovered; the counter must
// start over.
func TestConn_onWGDisconnected_CheckSuccessResetsEscalation(t *testing.T) {
	var disconnected []string
	conn := newWGTimeoutTestConn(true, &disconnected)

	for i := 0; i < wgTimeoutEscalationThreshold-1; i++ {
		conn.onWGDisconnected(conn.ctx)
	}
	conn.onWGCheckSuccess(time.Now())

	for i := 0; i < wgTimeoutEscalationThreshold-1; i++ {
		conn.onWGDisconnected(conn.ctx)
	}
	assert.Empty(t, disconnected, "handshake success must reset the timeout count")
}

// TestConn_onWGDisconnected_NoEscalationWithoutRosenpass: without rosenpass
// there is no per-peer key state to reset; repeated timeouts must not report
// disconnects.
func TestConn_onWGDisconnected_NoEscalationWithoutRosenpass(t *testing.T) {
	var disconnected []string
	conn := newWGTimeoutTestConn(false, &disconnected)

	for i := 0; i < wgTimeoutEscalationThreshold*3; i++ {
		conn.onWGDisconnected(conn.ctx)
	}
	assert.Empty(t, disconnected, "escalation must be limited to rosenpass connections")
}

// TestConn_onWGDisconnected_DropsWatcherOnICETimeout: the watcher goroutine
// exits after reporting the timeout, so the connection must drop its reference.
// Otherwise the relay fallback sees a watcher that "exists" and never starts a
// new one, leaving the relay connection unsupervised.
func TestConn_onWGDisconnected_DropsWatcherOnICETimeout(t *testing.T) {
	var disconnected []string
	conn := newWGTimeoutTestConn(false, &disconnected)
	conn.currentConnPriority = conntype.ICEP2P
	conn.workerICE = &WorkerICE{}

	cancelled := false
	conn.wgWatcher = &WGWatcher{}
	conn.wgWatcherCancel = func() { cancelled = true }

	conn.onWGDisconnected(conn.ctx)

	assert.Nil(t, conn.wgWatcher, "watcher reference must be dropped after a timeout")
	assert.True(t, cancelled, "watcher context must be cancelled")
}

// TestConn_onICEStateDisconnected_RestartsWatcherOnRelayFallback: after a
// handshake timeout closed the ICE connection, the fallback to relay must start
// a fresh watcher. Without the fix the stale reference from the ICE run makes
// the relay connection run without any handshake supervision.
func TestConn_onICEStateDisconnected_RestartsWatcherOnRelayFallback(t *testing.T) {
	// Keep the new watcher from firing its first check while the test runs; the
	// stub interface reports no peer, which the watcher would treat as a timeout.
	oldOvertime := wgHandshakeOvertime
	wgHandshakeOvertime = time.Hour
	t.Cleanup(func() { wgHandshakeOvertime = oldOvertime })

	var disconnected []string
	conn := newWGTimeoutTestConn(false, &disconnected)
	ctx, cancel := context.WithCancel(context.Background())
	conn.ctx = ctx
	conn.ctxCancel = cancel
	conn.config.WgConfig.WgInterface = &stubWGIface{}
	conn.endpointUpdater = NewEndpointUpdater(conn.Log, conn.config.WgConfig, true)
	conn.statusRecorder = NewRecorder("https://mgm")
	conn.dumpState = newStateDump(conn.config.Key, conn.Log, conn.statusRecorder)
	// statusICE stays disconnected so the guard, which is not wired here, is not touched.
	conn.statusICE = worker.NewAtomicStatus()
	conn.statusRelay = worker.NewAtomicStatus()
	conn.workerICE = &WorkerICE{}
	proxy := &stubWGProxy{}
	conn.wgProxyRelay = proxy
	conn.currentConnPriority = conntype.ICEP2P

	staleWatcher := &WGWatcher{}
	conn.wgWatcher = staleWatcher
	conn.wgWatcherCancel = func() {}

	conn.onWGDisconnected(conn.ctx)
	conn.onICEStateDisconnected(false)

	assert.Equal(t, conntype.Relay, conn.currentConnPriority, "connection must fall back to relay")
	assert.True(t, proxy.working, "relay proxy must be resumed on fallback")
	assert.NotNil(t, conn.wgWatcher, "relay fallback must start a watcher")
	assert.NotSame(t, staleWatcher, conn.wgWatcher, "relay fallback must not reuse the stale watcher")

	cancel()
	conn.wgWatcherWg.Wait()
}

func TestMetricsConnType(t *testing.T) {
	tests := []struct {
		name     string
		priority conntype.ConnPriority
		expected metrics.ConnectionType
	}{
		{"relay", conntype.Relay, metrics.ConnectionTypeRelay},
		{"ice over turn is relayed, not p2p", conntype.ICETurn, metrics.ConnectionTypeICETurn},
		{"direct p2p", conntype.ICEP2P, metrics.ConnectionTypeICEP2P},
		{"unset priority is unknown, not p2p", conntype.None, metrics.ConnectionTypeUnknown},
		{"unrecognised priority is unknown", conntype.ConnPriority(99), metrics.ConnectionTypeUnknown},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, metricsConnType(tc.priority))
		})
	}
}

func TestMetricsConnType_RelayedMatchesIsRelayed(t *testing.T) {
	for _, priority := range []conntype.ConnPriority{conntype.None, conntype.Relay, conntype.ICETurn, conntype.ICEP2P} {
		conn := &Conn{currentConnPriority: priority}
		tag := metricsConnType(priority)
		relayedTag := tag == metrics.ConnectionTypeRelay || tag == metrics.ConnectionTypeICETurn
		assert.Equal(t, conn.isRelayed(), relayedTag,
			"priority %s: isRelayed and the %q metric tag must agree", priority, tag)
	}
}

type stubWGIface struct{}

func (s *stubWGIface) UpdatePeer(peerKey string, allowedIps []netip.Prefix, keepAlive time.Duration, endpoint *net.UDPAddr, preSharedKey *wgtypes.Key) error {
	return nil
}
func (s *stubWGIface) RemovePeer(peerKey string) error { return nil }
func (s *stubWGIface) GetStats() (map[string]configurer.WGStats, error) {
	return map[string]configurer.WGStats{}, nil
}
func (s *stubWGIface) GetProxy() wgproxy.Proxy                          { return nil }
func (s *stubWGIface) Address() wgaddr.Address                          { return wgaddr.Address{} }
func (s *stubWGIface) RemoveEndpointAddress(string, *wgtypes.Key) error { return nil }
func (s *stubWGIface) IsUserspaceBind() bool                            { return false }
func (s *stubWGIface) LastActivities() map[string]monotime.Time {
	return map[string]monotime.Time{}
}

type stubWGProxy struct {
	working bool
}

func (p *stubWGProxy) AddRelayedConn(ctx context.Context, endpoint *net.UDPAddr, remoteConn net.Conn) error {
	return nil
}
func (p *stubWGProxy) EndpointAddr() *net.UDPAddr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820}
}
func (p *stubWGProxy) Work()                                     { p.working = true }
func (p *stubWGProxy) Pause()                                    { p.working = false }
func (p *stubWGProxy) RedirectAs(endpoint *net.UDPAddr)          {}
func (p *stubWGProxy) CloseConn() error                          { return nil }
func (p *stubWGProxy) SetDisconnectListener(disconnected func()) {}
func (p *stubWGProxy) InjectPacket(b []byte) error               { return nil }

func TestConn_Close_CallsOnDisconnected(t *testing.T) {
	var disconnected []string
	conn := newWGTimeoutTestConn(true, &disconnected)
	conn.endpointUpdater = NewEndpointUpdater(conn.Log, conn.config.WgConfig, false)
	conn.config.WgConfig.WgInterface = &stubWGIface{}
	conn.endpointUpdater.wgConfig.WgInterface = &stubWGIface{}
	conn.workerRelay = &WorkerRelay{}
	ctx, cancel := context.WithCancel(context.Background())
	conn.ctx = ctx
	conn.ctxCancel = cancel
	conn.opened = true
	conn.statusICE = worker.NewAtomicStatus()
	conn.statusRelay = worker.NewAtomicStatus()
	conn.statusRecorder = NewRecorder("https://mgm")

	// The connection is closed while in a disconnected or connecting state
	// (e.g. peer dropped, ICE failed, or management disconnect).
	conn.Close(false)

	assert.Equal(t, []string{conn.config.WgConfig.RemoteKey}, disconnected,
		"Close must notify onDisconnected so Rosenpass cleans up its peer worker")
}

// TestConn_SignalSessionRenewalLeavesAnIdleConnectionClosed covers a lazy connection
// that is idle: a renewed Signal session must neither open it nor reach a guard,
// which it does not have yet.
func TestConn_SignalSessionRenewalLeavesAnIdleConnectionClosed(t *testing.T) {
	var disconnected []string
	conn := newWGTimeoutTestConn(false, &disconnected)

	assert.NotPanics(t, conn.OnSignalSessionRenewed, "a renewal must not reach a guard the idle connection lacks")
	assert.False(t, conn.opened, "a renewal must not open an idle connection")
	assert.Nil(t, conn.workerICE, "a renewal must not start ICE on an idle connection")
}
