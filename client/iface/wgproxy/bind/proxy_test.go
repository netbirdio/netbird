package bind

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/iface/bind"
	"github.com/netbirdio/netbird/client/iface/wgaddr"
)

const testMTU = 1280

var testPeerAddr = &net.UDPAddr{IP: net.ParseIP("100.64.79.126"), Port: 51820}

type peerPath struct {
	proxy  *ProxyBind
	remote net.Conn
}

func TestProxyBind_StandbyCloseKeepsActivePath(t *testing.T) {
	iceBind := bind.NewICEBind(nil, wgaddr.Address{}, testMTU)
	relay := newPeerPath(t, iceBind)
	turn := newPeerPath(t, iceBind)

	relay.proxy.Work()
	relay.proxy.Pause()
	turn.proxy.Work()
	relay.proxy.RedirectAs(turn.proxy.EndpointAddr())
	require.True(t, sendReaches(t, iceBind, turn), "TURN path must carry WireGuard traffic before the standby closes")

	require.NoError(t, relay.proxy.CloseConn())

	assert.True(t, sendReaches(t, iceBind, turn), "closing the standby relay proxy should keep WireGuard traffic on the TURN path")
}

func TestProxyBind_UnusedProxyCloseKeepsActivePath(t *testing.T) {
	iceBind := bind.NewICEBind(nil, wgaddr.Address{}, testMTU)
	turn := newPeerPath(t, iceBind)
	relay := newPeerPath(t, iceBind)

	turn.proxy.Work()
	require.True(t, sendReaches(t, iceBind, turn), "TURN path must carry WireGuard traffic before the unused proxy closes")

	require.NoError(t, relay.proxy.CloseConn())

	assert.True(t, sendReaches(t, iceBind, turn), "closing a relay proxy that never carried traffic should keep WireGuard traffic on the TURN path")
}

func TestProxyBind_StandbyConnDropKeepsActivePath(t *testing.T) {
	iceBind := bind.NewICEBind(nil, wgaddr.Address{}, testMTU)
	relay := newPeerPath(t, iceBind)
	turn := newPeerPath(t, iceBind)

	dropped := make(chan struct{})
	relay.proxy.SetDisconnectListener(func() { close(dropped) })

	relay.proxy.Work()
	relay.proxy.Pause()
	turn.proxy.Work()
	relay.proxy.RedirectAs(turn.proxy.EndpointAddr())
	require.True(t, sendReaches(t, iceBind, turn), "TURN path must carry WireGuard traffic before the standby drops")

	require.NoError(t, relay.remote.Close())
	select {
	case <-dropped:
	case <-time.After(5 * time.Second):
		require.Fail(t, "standby relay proxy did not notice its connection dropped")
	}
	require.NoError(t, relay.proxy.CloseConn())

	assert.True(t, sendReaches(t, iceBind, turn), "a dropped standby relay connection should keep WireGuard traffic on the TURN path")
}

func TestProxyBind_CloseBeforeTakeoverKeepsActivePath(t *testing.T) {
	iceBind := bind.NewICEBind(nil, wgaddr.Address{}, testMTU)
	relay := newPeerPath(t, iceBind)
	turn := newPeerPath(t, iceBind)

	relay.proxy.Work()
	require.NoError(t, relay.proxy.CloseConn())
	turn.proxy.Work()

	assert.True(t, sendReaches(t, iceBind, turn), "TURN path should carry WireGuard traffic when the relay proxy closed before the takeover")
}

func TestProxyBind_ActiveCloseHandsOverToStandby(t *testing.T) {
	iceBind := bind.NewICEBind(nil, wgaddr.Address{}, testMTU)
	relay := newPeerPath(t, iceBind)
	turn := newPeerPath(t, iceBind)

	relay.proxy.Work()
	relay.proxy.Pause()
	turn.proxy.Work()
	relay.proxy.RedirectAs(turn.proxy.EndpointAddr())

	require.NoError(t, turn.proxy.CloseConn())
	relay.proxy.Work()

	assert.True(t, sendReaches(t, iceBind, relay), "relay path should carry WireGuard traffic after the TURN proxy closed")
}

func newPeerPath(t *testing.T, iceBind *bind.ICEBind) *peerPath {
	t.Helper()

	local, remote := net.Pipe()
	proxy := NewProxyBind(iceBind, testMTU)
	require.NoError(t, proxy.AddRelayedConn(context.Background(), testPeerAddr, local))

	t.Cleanup(func() {
		if err := proxy.CloseConn(); err != nil {
			t.Logf("close proxy: %v", err)
		}
		if err := remote.Close(); err != nil {
			t.Logf("close remote conn: %v", err)
		}
	})
	return &peerPath{proxy: proxy, remote: remote}
}

func sendReaches(t *testing.T, iceBind *bind.ICEBind, path *peerPath) bool {
	t.Helper()

	ep := path.proxy.EndpointAddr()
	ip, ok := netip.AddrFromSlice(ep.IP)
	require.True(t, ok, "fake endpoint must be a valid IP")
	dst := &bind.Endpoint{AddrPort: netip.AddrPortFrom(ip.Unmap(), uint16(ep.Port))}

	payload := []byte("wireguard packet")
	received := make(chan []byte, 1)
	require.NoError(t, path.remote.SetReadDeadline(time.Time{}))
	go func() {
		buf := make([]byte, 64)
		n, err := path.remote.Read(buf)
		if err != nil {
			close(received)
			return
		}
		received <- buf[:n]
	}()

	if err := iceBind.Send([][]byte{payload}, dst); err != nil {
		t.Logf("send: %v", err)
		require.NoError(t, path.remote.SetReadDeadline(time.Now()))
		<-received
		return false
	}

	select {
	case got, ok := <-received:
		return ok && string(got) == string(payload)
	case <-time.After(5 * time.Second):
		return false
	}
}
