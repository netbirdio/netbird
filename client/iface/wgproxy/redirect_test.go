//go:build linux && !android && privileged

package wgproxy

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/netbirdio/netbird/client/iface/wgproxy/loopback"
	"github.com/netbirdio/netbird/client/iface/wgproxy/udp"
)

// compareUDPAddr compares two UDP addresses, ignoring IPv6 zone IDs
// IPv6 link-local addresses include zone IDs (e.g., fe80::1%lo) which we should ignore
func compareUDPAddr(addr1, addr2 net.Addr) bool {
	udpAddr1, ok1 := addr1.(*net.UDPAddr)
	udpAddr2, ok2 := addr2.(*net.UDPAddr)

	if !ok1 || !ok2 {
		return addr1.String() == addr2.String()
	}

	// Compare IP and Port, ignoring zone
	return udpAddr1.IP.Equal(udpAddr2.IP) && udpAddr1.Port == udpAddr2.Port
}

const (
	redirectTestLink     = "nbredir0"
	redirectTestLocalIP  = "fd00:56::1"
	redirectTestRemoteIP = "fd00:56::56"
)

// addRoutableIPv6 gives the host an IPv6 address with an on-link route, so the
// kernel has a source address to pick for redirectTestRemoteIP. It returns that
// source address.
func addRoutableIPv6(t *testing.T) net.IP {
	t.Helper()

	// An interrupted earlier run can leave the link behind
	if stale, err := netlink.LinkByName(redirectTestLink); err == nil {
		require.NoError(t, netlink.LinkDel(stale), "stale dummy link must be removed")
	}

	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: redirectTestLink}}
	require.NoError(t, netlink.LinkAdd(link), "dummy link must be created")
	t.Cleanup(func() {
		if err := netlink.LinkDel(link); err != nil {
			t.Logf("failed to delete %s: %v", redirectTestLink, err)
		}
	})

	addr, err := netlink.ParseAddr(redirectTestLocalIP + "/64")
	require.NoError(t, err)
	// Skip duplicate address detection, the address is unusable as a source while it runs
	addr.Flags = unix.IFA_F_NODAD
	require.NoError(t, netlink.AddrAdd(link, addr), "address must be assigned")
	require.NoError(t, netlink.LinkSetUp(link), "dummy link must come up")

	return addr.IP
}

// TestRedirectAs_UDP_IPv4 tests RedirectAs with UDP proxy using IPv4 addresses
func TestRedirectAs_UDP_IPv4(t *testing.T) {
	wgPort := 51852
	proxy := udp.NewWGUDPProxy(wgPort, 1280)

	// NetBird UDP address of the remote peer
	nbAddr := &net.UDPAddr{
		IP:   net.ParseIP("100.108.111.177"),
		Port: 38746,
	}

	p2pEndpoint := &net.UDPAddr{
		IP:   net.ParseIP("192.168.0.56"),
		Port: 51820,
	}

	testRedirectAs(t, proxy, wgPort, nbAddr, p2pEndpoint, nil)
}

// TestRedirectAs_UDP_IPv6 tests RedirectAs with UDP proxy using IPv6 addresses
func TestRedirectAs_UDP_IPv6(t *testing.T) {
	wgPort := 51853
	proxy := udp.NewWGUDPProxy(wgPort, 1280)

	// NetBird UDP address of the remote peer
	nbAddr := &net.UDPAddr{
		IP:   net.ParseIP("100.108.111.177"),
		Port: 38746,
	}

	p2pEndpoint := &net.UDPAddr{
		IP:   net.ParseIP(redirectTestRemoteIP),
		Port: 51820,
	}

	testRedirectAs(t, proxy, wgPort, nbAddr, p2pEndpoint, addRoutableIPv6(t))
}

// testRedirectAs is a helper function that tests the RedirectAs functionality
// It verifies that:
// 1. Initial traffic from relay connection works
// 2. After calling RedirectAs, packets appear to come from the p2p endpoint
// 3. Multiple packets are correctly redirected with the new source address
// 4. Redirected IPv6 packets are addressed to wantDst6, the local address of the direct path
func testRedirectAs(t *testing.T, proxy Proxy, wgPort int, nbAddr, p2pEndpoint *net.UDPAddr, wantDst6 net.IP) {
	t.Helper()

	ctx := context.Background()

	// Create WireGuard listeners on both IPv4 and IPv6 to support both P2P connection types
	// In reality, WireGuard binds to a port and receives from both IPv4 and IPv6
	wgListener4, err := net.ListenUDP("udp4", &net.UDPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: wgPort,
	})
	if err != nil {
		t.Fatalf("failed to create IPv4 WireGuard listener: %v", err)
	}
	defer wgListener4.Close()

	// WireGuard listens on the wildcard address, so it receives a packet whatever
	// its destination address is and uses that address as the source of its replies
	wgListener6, err := net.ListenUDP("udp6", &net.UDPAddr{
		IP:   net.IPv6unspecified,
		Port: wgPort,
	})
	if err != nil {
		t.Fatalf("failed to create IPv6 WireGuard listener: %v", err)
	}
	defer wgListener6.Close()

	wgPacketConn6 := ipv6.NewPacketConn(wgListener6)
	require.NoError(t, wgPacketConn6.SetControlMessage(ipv6.FlagDst, true), "destination address must be readable")

	// readRedirected reads one packet and returns its source and, for IPv6, its destination address
	readRedirected := func(buf []byte) (int, net.Addr, net.IP, error) {
		if p2pEndpoint.IP.To4() != nil {
			if err := wgListener4.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				return 0, nil, nil, err
			}
			n, src, err := wgListener4.ReadFrom(buf)
			return n, src, nil, err
		}

		if err := wgListener6.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			return 0, nil, nil, err
		}
		n, cm, src, err := wgPacketConn6.ReadFrom(buf)
		if err != nil {
			return 0, nil, nil, err
		}
		require.NotNil(t, cm, "IPv6 packet must carry its destination address")
		return n, src, cm.Dst, nil
	}

	// Create relay server and connection
	relayServer, err := net.ListenUDP("udp", &net.UDPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: 0, // Random port
	})
	if err != nil {
		t.Fatalf("failed to create relay server: %v", err)
	}
	defer relayServer.Close()

	relayConn, err := net.Dial("udp", relayServer.LocalAddr().String())
	if err != nil {
		t.Fatalf("failed to create relay connection: %v", err)
	}
	defer relayConn.Close()

	// Add relayed connection to proxy
	if err := proxy.AddRelayedConn(ctx, nbAddr, relayConn); err != nil {
		t.Fatalf("failed to add relayed connection: %v", err)
	}
	defer func() {
		if err := proxy.CloseConn(); err != nil {
			t.Errorf("failed to close proxy connection: %v", err)
		}
	}()

	// Start the proxy
	proxy.Work()

	// Phase 1: Test initial relay traffic
	msgFromRelay := []byte("hello from relay")
	if _, err := relayServer.WriteTo(msgFromRelay, relayConn.LocalAddr()); err != nil {
		t.Fatalf("failed to write to relay server: %v", err)
	}

	// Set read deadline to avoid hanging
	if err := wgListener4.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	buf := make([]byte, 1024)
	n, _, err := wgListener4.ReadFrom(buf)
	if err != nil {
		t.Fatalf("failed to read from WireGuard listener: %v", err)
	}

	if n != len(msgFromRelay) {
		t.Errorf("expected %d bytes, got %d", len(msgFromRelay), n)
	}

	if string(buf[:n]) != string(msgFromRelay) {
		t.Errorf("expected message %q, got %q", msgFromRelay, buf[:n])
	}

	// Phase 2: Redirect to p2p endpoint
	proxy.RedirectAs(p2pEndpoint)

	// Give the proxy a moment to process the redirect
	time.Sleep(100 * time.Millisecond)

	// Phase 3: Test redirected traffic
	redirectedMessages := [][]byte{
		[]byte("redirected message 1"),
		[]byte("redirected message 2"),
		[]byte("redirected message 3"),
	}

	for i, msg := range redirectedMessages {
		if _, err := relayServer.WriteTo(msg, relayConn.LocalAddr()); err != nil {
			t.Fatalf("failed to write redirected message %d: %v", i+1, err)
		}

		n, srcAddr, dstIP, err := readRedirected(buf)
		if err != nil {
			t.Fatalf("failed to read redirected message %d: %v", i+1, err)
		}

		// WireGuard replies from the destination address of what it received. A
		// loopback address there would leave the host as the source of the replies.
		if wantDst6 != nil {
			assert.False(t, dstIP.IsLoopback(), "message %d: redirected packet must not be addressed to loopback", i+1)
			assert.True(t, wantDst6.Equal(dstIP), "message %d: expected destination %s, got %s", i+1, wantDst6, dstIP)
		}

		// Verify message content
		if string(buf[:n]) != string(msg) {
			t.Errorf("message %d: expected %q, got %q", i+1, msg, buf[:n])
		}

		// Verify source address matches p2p endpoint (this is the key test)
		// Use compareUDPAddr to ignore IPv6 zone IDs
		if !compareUDPAddr(srcAddr, p2pEndpoint) {
			t.Errorf("message %d: expected source address %s, got %s",
				i+1, p2pEndpoint.String(), srcAddr.String())
		}
	}
}

// TestRedirectAs_Loopback_IPv4 tests RedirectAs with the loopback proxy using IPv4 addresses
func TestRedirectAs_Loopback_IPv4(t *testing.T) {
	wgPort := 51850
	loopbackProxy := loopback.NewProxy(wgPort, 1280)
	if err := loopbackProxy.Listen(); err != nil {
		t.Fatalf("failed to initialize loopback proxy: %v", err)
	}
	defer func() {
		if err := loopbackProxy.Free(); err != nil {
			t.Errorf("failed to free loopback proxy: %v", err)
		}
	}()

	proxy := loopback.NewProxyWrapper(loopbackProxy)

	// NetBird UDP address of the remote peer
	nbAddr := &net.UDPAddr{
		IP:   net.ParseIP("100.108.111.177"),
		Port: 38746,
	}

	p2pEndpoint := &net.UDPAddr{
		IP:   net.ParseIP("192.168.0.56"),
		Port: 51820,
	}

	testRedirectAs(t, proxy, wgPort, nbAddr, p2pEndpoint, nil)
}

// TestRedirectAs_Loopback_IPv6 tests RedirectAs with the loopback proxy using IPv6 addresses
func TestRedirectAs_Loopback_IPv6(t *testing.T) {
	wgPort := 51851
	loopbackProxy := loopback.NewProxy(wgPort, 1280)
	if err := loopbackProxy.Listen(); err != nil {
		t.Fatalf("failed to initialize loopback proxy: %v", err)
	}
	defer func() {
		if err := loopbackProxy.Free(); err != nil {
			t.Errorf("failed to free loopback proxy: %v", err)
		}
	}()

	proxy := loopback.NewProxyWrapper(loopbackProxy)

	// NetBird UDP address of the remote peer
	nbAddr := &net.UDPAddr{
		IP:   net.ParseIP("100.108.111.177"),
		Port: 38746,
	}

	p2pEndpoint := &net.UDPAddr{
		IP:   net.ParseIP(redirectTestRemoteIP),
		Port: 51820,
	}

	testRedirectAs(t, proxy, wgPort, nbAddr, p2pEndpoint, addRoutableIPv6(t))
}

// TestRedirectAs_Multiple_Switches tests switching between multiple endpoints
func TestRedirectAs_Multiple_Switches(t *testing.T) {
	wgPort := 51856
	loopbackProxy := loopback.NewProxy(wgPort, 1280)
	if err := loopbackProxy.Listen(); err != nil {
		t.Fatalf("failed to initialize loopback proxy: %v", err)
	}
	defer func() {
		if err := loopbackProxy.Free(); err != nil {
			t.Errorf("failed to free loopback proxy: %v", err)
		}
	}()

	proxy := loopback.NewProxyWrapper(loopbackProxy)

	ctx := context.Background()

	// Create WireGuard listener
	wgListener, err := net.ListenUDP("udp4", &net.UDPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: wgPort,
	})
	if err != nil {
		t.Fatalf("failed to create WireGuard listener: %v", err)
	}
	defer wgListener.Close()

	// Create relay server and connection
	relayServer, err := net.ListenUDP("udp", &net.UDPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: 0,
	})
	if err != nil {
		t.Fatalf("failed to create relay server: %v", err)
	}
	defer relayServer.Close()

	relayConn, err := net.Dial("udp", relayServer.LocalAddr().String())
	if err != nil {
		t.Fatalf("failed to create relay connection: %v", err)
	}
	defer relayConn.Close()

	nbAddr := &net.UDPAddr{
		IP:   net.ParseIP("100.108.111.177"),
		Port: 38746,
	}

	if err := proxy.AddRelayedConn(ctx, nbAddr, relayConn); err != nil {
		t.Fatalf("failed to add relayed connection: %v", err)
	}
	defer func() {
		if err := proxy.CloseConn(); err != nil {
			t.Errorf("failed to close proxy connection: %v", err)
		}
	}()

	proxy.Work()

	// Test switching between multiple endpoints - using addresses in local subnet
	endpoints := []*net.UDPAddr{
		{IP: net.ParseIP("192.168.0.100"), Port: 51820},
		{IP: net.ParseIP("192.168.0.101"), Port: 51821},
		{IP: net.ParseIP("192.168.0.102"), Port: 51822},
	}

	for i, endpoint := range endpoints {
		proxy.RedirectAs(endpoint)
		time.Sleep(100 * time.Millisecond)

		msg := []byte("test message")
		if _, err := relayServer.WriteTo(msg, relayConn.LocalAddr()); err != nil {
			t.Fatalf("failed to write message for endpoint %d: %v", i, err)
		}

		buf := make([]byte, 1024)
		if err := wgListener.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("failed to set read deadline: %v", err)
		}

		n, srcAddr, err := wgListener.ReadFrom(buf)
		if err != nil {
			t.Fatalf("failed to read message for endpoint %d: %v", i, err)
		}

		if string(buf[:n]) != string(msg) {
			t.Errorf("endpoint %d: expected message %q, got %q", i, msg, buf[:n])
		}

		if !compareUDPAddr(srcAddr, endpoint) {
			t.Errorf("endpoint %d: expected source %s, got %s",
				i, endpoint.String(), srcAddr.String())
		}
	}
}
