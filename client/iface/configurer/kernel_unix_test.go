//go:build (linux && !android) || freebsd

package configurer

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type fakeWGClient struct {
	configureErr error
	deviceErr    error
	calls        int
	closed       bool
}

type fakeWGClientFactory struct {
	openErr error
	clients []*fakeWGClient
}

func (f *fakeWGClient) Device(string) (*wgtypes.Device, error) {
	f.calls++
	if f.deviceErr != nil {
		return nil, f.deviceErr
	}
	return &wgtypes.Device{}, nil
}

func (f *fakeWGClient) ConfigureDevice(string, wgtypes.Config) error {
	f.calls++
	return f.configureErr
}

func (f *fakeWGClient) Close() error {
	f.closed = true
	return nil
}

func (f *fakeWGClientFactory) open() (wgClient, error) {
	if f.openErr != nil {
		return nil, f.openErr
	}
	client := &fakeWGClient{}
	f.clients = append(f.clients, client)
	return client, nil
}

func TestKernelConfigurer_ReusesClientAcrossRequests(t *testing.T) {
	c, factory := newFakeKernelConfigurer()
	peerKey := testPeerKey(t)

	require.NoError(t, c.RemovePeer(peerKey))
	require.NoError(t, c.RemovePeer(peerKey))
	_, err := c.FullStats()
	require.NoError(t, err)

	require.Len(t, factory.clients, 1, "all requests should share one client")
	assert.Equal(t, 3, factory.clients[0].calls, "every request should go through the shared client")
	assert.False(t, factory.clients[0].closed, "a healthy client should stay open")
}

func TestKernelConfigurer_ReopensClientAfterFailedConfigure(t *testing.T) {
	c, factory := newFakeKernelConfigurer()
	peerKey := testPeerKey(t)

	require.NoError(t, c.RemovePeer(peerKey))
	require.Len(t, factory.clients, 1)

	factory.clients[0].configureErr = errors.New("netlink down")
	require.Error(t, c.RemovePeer(peerKey))
	assert.True(t, factory.clients[0].closed, "the failed client should be closed")
	assert.Len(t, factory.clients, 1, "a failure must not open a client on its own")

	require.NoError(t, c.RemovePeer(peerKey))
	require.Len(t, factory.clients, 2, "the next request should open a fresh client")
	assert.Equal(t, 1, factory.clients[1].calls, "the request should run on the fresh client")
	assert.False(t, factory.clients[1].closed, "the fresh client should stay open")
}

func TestKernelConfigurer_ReopensClientAfterFailedDeviceQuery(t *testing.T) {
	c, factory := newFakeKernelConfigurer()

	_, err := c.FullStats()
	require.NoError(t, err)
	require.Len(t, factory.clients, 1)

	factory.clients[0].deviceErr = errors.New("netlink down")
	_, err = c.FullStats()
	require.Error(t, err)
	assert.True(t, factory.clients[0].closed, "the failed client should be closed")

	_, err = c.FullStats()
	require.NoError(t, err)
	assert.Len(t, factory.clients, 2, "the next request should open a fresh client")
}

func TestKernelConfigurer_RetriesOpenOnNextRequest(t *testing.T) {
	c, factory := newFakeKernelConfigurer()
	peerKey := testPeerKey(t)

	factory.openErr = errors.New("no netlink")
	require.Error(t, c.RemovePeer(peerKey))
	assert.Empty(t, factory.clients, "a failed open leaves no client behind")

	factory.openErr = nil
	require.NoError(t, c.RemovePeer(peerKey))
	assert.Len(t, factory.clients, 1, "the next request should open the client")
}

func TestKernelConfigurer_CloseRejectsFurtherRequests(t *testing.T) {
	c, factory := newFakeKernelConfigurer()
	peerKey := testPeerKey(t)

	require.NoError(t, c.RemovePeer(peerKey))
	require.Len(t, factory.clients, 1)

	c.Close()
	c.Close()
	assert.True(t, factory.clients[0].closed, "Close should release the client")

	require.ErrorIs(t, c.RemovePeer(peerKey), errConfigurerClosed)
	_, err := c.FullStats()
	require.ErrorIs(t, err, errConfigurerClosed)
	assert.Len(t, factory.clients, 1, "a closed configurer must not open a client")
}

func TestKernelConfigurer_ConcurrentRequestsShareOneClient(t *testing.T) {
	c, factory := newFakeKernelConfigurer()
	peerKey := testPeerKey(t)

	const workers = 16
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- c.RemovePeer(peerKey)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	require.Len(t, factory.clients, 1, "concurrent requests should share one client")
	assert.Equal(t, workers, factory.clients[0].calls, "every request should reach the shared client")
}

func newFakeKernelConfigurer() (*KernelConfigurer, *fakeWGClientFactory) {
	factory := &fakeWGClientFactory{}
	return newKernelConfigurer("wt0", factory.open), factory
}

func testPeerKey(t *testing.T) string {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	return key.PublicKey().String()
}

// deviceWGClient keeps peers the way the kernel does: removing a peer discards its
// preshared key, a peer created without one gets the zero key, and a prefix is held once.
type deviceWGClient struct {
	mu    sync.Mutex
	peers map[wgtypes.Key]wgtypes.Peer
}

func newDeviceWGClient() *deviceWGClient {
	return &deviceWGClient{peers: make(map[wgtypes.Key]wgtypes.Peer)}
}

func (d *deviceWGClient) Device(name string) (*wgtypes.Device, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	dev := &wgtypes.Device{Name: name}
	for _, p := range d.peers {
		dev.Peers = append(dev.Peers, p)
	}
	return dev, nil
}

func (d *deviceWGClient) ConfigureDevice(_ string, cfg wgtypes.Config) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if cfg.ReplacePeers {
		d.peers = make(map[wgtypes.Key]wgtypes.Peer)
	}
	for _, pc := range cfg.Peers {
		if pc.Remove {
			delete(d.peers, pc.PublicKey)
			continue
		}
		peer, exists := d.peers[pc.PublicKey]
		if !exists {
			if pc.UpdateOnly {
				continue
			}
			peer = wgtypes.Peer{PublicKey: pc.PublicKey}
		}
		if pc.ReplaceAllowedIPs {
			peer.AllowedIPs = nil
		}
		for _, ipNet := range pc.AllowedIPs {
			if !slices.ContainsFunc(peer.AllowedIPs, func(n net.IPNet) bool { return n.String() == ipNet.String() }) {
				peer.AllowedIPs = append(peer.AllowedIPs, ipNet)
			}
		}
		if pc.Endpoint != nil {
			peer.Endpoint = pc.Endpoint
		}
		if pc.PresharedKey != nil {
			peer.PresharedKey = *pc.PresharedKey
		}
		d.peers[pc.PublicKey] = peer
	}
	return nil
}

func (d *deviceWGClient) Close() error { return nil }

func (d *deviceWGClient) presharedKey(t *testing.T, peerKey string) wgtypes.Key {
	t.Helper()
	key, err := wgtypes.ParseKey(peerKey)
	require.NoError(t, err)

	d.mu.Lock()
	defer d.mu.Unlock()
	peer, ok := d.peers[key]
	require.True(t, ok, "peer should be configured on the device")
	return peer.PresharedKey
}

func testPresharedKey(t *testing.T) wgtypes.Key {
	t.Helper()
	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	return key
}

// TestKernelConfigurer_RemoveEndpointAddressKeepsPresharedKey covers the peer recreation
// that clearing an endpoint needs on the kernel backend. The recreated peer has to come
// back with the key it had, whoever configured it, rather than with the zero key a fresh
// peer gets.
func TestKernelConfigurer_RemoveEndpointAddressKeepsPresharedKey(t *testing.T) {
	allowedIPs := []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}
	relayEndpoint := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51000}
	newConfigurer := func() (*KernelConfigurer, *deviceWGClient) {
		dev := newDeviceWGClient()
		return newKernelConfigurer("wt0", func() (wgClient, error) { return dev, nil }), dev
	}

	t.Run("key configured with the peer", func(t *testing.T) {
		c, dev := newConfigurer()
		peerKey := testPeerKey(t)
		psk := testPresharedKey(t)

		require.NoError(t, c.UpdatePeer(peerKey, allowedIPs, 0, relayEndpoint, &psk))
		require.NoError(t, c.RemoveEndpointAddress(peerKey, nil))

		assert.Equal(t, psk, dev.presharedKey(t, peerKey), "the recreated peer should keep the key it was configured with")
	})

	t.Run("key rotated after the peer was configured", func(t *testing.T) {
		c, dev := newConfigurer()
		peerKey := testPeerKey(t)
		initial := testPresharedKey(t)
		rotated := testPresharedKey(t)

		require.NoError(t, c.UpdatePeer(peerKey, allowedIPs, 0, relayEndpoint, &initial))
		require.NoError(t, c.SetPresharedKey(peerKey, rotated, true))
		require.NoError(t, c.RemoveEndpointAddress(peerKey, nil))
		// A follow-up endpoint switch that leaves the key alone must not lose it either.
		require.NoError(t, c.UpdatePeer(peerKey, allowedIPs, 0, relayEndpoint, nil))

		assert.Equal(t, rotated, dev.presharedKey(t, peerKey), "the recreated peer should keep the latest rotated key")
	})

	t.Run("explicit key replaces the current one", func(t *testing.T) {
		c, dev := newConfigurer()
		peerKey := testPeerKey(t)
		current := testPresharedKey(t)
		replacement := testPresharedKey(t)

		require.NoError(t, c.UpdatePeer(peerKey, allowedIPs, 0, relayEndpoint, &current))
		require.NoError(t, c.RemoveEndpointAddress(peerKey, &replacement))
		assert.Equal(t, replacement, dev.presharedKey(t, peerKey), "an explicit key should be installed on the recreated peer")

		require.NoError(t, c.RemoveEndpointAddress(peerKey, nil))
		assert.Equal(t, replacement, dev.presharedKey(t, peerKey), "a later reset should keep the explicitly installed key")
	})

	t.Run("peer the configurer has not seen", func(t *testing.T) {
		c, dev := newConfigurer()
		peerKey := testPeerKey(t)
		parsedPeerKey, err := wgtypes.ParseKey(peerKey)
		require.NoError(t, err)
		psk := testPresharedKey(t)

		require.NoError(t, dev.ConfigureDevice("wt0", wgtypes.Config{Peers: []wgtypes.PeerConfig{{
			PublicKey:    parsedPeerKey,
			AllowedIPs:   prefixesToIPNets(allowedIPs),
			PresharedKey: &psk,
		}}}))
		require.NoError(t, c.RemoveEndpointAddress(peerKey, nil))

		assert.Equal(t, psk, dev.presharedKey(t, peerKey), "a peer read back from the device should keep its key")
	})

	t.Run("removed peer does not inherit its old key", func(t *testing.T) {
		c, dev := newConfigurer()
		peerKey := testPeerKey(t)
		psk := testPresharedKey(t)

		require.NoError(t, c.UpdatePeer(peerKey, allowedIPs, 0, relayEndpoint, &psk))
		require.NoError(t, c.RemovePeer(peerKey))
		require.NoError(t, c.UpdatePeer(peerKey, allowedIPs, 0, relayEndpoint, nil))
		require.NoError(t, c.RemoveEndpointAddress(peerKey, nil))

		assert.Equal(t, wgtypes.Key{}, dev.presharedKey(t, peerKey), "a removed peer's key should not come back on a new peer")
	})

	t.Run("update-only key for an absent peer is not recorded", func(t *testing.T) {
		c, dev := newConfigurer()
		peerKey := testPeerKey(t)
		psk := testPresharedKey(t)

		require.NoError(t, c.SetPresharedKey(peerKey, psk, true))
		require.NoError(t, c.UpdatePeer(peerKey, allowedIPs, 0, relayEndpoint, nil))
		require.NoError(t, c.RemoveEndpointAddress(peerKey, nil))

		assert.Equal(t, wgtypes.Key{}, dev.presharedKey(t, peerKey), "a key the device ignored should not be installed later")
	})

	t.Run("interface reconfiguration drops recorded keys", func(t *testing.T) {
		c, dev := newConfigurer()
		peerKey := testPeerKey(t)
		psk := testPresharedKey(t)
		privateKey, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)

		require.NoError(t, c.UpdatePeer(peerKey, allowedIPs, 0, relayEndpoint, &psk))
		require.NoError(t, c.ConfigureInterface(privateKey.String(), 51820))
		require.NoError(t, c.UpdatePeer(peerKey, allowedIPs, 0, relayEndpoint, nil))
		require.NoError(t, c.RemoveEndpointAddress(peerKey, nil))

		assert.Equal(t, wgtypes.Key{}, dev.presharedKey(t, peerKey), "keys from before the reconfiguration should not come back")
	})
}
