package manager

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/iface/wgaddr"
	"github.com/netbirdio/netbird/client/internal/lazyconn"
	peerid "github.com/netbirdio/netbird/client/internal/peer/id"
	"github.com/netbirdio/netbird/client/internal/peerstore"
	"github.com/netbirdio/netbird/monotime"
	"github.com/netbirdio/netbird/route"
)

type fakeWGIface struct{}

func (fakeWGIface) RemovePeer(string) error { return nil }

func (fakeWGIface) UpdatePeer(string, []netip.Prefix, time.Duration, *net.UDPAddr, *wgtypes.Key) error {
	return nil
}

func (fakeWGIface) IsUserspaceBind() bool { return false }

func (fakeWGIface) Address() wgaddr.Address {
	return wgaddr.Address{
		IP:      netip.MustParseAddr("100.64.0.1"),
		Network: netip.MustParsePrefix("100.64.0.0/16"),
	}
}

func (fakeWGIface) LastActivities() map[string]monotime.Time { return nil }

func (fakeWGIface) MTU() uint16 { return 1280 }

func testPeerConfig(key string) lazyconn.PeerConfig {
	return lazyconn.PeerConfig{
		PublicKey:  key,
		PeerConnID: peerid.ConnID(new(int)),
		Log:        log.WithField("peer", key),
	}
}

// A peer added as active must bring the idle members of its HA group up, as
// every other activation path does.
func TestAddActivePeerActivatesHAGroup(t *testing.T) {
	m := NewManager(Config{}, context.Background(), peerstore.NewConnStore(), fakeWGIface{})
	t.Cleanup(m.close)

	idle := testPeerConfig("idle")
	_, err := m.AddPeer(idle)
	require.NoError(t, err)

	m.UpdateRouteHAMap(route.HAMap{
		"net|10.0.0.0/24": {{Peer: "idle"}, {Peer: "active"}},
	})

	_, err = m.AddActivePeer(testPeerConfig("active"))
	require.NoError(t, err)

	assert.Equal(t, watcherInactivity, m.managedPeersByConnID[idle.PeerConnID].expectedWatcher,
		"the idle HA group member must be activated")
}
