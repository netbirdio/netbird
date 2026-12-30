package peer

import (
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type recordingWGIface struct {
	stubWGIface
	mu           sync.Mutex
	updates      []*net.UDPAddr
	removedKey   string
	removedPSK   *wgtypes.Key
	removedCalls int
}

func (r *recordingWGIface) UpdatePeer(_ string, _ []netip.Prefix, _ time.Duration, endpoint *net.UDPAddr, _ *wgtypes.Key) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.updates = append(r.updates, endpoint)
	return nil
}

func (r *recordingWGIface) RemoveEndpointAddress(peerKey string, psk *wgtypes.Key) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.removedKey = peerKey
	r.removedPSK = psk
	r.removedCalls++
	return nil
}

// TestEndpointUpdater_RemoveEndpointAddress covers a reset on a responder. Configuring a
// responder schedules a delayed write of the real endpoint; a reset must cancel it, so the
// old endpoint is not written back afterwards, and must hand its key to the interface.
func TestEndpointUpdater_RemoveEndpointAddress(t *testing.T) {
	iface := &recordingWGIface{}
	const remoteKey = "LLHf3Ma6z6mdLbriAJbqhX7+nM/B71lgw2+91q3LfhU="
	e := NewEndpointUpdater(log.WithField("peer", "endpoint-test"), WgConfig{
		RemoteKey:   remoteKey,
		WgInterface: iface,
	}, false)

	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820}
	require.NoError(t, e.ConfigureWGEndpoint(addr, nil))
	require.NotNil(t, e.cancelFunc, "a responder must have scheduled the delayed endpoint update")

	sentinel, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	require.NoError(t, e.RemoveEndpointAddress(&sentinel))

	// RemoveEndpointAddress waits for the delayed update goroutine to exit, so nothing can
	// write the endpoint after this point.
	assert.Nil(t, e.cancelFunc, "the delayed endpoint update must be cancelled")

	iface.mu.Lock()
	defer iface.mu.Unlock()
	assert.Equal(t, 1, iface.removedCalls, "the endpoint must be cleared once")
	assert.Equal(t, remoteKey, iface.removedKey, "the endpoint of the remote peer must be cleared")
	require.NotNil(t, iface.removedPSK, "the reset key must reach the interface")
	assert.Equal(t, sentinel, *iface.removedPSK, "the reset key must reach the interface unchanged")
	for _, ep := range iface.updates {
		assert.Nil(t, ep, "the delayed update must not have written the endpoint")
	}
}
