//go:build (linux && !android) || freebsd

package configurer

import (
	"sync"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// presharedKeyStore mirrors the preshared key configured on each peer of a device, so a
// peer the configurer has to recreate gets its current key back without a device dump.
// Like allowedIPStore, it relies on WGIface serializing configurer calls to stay in step
// with the device, and it shares that store's blind spot: a key set out of band is not
// seen once the configurer tracks the peer, so the next endpoint removal drops it. Only a
// peer the configurer first meets through an endpoint removal is read back from the
// device with its key; one it first meets through UpdatePeer is tracked without it.
type presharedKeyStore struct {
	mu   sync.RWMutex
	keys map[wgtypes.Key]wgtypes.Key
}

func newPresharedKeyStore() *presharedKeyStore {
	return &presharedKeyStore{keys: make(map[wgtypes.Key]wgtypes.Key)}
}

// get returns the key recorded for a peer, and whether one is recorded.
func (s *presharedKeyStore) get(peer wgtypes.Key) (wgtypes.Key, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	psk, ok := s.keys[peer]
	return psk, ok
}

// set records the key configured on a peer.
func (s *presharedKeyStore) set(peer, psk wgtypes.Key) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.keys[peer] = psk
}

// forget drops the key recorded for a peer.
func (s *presharedKeyStore) forget(peer wgtypes.Key) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.keys, peer)
}

// reset drops every recorded key, mirroring a device reconfiguration that replaces the
// peer set.
func (s *presharedKeyStore) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.keys = make(map[wgtypes.Key]wgtypes.Key)
}
