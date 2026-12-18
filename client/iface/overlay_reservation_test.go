//go:build !android

package iface

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/iface/configurer"
	"github.com/netbirdio/netbird/client/iface/device"
	"github.com/netbirdio/netbird/client/iface/wgaddr"
)

type fakePeer struct {
	allowedIPs []netip.Prefix
	endpoint   *net.UDPAddr
	keepAlive  time.Duration
}

// fakeConfigurer keeps the peers a device would have. Like a device it only adds allowed IPs when a
// peer is updated.
type fakeConfigurer struct {
	device.WGConfigurer

	peers           map[string]fakePeer
	updates         int
	removes         int
	removedPrefixes []netip.Prefix
	updateErr       error
	removeErr       error
}

func newFakeConfigurer() *fakeConfigurer {
	return &fakeConfigurer{peers: map[string]fakePeer{}}
}

func (f *fakeConfigurer) UpdatePeer(peerKey string, allowedIps []netip.Prefix, keepAlive time.Duration, endpoint *net.UDPAddr, _ *wgtypes.Key) error {
	f.updates++
	if f.updateErr != nil {
		return f.updateErr
	}
	p := f.peers[peerKey]
	for _, ip := range allowedIps {
		if !slices.Contains(p.allowedIPs, ip) {
			p.allowedIPs = append(p.allowedIPs, ip)
		}
	}
	p.endpoint, p.keepAlive = endpoint, keepAlive
	f.peers[peerKey] = p
	return nil
}

func (f *fakeConfigurer) AddAllowedIP(peerKey string, allowedIP netip.Prefix) error {
	p := f.peers[peerKey]
	p.allowedIPs = append(p.allowedIPs, allowedIP)
	f.peers[peerKey] = p
	return nil
}

func (f *fakeConfigurer) RemoveAllowedIP(peerKey string, allowedIP netip.Prefix) error {
	if f.removeErr != nil {
		return f.removeErr
	}
	f.removedPrefixes = append(f.removedPrefixes, allowedIP)
	p := f.peers[peerKey]
	p.allowedIPs = slices.DeleteFunc(p.allowedIPs, func(ip netip.Prefix) bool { return ip == allowedIP })
	f.peers[peerKey] = p
	return nil
}

func (f *fakeConfigurer) RemovePeer(peerKey string) error {
	f.removes++
	delete(f.peers, peerKey)
	return nil
}

type fakeTun struct {
	WGTunDevice

	addr          wgaddr.Address
	updateAddrErr error
	addrUpdates   int
	onUpdateAddr  func()
}

func (f *fakeTun) WgAddress() wgaddr.Address { return f.addr }
func (f *fakeTun) DeviceName() string        { return "wt-test" }
func (f *fakeTun) UpdateAddr(a wgaddr.Address) error {
	f.addrUpdates++
	if f.onUpdateAddr != nil {
		f.onUpdateAddr()
	}
	if f.updateAddrErr != nil {
		return f.updateAddrErr
	}
	f.addr = a
	return nil
}

func v4Addr(cidr string) wgaddr.Address {
	return wgaddr.MustParseWGAddress(cidr)
}

func newReservationTestIface(addr wgaddr.Address) (*WGIface, *fakeConfigurer, *fakeTun) {
	cfg := newFakeConfigurer()
	tun := &fakeTun{addr: addr}
	return &WGIface{tun: tun, configurer: cfg}, cfg, tun
}

func TestOverlayPrefixes(t *testing.T) {
	t.Run("v4 only", func(t *testing.T) {
		assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")}, overlayPrefixes(v4Addr("100.64.3.9/16")))
	})

	t.Run("v4 and v6, host bits masked", func(t *testing.T) {
		addr := wgaddr.Address{
			IP:      netip.MustParseAddr("100.64.3.9"),
			Network: netip.MustParsePrefix("100.64.3.9/16"),
			IPv6:    netip.MustParseAddr("fd00:1::9"),
			IPv6Net: netip.MustParsePrefix("fd00:1::9/64"),
		}
		assert.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("100.64.0.0/16"),
			netip.MustParsePrefix("fd00:1::/64"),
		}, overlayPrefixes(addr))
	})
}

func TestWGIface_ReserveOverlay_AddsPlaceholderWithoutEndpoint(t *testing.T) {
	w, cfg, _ := newReservationTestIface(v4Addr("100.64.0.1/16"))

	require.NoError(t, w.reserveOverlay(false))

	require.Len(t, cfg.peers, 1)
	peer, ok := cfg.peers[w.overlayPeerKey]
	require.True(t, ok, "the placeholder must be the peer that was added")
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")}, peer.allowedIPs)
	assert.Nil(t, peer.endpoint, "the placeholder must never get an endpoint")
	assert.Zero(t, peer.keepAlive, "the placeholder must never send keepalives")
	assert.Empty(t, cfg.removedPrefixes)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")}, w.overlayRange)
}

func TestWGIface_ReserveOverlay_KeyIsStableAndValid(t *testing.T) {
	w, _, _ := newReservationTestIface(v4Addr("100.64.0.1/16"))

	require.NoError(t, w.reserveOverlay(false))
	first := w.overlayPeerKey
	_, err := wgtypes.ParseKey(first)
	require.NoError(t, err)

	require.NoError(t, w.reserveOverlay(true))
	assert.Equal(t, first, w.overlayPeerKey, "replacing the reservation must keep the same peer")
}

func TestWGIface_ReserveOverlay_ReplaceDropsThePreviousRange(t *testing.T) {
	w, cfg, tun := newReservationTestIface(v4Addr("100.64.0.1/16"))
	require.NoError(t, w.reserveOverlay(false))

	tun.addr = v4Addr("100.65.0.1/16")
	require.NoError(t, w.reserveOverlay(true))

	require.Len(t, cfg.peers, 1)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("100.65.0.0/16")}, cfg.peers[w.overlayPeerKey].allowedIPs,
		"the old range must not stay reserved")
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")}, cfg.removedPrefixes)
}

func TestWGIface_ReserveOverlay_AfterReconfigureDoesNotRemove(t *testing.T) {
	w, cfg, _ := newReservationTestIface(v4Addr("100.64.0.1/16"))
	require.NoError(t, w.reserveOverlay(false))

	// configuring the device drops every peer, the placeholder included
	cfg.peers = map[string]fakePeer{}
	require.NoError(t, w.reserveOverlay(false))

	assert.Contains(t, cfg.peers, w.overlayPeerKey)
	assert.Empty(t, cfg.removedPrefixes, "there is nothing left to remove after a reconfigure")
}

func TestWGIface_ReserveOverlay_UpdateFailureLeavesNothingReserved(t *testing.T) {
	w, cfg, _ := newReservationTestIface(v4Addr("100.64.0.1/16"))
	cfg.updateErr = errors.New("no device")

	err := w.reserveOverlay(false)
	require.Error(t, err)
	assert.ErrorContains(t, err, "reserve overlay range")
	assert.Empty(t, w.overlayRange)
	assert.Empty(t, cfg.peers)

	cfg.updateErr = nil
	require.NoError(t, w.reserveOverlay(false))
	assert.NotEmpty(t, w.overlayRange)
}

func TestWGIface_ReserveOverlay_ReplaceFailureKeepsThePreviousReservation(t *testing.T) {
	w, cfg, tun := newReservationTestIface(v4Addr("100.64.0.1/16"))
	require.NoError(t, w.reserveOverlay(false))

	cfg.updateErr = errors.New("busy")
	tun.addr = v4Addr("100.65.0.1/16")
	err := w.reserveOverlay(true)
	require.Error(t, err)
	assert.ErrorContains(t, err, "reserve overlay range")

	// the new range was refused, so the old one must not be given up before it is replaced
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")}, w.overlayRange)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")}, cfg.peers[w.overlayPeerKey].allowedIPs)
	assert.Empty(t, cfg.removedPrefixes)
	assert.Zero(t, cfg.removes)
}

func TestWGIface_ReserveOverlay_StaleRangeThatCannotBeReleasedStaysReserved(t *testing.T) {
	w, cfg, tun := newReservationTestIface(v4Addr("100.64.0.1/16"))
	require.NoError(t, w.reserveOverlay(false))

	cfg.removeErr = errors.New("busy")
	tun.addr = v4Addr("100.65.0.1/16")
	require.NoError(t, w.reserveOverlay(true), "a stale range left behind is harmless, the new one is in place")

	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("100.65.0.0/16")}, w.overlayRange)
	assert.ElementsMatch(t, []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/16"),
		netip.MustParsePrefix("100.65.0.0/16"),
	}, cfg.peers[w.overlayPeerKey].allowedIPs)
}

func TestWGIface_ReserveOverlay_StaleRangeIsReleasedOnTheNextChange(t *testing.T) {
	w, cfg, tun := newReservationTestIface(v4Addr("100.64.0.1/16"))
	require.NoError(t, w.reserveOverlay(false))

	cfg.removeErr = errors.New("busy")
	tun.addr = v4Addr("100.65.0.1/16")
	require.NoError(t, w.reserveOverlay(true))
	require.Equal(t, []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")}, w.staleOverlay)

	cfg.removeErr = nil
	tun.addr = v4Addr("100.66.0.1/16")
	require.NoError(t, w.reserveOverlay(true))

	assert.Empty(t, w.staleOverlay, "the stale range must not be remembered once it is released")
	assert.ElementsMatch(t, []netip.Prefix{netip.MustParsePrefix("100.66.0.0/16")}, cfg.peers[w.overlayPeerKey].allowedIPs,
		"both the stale and the previous range must be gone from the placeholder")
}

func TestWGIface_ReserveOverlay_WithoutConfigurer(t *testing.T) {
	w := &WGIface{tun: &fakeTun{addr: v4Addr("100.64.0.1/16")}}

	assert.ErrorIs(t, w.reserveOverlay(false), ErrIfaceNotFound)
}

func TestWGIface_UpdateAddr_MovesTheReservation(t *testing.T) {
	w, cfg, _ := newReservationTestIface(v4Addr("100.64.0.1/16"))
	require.NoError(t, w.reserveOverlay(false))

	require.NoError(t, w.UpdateAddr(v4Addr("100.70.0.1/16")))

	require.Len(t, cfg.peers, 1)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("100.70.0.0/16")}, cfg.peers[w.overlayPeerKey].allowedIPs)
}

// A failed address change can still have applied the new address: the Linux device deletes the
// old addresses and adds the new one before it brings the link up. Whichever of the two is in
// use afterwards must stay reserved, so both ranges are kept until a later change succeeds.
func TestWGIface_UpdateAddr_FailureKeepsBothRanges(t *testing.T) {
	w, cfg, tun := newReservationTestIface(v4Addr("100.64.0.1/16"))
	require.NoError(t, w.reserveOverlay(false))

	oldRange := netip.MustParsePrefix("100.64.0.0/16")
	newRange := netip.MustParsePrefix("100.70.0.0/16")

	tun.updateAddrErr = errors.New("address in use")
	require.Error(t, w.UpdateAddr(v4Addr("100.70.0.1/16")))

	assert.ElementsMatch(t, []netip.Prefix{oldRange, newRange}, cfg.peers[w.overlayPeerKey].allowedIPs,
		"a failed address change must leave both the old and the new range reserved")
	assert.ElementsMatch(t, []netip.Prefix{oldRange, newRange}, w.overlayRange,
		"the tracked reservation must match what is reserved")

	tun.updateAddrErr = nil
	require.NoError(t, w.UpdateAddr(v4Addr("100.70.0.1/16")))

	assert.Equal(t, []netip.Prefix{newRange}, cfg.peers[w.overlayPeerKey].allowedIPs,
		"a later successful change must release the range that is no longer in use")
}

func TestWGIface_UpdateAddr_ReservationFailureRestoresTheAddress(t *testing.T) {
	w, cfg, tun := newReservationTestIface(v4Addr("100.64.0.1/16"))
	require.NoError(t, w.reserveOverlay(false))

	cfg.updateErr = errors.New("busy")
	require.Error(t, w.UpdateAddr(v4Addr("100.70.0.1/16")))

	// the new range could not be reserved, so the interface must not run on it unprotected
	assert.Equal(t, v4Addr("100.64.0.1/16"), tun.addr, "the previous address must be restored")
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")}, w.overlayRange,
		"the reservation must still match the address in use")
}

func TestWGIface_UpdateAddr_ReservationFailureNeverChangesTheAddress(t *testing.T) {
	w, cfg, tun := newReservationTestIface(v4Addr("100.64.0.1/16"))
	require.NoError(t, w.reserveOverlay(false))

	cfg.updateErr = errors.New("busy")
	require.Error(t, w.UpdateAddr(v4Addr("100.70.0.1/16")))

	// there is nothing to roll back, so no rollback can fail and leave the new address unprotected
	assert.Zero(t, tun.addrUpdates, "the address must not change while the new range cannot be reserved")
}

func TestWGIface_UpdateAddr_ReservesTheNewRangeBeforeTheSwitchAndKeepsTheOldOneUntilAfter(t *testing.T) {
	w, cfg, tun := newReservationTestIface(v4Addr("100.64.0.1/16"))
	require.NoError(t, w.reserveOverlay(false))

	oldRange := netip.MustParsePrefix("100.64.0.0/16")
	newRange := netip.MustParsePrefix("100.70.0.0/16")
	tun.onUpdateAddr = func() {
		got := cfg.peers[w.overlayPeerKey].allowedIPs
		assert.Contains(t, got, newRange, "the new range must be reserved before the address switch")
		assert.Contains(t, got, oldRange, "the old range must stay reserved until the switch is done")
	}

	require.NoError(t, w.UpdateAddr(v4Addr("100.70.0.1/16")))
	assert.Equal(t, 1, tun.addrUpdates)
	assert.Equal(t, []netip.Prefix{newRange}, cfg.peers[w.overlayPeerKey].allowedIPs)
}

func TestWGIface_UpdatePeer_SkipsOnlyTheOverlayRange(t *testing.T) {
	w, cfg, _ := newReservationTestIface(v4Addr("100.64.0.1/16"))
	require.NoError(t, w.reserveOverlay(false))

	// a routed prefix equal to the overlay range must not cost the peer its own address
	own := netip.MustParsePrefix("100.64.0.41/32")
	routed := netip.MustParsePrefix("10.0.0.0/24")
	err := w.UpdatePeer("peer", []netip.Prefix{own, netip.MustParsePrefix("100.64.0.0/16"), routed}, 0, nil, nil)
	require.NoError(t, err)

	assert.Equal(t, []netip.Prefix{own, routed}, cfg.peers["peer"].allowedIPs, "the peer must get every prefix but the range")
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")}, cfg.peers[w.overlayPeerKey].allowedIPs,
		"the placeholder must keep the range")
}

func TestWGIface_RefusesToGiveAPeerTheOverlayRange(t *testing.T) {
	w, cfg, _ := newReservationTestIface(wgaddr.Address{
		IP:      netip.MustParseAddr("100.64.0.1"),
		Network: netip.MustParsePrefix("100.64.0.0/16"),
		IPv6:    netip.MustParseAddr("fd00:64::1"),
		IPv6Net: netip.MustParsePrefix("fd00:64::/64"),
	})
	require.NoError(t, w.reserveOverlay(false))
	reserved := map[string]fakePeer{}
	for k, v := range cfg.peers {
		reserved[k] = v
	}

	for _, p := range []string{"100.64.0.0/16", "100.64.7.9/16", "fd00:64::/64"} {
		require.NoError(t, w.UpdatePeer("peer", []netip.Prefix{netip.MustParsePrefix(p)}, 0, nil, nil), "UpdatePeer with %s", p)

		err := w.AddAllowedIP("peer", netip.MustParsePrefix(p))
		assert.ErrorIs(t, err, ErrOverlayRangeReserved, "AddAllowedIP with %s", p)
	}
	assert.Empty(t, cfg.peers["peer"].allowedIPs, "the range must never reach the peer")
	delete(cfg.peers, "peer")
	assert.Equal(t, reserved, cfg.peers, "the placeholder must be untouched")
}

func TestWGIface_AllowsPrefixesThatDoNotConflictWithTheOverlayRange(t *testing.T) {
	w, cfg, _ := newReservationTestIface(v4Addr("100.64.0.1/16"))
	require.NoError(t, w.reserveOverlay(false))

	for _, p := range []string{
		"0.0.0.0/0",      // an exit node contains the range
		"100.64.0.41/32", // a peer's own address sits inside it
		"100.64.1.0/24",
		"10.0.0.0/24",
		"100.0.0.0/8",
	} {
		require.NoError(t, w.UpdatePeer("peer", []netip.Prefix{netip.MustParsePrefix(p)}, 0, nil, nil), p)
		require.NoError(t, w.AddAllowedIP("peer", netip.MustParsePrefix(p)), p)
	}

	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")}, cfg.peers[w.overlayPeerKey].allowedIPs)
}

func TestWGIface_OverlayGuardFollowsTheReservedRange(t *testing.T) {
	w, _, tun := newReservationTestIface(v4Addr("100.64.0.1/16"))

	// nothing is reserved yet, so nothing is refused
	require.NoError(t, w.UpdatePeer("peer", []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")}, 0, nil, nil))

	require.NoError(t, w.reserveOverlay(false))
	tun.addr = v4Addr("100.70.0.1/16")
	require.NoError(t, w.reserveOverlay(true))

	assert.NoError(t, w.AddAllowedIP("peer", netip.MustParsePrefix("100.64.0.0/16")), "the old range is free again")
	assert.ErrorIs(t, w.AddAllowedIP("peer", netip.MustParsePrefix("100.70.0.0/16")), ErrOverlayRangeReserved)
}

func TestWGIface_OverlayGuardSeesThroughV4MappedPrefixes(t *testing.T) {
	w, cfg, _ := newReservationTestIface(v4Addr("100.64.0.1/16"))
	require.NoError(t, w.reserveOverlay(false))

	// the device stores this as 100.64.0.0/16
	mapped := netip.MustParsePrefix("::ffff:100.64.0.1/112")
	require.NoError(t, w.UpdatePeer("peer", []netip.Prefix{mapped}, 0, nil, nil))
	assert.ErrorIs(t, w.AddAllowedIP("peer", mapped), ErrOverlayRangeReserved)
	assert.Empty(t, cfg.peers["peer"].allowedIPs, "the mapped range must never reach the peer")

	// a mapped prefix that is not the range is fine
	assert.NoError(t, w.AddAllowedIP("peer", netip.MustParsePrefix("::ffff:10.0.0.0/120")))
}

func TestNormalizePrefix(t *testing.T) {
	cases := map[string]string{
		"100.64.7.9/16":         "100.64.0.0/16",
		"::ffff:100.64.0.1/112": "100.64.0.0/16",
		"::ffff:10.1.2.3/128":   "10.1.2.3/32",
		"fd00:64::9/64":         "fd00:64::/64",
		"::/0":                  "::/0",
		"::ffff:0.0.0.0/96":     "0.0.0.0/0",
	}
	for in, want := range cases {
		assert.Equal(t, netip.MustParsePrefix(want), configurer.NormalizePrefix(netip.MustParsePrefix(in)), in)
	}
}
