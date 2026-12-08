package internal

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memWire connects two in-memory transports back to back: what one injects into the
// tunnel arrives at the other's inbound tap, as a WireGuard peer pair would deliver it.
type memWire struct {
	mu   sync.Mutex
	tap  func([]byte) bool
	sent atomic.Int32
}

func (w *memWire) SetInboundTap(tap func([]byte) bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.tap = tap
}

func (w *memWire) deliver(packet []byte) bool {
	w.mu.Lock()
	tap := w.tap
	w.mu.Unlock()
	if tap == nil {
		return false
	}
	return tap(packet)
}

type memOut struct {
	peer *memWire
	max  atomic.Int32
}

func (o *memOut) CreateOutboundPacket(payload []byte, _ net.IP) error {
	if n := int32(len(payload)); n > o.max.Load() {
		o.max.Store(n)
	}
	o.peer.sent.Add(1)
	o.peer.deliver(append([]byte(nil), payload...))
	return nil
}

// TestPQMemTransport_RoundTripFragmented sends a message larger than the MTU, as an
// ML-KEM rotation is, in both directions. It must leave as fragments no larger than the
// MTU, be reassembled on the other side, and come back with the sender's overlay
// endpoint as source.
func TestPQMemTransport_RoundTripFragmented(t *testing.T) {
	const mtu = 1280
	ipA, ipB := netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("100.64.0.2")

	wireA, wireB := &memWire{}, &memWire{}
	outA, outB := &memOut{peer: wireB}, &memOut{peer: wireA}

	a, err := newPQMemTransport(ipA, mtu, outA, wireA, nil)
	require.NoError(t, err)
	b, err := newPQMemTransport(ipB, mtu, outB, wireB, nil)
	require.NoError(t, err)
	require.Equal(t, DefaultPort, a.LocalPort(), "the private stack must get the default port")

	gotA := runPQTransport(t, a.pqTransport)
	gotB := runPQTransport(t, b.pqTransport)
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })

	msg := bytes.Repeat([]byte{0xa5}, 1700)
	require.NoError(t, a.Send(netip.AddrPortFrom(ipB, DefaultPort), msg))
	in := receivePQ(t, gotB)
	assert.Equal(t, msg, in.msg, "the reassembled message must match what was sent")
	assert.Equal(t, netip.AddrPortFrom(ipA, DefaultPort), in.src, "source must be the sender's overlay endpoint")
	assert.LessOrEqual(t, int(outA.max.Load()), mtu, "outbound packets must not exceed the MTU")
	assert.GreaterOrEqual(t, wireB.sent.Load(), int32(2), "a message above the MTU must leave as fragments")

	reply := bytes.Repeat([]byte{0x5a}, 1650)
	require.NoError(t, b.Send(in.src, reply))
	assert.Equal(t, reply, receivePQ(t, gotA).msg, "the reply must arrive reassembled")
}

func udpPacket(t *testing.T, src, dst netip.Addr, dport uint16, fragOffset uint16) []byte {
	t.Helper()
	return udpFragment(t, src, dst, dport, 1, fragOffset, false)
}

// udpFragment builds a UDP packet with the given IP ID and fragment fields. A trailing
// fragment still carries a UDP-shaped payload, which the tap must not read as a header.
func udpFragment(t *testing.T, src, dst netip.Addr, dport, id, fragOffset uint16, more bool) []byte {
	t.Helper()
	var flags layers.IPv4Flag
	if more {
		flags = layers.IPv4MoreFragments
	}
	ip := &layers.IPv4{
		Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, Id: id, Flags: flags,
		SrcIP: src.AsSlice(), DstIP: dst.AsSlice(), FragOffset: fragOffset,
	}
	udp := &layers.UDP{SrcPort: 4000, DstPort: layers.UDPPort(dport)}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	require.NoError(t, gopacket.SerializeLayers(buf, opts, ip, udp, gopacket.Payload("x")))
	return buf.Bytes()
}

// TestPQMemTransport_ConsumeOnlyOwnTraffic checks the inbound tap takes only datagrams
// for the transport port, and leaves trailing fragments and other traffic to the host.
func TestPQMemTransport_ConsumeOnlyOwnTraffic(t *testing.T) {
	self, peer := netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("100.64.0.2")
	wire := &memWire{}
	tr, err := newPQMemTransport(self, 1280, &memOut{peer: &memWire{}}, wire, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"own port", udpPacket(t, peer, self, DefaultPort, 0), true},
		{"other port", udpPacket(t, peer, self, 53, 0), false},
		{"other destination", udpPacket(t, peer, netip.MustParseAddr("100.64.0.9"), DefaultPort, 0), false},
		{"trailing fragment of an unknown datagram", udpPacket(t, peer, self, DefaultPort, 100), false},
		{"first fragment of own datagram", udpFragment(t, peer, self, DefaultPort, 7, 0, true), true},
		{"middle fragment of own datagram", udpFragment(t, peer, self, 0, 7, 100, true), true},
		{"last fragment of own datagram", udpFragment(t, peer, self, 0, 7, 200, false), true},
		{"fragment after the last one, within the TTL", udpFragment(t, peer, self, 0, 7, 300, false), true},
		{"same IP ID from another source", udpFragment(t, netip.MustParseAddr("100.64.0.3"), self, 0, 7, 100, false), false},
		{"first fragment for another port", udpFragment(t, peer, self, 53, 8, 0, true), false},
		{"trailing fragment for another port", udpFragment(t, peer, self, 0, 8, 100, false), false},
		{"truncated", []byte{0x45, 0, 0}, false},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, wire.deliver(c.pkt), "consume verdict for %s", c.name)
	}

	require.NoError(t, tr.Close())
	assert.False(t, wire.deliver(udpPacket(t, peer, self, DefaultPort, 0)), "a closed transport must release the tap")
}

// TestPQMemTransport_ReservedPort checks the transport binds on the port held by the
// reserved host socket, and releases that socket on Close.
func TestPQMemTransport_ReservedPort(t *testing.T) {
	reserved, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	port := reserved.LocalAddr().(*net.UDPAddr).Port

	tr, err := newPQMemTransport(netip.MustParseAddr("100.64.0.1"), 1280, &memOut{peer: &memWire{}}, &memWire{}, reserved)
	require.NoError(t, err)
	assert.Equal(t, port, tr.LocalPort(), "the transport must use the reserved port")

	require.NoError(t, tr.Close())
	_, err = reserved.WriteTo([]byte("x"), reserved.LocalAddr())
	assert.Error(t, err, "Close must release the reserved host socket")
}

// TestOpenPQMemTransport_ReservesOnAnyAddress: on iOS the engine opens the transport before
// the overlay IP is on the tunnel interface, so the host port must be reserved without it.
// 192.0.2.1 (TEST-NET-1) stands in for an overlay IP no host interface carries.
func TestOpenPQMemTransport_ReservesOnAnyAddress(t *testing.T) {
	overlay := netip.MustParseAddr("192.0.2.1")

	a, err := openPQMemTransport(overlay, 1280, &memOut{peer: &memWire{}}, &memWire{})
	require.NoError(t, err, "the transport must open while the overlay IP is not on the host")
	t.Cleanup(func() { _ = a.Close() })
	reserved, ok := a.reserved.LocalAddr().(*net.UDPAddr)
	require.True(t, ok, "the reserving socket must be UDP")
	assert.True(t, reserved.IP.IsUnspecified(), "the port must be reserved on any address")
	assert.Equal(t, reserved.Port, a.LocalPort(), "the transport must use the reserved port")

	b, err := openPQMemTransport(overlay, 1280, &memOut{peer: &memWire{}}, &memWire{})
	require.NoError(t, err, "a taken port must fall back to another one")
	t.Cleanup(func() { _ = b.Close() })
	assert.NotEqual(t, a.LocalPort(), b.LocalPort(), "two transports must not share a host port")
}

// heldOut keeps what the transport sends, so a test can deliver it in its own order.
type heldOut struct {
	mu   sync.Mutex
	pkts [][]byte
}

func (o *heldOut) CreateOutboundPacket(payload []byte, _ net.IP) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.pkts = append(o.pkts, append([]byte(nil), payload...))
	return nil
}

// TestPQMemTransport_ReassemblesReorderedFragments: WireGuard may deliver the fragments of a
// rotation message in any order. Below an MTU of about 880 a message takes three fragments,
// so the last one can also arrive before the middle one.
func TestPQMemTransport_ReassemblesReorderedFragments(t *testing.T) {
	cases := []struct {
		name  string
		mtu   uint16
		order []int
	}{
		{"trailing fragment first", 1280, []int{1, 0}},
		{"first, last, middle", 800, []int{0, 2, 1}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ipA, ipB := netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("100.64.0.2")
			out, wireB := &heldOut{}, &memWire{}
			a, err := newPQMemTransport(ipA, c.mtu, out, &memWire{}, nil)
			require.NoError(t, err)
			b, err := newPQMemTransport(ipB, c.mtu, &memOut{peer: &memWire{}}, wireB, nil)
			require.NoError(t, err)
			gotB := runPQTransport(t, b.pqTransport)
			t.Cleanup(func() { _ = a.Close(); _ = b.Close() })

			msg := bytes.Repeat([]byte{0xa5}, 1700)
			require.NoError(t, a.Send(netip.AddrPortFrom(ipB, DefaultPort), msg))
			require.Len(t, out.pkts, len(c.order), "the message must leave as %d fragments", len(c.order))
			for _, i := range c.order {
				wireB.deliver(out.pkts[i])
			}
			assert.Equal(t, msg, receivePQ(t, gotB).msg, "the reordered fragments must be reassembled")
		})
	}
}

// TestPQMemTransport_TracksNewDatagramWhenFull: with the tracking table full of datagrams
// still within their TTL, a new datagram's trailing fragments must still be claimed.
func TestPQMemTransport_TracksNewDatagramWhenFull(t *testing.T) {
	self, peer := netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("100.64.0.2")
	wire := &memWire{}
	tr, err := newPQMemTransport(self, 1280, &memOut{peer: &memWire{}}, wire, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	for id := uint16(1); id <= pqFragMax; id++ {
		require.True(t, wire.deliver(udpFragment(t, peer, self, DefaultPort, id, 0, true)), "first fragment %d", id)
	}
	const newID = pqFragMax + 1
	require.True(t, wire.deliver(udpFragment(t, peer, self, DefaultPort, newID, 0, true)), "first fragment of the new datagram")
	assert.True(t, wire.deliver(udpFragment(t, peer, self, 0, newID, 100, false)), "its trailing fragment must be claimed")
}

// refusingOut is a tunnel that has no peer for any destination.
type refusingOut struct{}

func (refusingOut) CreateOutboundPacket([]byte, net.IP) error {
	return errors.New("no peer found")
}

// TestPQMemTransport_SendReportsTunnelRefusal checks a packet the tunnel refuses fails the
// send, whole or as a fragment, so the manager logs it instead of waiting for a timeout.
func TestPQMemTransport_SendReportsTunnelRefusal(t *testing.T) {
	tr, err := newPQMemTransport(netip.MustParseAddr("100.64.0.1"), 1280, refusingOut{}, &memWire{}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	dst := netip.AddrPortFrom(netip.MustParseAddr("100.64.0.2"), DefaultPort)
	assert.Error(t, tr.Send(dst, []byte("offer")), "a packet the tunnel refuses must fail the send")
	assert.Error(t, tr.Send(dst, bytes.Repeat([]byte{0xa5}, 1700)), "a refused fragment must fail the send")
}
