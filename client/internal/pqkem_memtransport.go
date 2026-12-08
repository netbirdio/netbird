package internal

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const pqMemNIC tcpip.NICID = 1

// pqOutbound injects a raw IP packet into the tunnel towards the peer owning dst.
type pqOutbound interface {
	CreateOutboundPacket(payload []byte, dst net.IP) error
}

// pqInboundTapper hands inbound tunnel packets to a consumer before the host sees them.
type pqInboundTapper interface {
	SetInboundTap(tap func(packet []byte) bool)
}

const (
	// pqFragTTL bounds how long trailing fragments of a consumed datagram are claimed.
	pqFragTTL = 5 * time.Second
	// pqFragMax bounds the number of fragmented datagrams tracked at once.
	pqFragMax = 64
	// pqEarlyMax bounds the trailing fragments kept in case their first fragment comes later.
	pqEarlyMax = 16
	// pqMaxDatagram is the largest IP datagram the transport accepts: the receive loop
	// reads 2048 bytes of UDP payload.
	pqMaxDatagram = 2048 + header.UDPMinimumSize + header.IPv4MaximumHeaderSize
)

type pqFragKey struct {
	src tcpip.Address
	id  uint16
}

// pqEarlyFrag is a copy of a trailing fragment that arrived before its first fragment.
type pqEarlyFrag struct {
	key    pqFragKey
	at     time.Time
	packet []byte
}

// pqMemTransport runs the ML-KEM transport on a private userspace stack wired straight
// to the tunnel, for hosts whose own sockets cannot reach the overlay (iOS). The stack
// does the IP fragmentation and reassembly, since rotation messages exceed the MTU.
type pqMemTransport struct {
	*pqTransport
	stack *stack.Stack
	tap   pqInboundTapper
	ep    *pqLinkEndpoint
	addr  tcpip.Address
	port  uint16
	// reserved holds the port on the host, so the host never hands it to another flow
	// whose replies the tap would take.
	reserved net.PacketConn

	mu        sync.RWMutex
	closed    bool
	frags     map[pqFragKey]time.Time
	early     [pqEarlyMax]pqEarlyFrag
	earlyNext int

	closeOnce sync.Once
	closeErr  error
}

// openPQMemTransport opens the transport on a host port reserved on any address, since the
// overlay IP is not on the tunnel interface yet at engine start on iOS. The reserving socket
// is never read: it only keeps the port from going to another socket.
func openPQMemTransport(overlayIP netip.Addr, mtu uint16, out pqOutbound, tap pqInboundTapper) (*pqMemTransport, error) {
	reserved, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: DefaultPort})
	if err != nil {
		reserved, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	}
	if err != nil {
		return nil, fmt.Errorf("reserve host port: %w", err)
	}
	return newPQMemTransport(overlayIP, mtu, out, tap, reserved)
}

// newPQMemTransport binds the transport on the port held by reserved, or on DefaultPort
// when reserved is nil. The transport owns reserved from here on.
func newPQMemTransport(overlayIP netip.Addr, mtu uint16, out pqOutbound, tap pqInboundTapper, reserved net.PacketConn) (*pqMemTransport, error) {
	overlayIP = overlayIP.Unmap()
	if !overlayIP.Is4() {
		closeReserved(reserved)
		return nil, fmt.Errorf("pqkem memory transport needs an IPv4 overlay address, got %s", overlayIP)
	}
	port := uint16(DefaultPort)
	if reserved != nil {
		addr, ok := reserved.LocalAddr().(*net.UDPAddr)
		if !ok {
			closeReserved(reserved)
			return nil, fmt.Errorf("reserved socket has a non-UDP address %s", reserved.LocalAddr())
		}
		port = uint16(addr.Port)
	}

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	ep := &pqLinkEndpoint{out: out, mtu: uint32(mtu)}
	t := &pqMemTransport{
		stack:    s,
		tap:      tap,
		ep:       ep,
		addr:     tcpip.AddrFrom4(overlayIP.As4()),
		port:     port,
		reserved: reserved,
		frags:    make(map[pqFragKey]time.Time),
	}

	conn, err := t.setup()
	if err != nil {
		s.Close()
		s.Wait()
		closeReserved(reserved)
		return nil, err
	}
	t.pqTransport = &pqTransport{conn: conn, port: int(t.port)}
	tap.SetInboundTap(t.consume)
	return t, nil
}

func closeReserved(c net.PacketConn) {
	if c != nil {
		_ = c.Close()
	}
}

func (t *pqMemTransport) setup() (*gonet.UDPConn, error) {
	if err := t.stack.CreateNIC(pqMemNIC, t.ep); err != nil {
		return nil, fmt.Errorf("create NIC: %v", err)
	}
	protoAddr := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: t.addr.WithPrefix(),
	}
	if err := t.stack.AddProtocolAddress(pqMemNIC, protoAddr, stack.AddressProperties{}); err != nil {
		return nil, fmt.Errorf("add address: %v", err)
	}
	anyV4, err := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{}), tcpip.MaskFromBytes([]byte{0, 0, 0, 0}))
	if err != nil {
		return nil, fmt.Errorf("default subnet: %w", err)
	}
	t.stack.SetRouteTable([]tcpip.Route{{Destination: anyV4, NIC: pqMemNIC}})

	laddr := &tcpip.FullAddress{NIC: pqMemNIC, Addr: t.addr, Port: t.port}
	conn, err := gonet.DialUDP(t.stack, laddr, nil, ipv4.ProtocolNumber)
	if err != nil {
		return nil, fmt.Errorf("bind udp: %w", err)
	}
	return conn, nil
}

// consume is the inbound tap. It takes the datagrams addressed to the transport port
// away from the host, including the trailing fragments of a fragmented one, matched by
// source and IP ID since only the first fragment carries the port.
func (t *pqMemTransport) consume(packet []byte) bool {
	if len(packet) < header.IPv4MinimumSize || header.IPVersion(packet) != header.IPv4Version {
		return false
	}
	ip := header.IPv4(packet)
	if !ip.IsValid(len(packet)) || ip.TransportProtocol() != header.UDPProtocolNumber || ip.DestinationAddress() != t.addr {
		return false
	}
	packet = packet[:ip.TotalLength()]

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}

	key := pqFragKey{src: ip.SourceAddress(), id: ip.ID()}
	if ip.FragmentOffset() != 0 {
		return t.consumeTrailingLocked(key, ip, packet)
	}
	hl := int(ip.HeaderLength())
	if len(packet) < hl+header.UDPMinimumSize || header.UDP(packet[hl:]).DestinationPort() != t.port {
		return false
	}
	t.inject(packet)
	if ip.More() {
		t.trackLocked(key)
		t.replayEarlyLocked(key)
	}
	return true
}

// consumeTrailingLocked claims a trailing fragment of a datagram whose first fragment
// was consumed, until the entry expires: the last fragment can arrive before a middle
// one. Other fragments stay with the host, and a copy is kept in case their first
// fragment comes later.
func (t *pqMemTransport) consumeTrailingLocked(key pqFragKey, ip header.IPv4, packet []byte) bool {
	end := int(ip.FragmentOffset()) + len(packet) - int(ip.HeaderLength())
	expiry, ok := t.frags[key]
	if !ok || time.Now().After(expiry) {
		delete(t.frags, key)
		if end <= pqMaxDatagram {
			t.stashEarlyLocked(key, packet)
		}
		return false
	}
	if end <= pqMaxDatagram {
		t.inject(packet)
	}
	return true
}

// trackLocked claims the trailing fragments of a datagram. A full table drops its oldest
// entry, whose fragments have most likely all arrived.
func (t *pqMemTransport) trackLocked(key pqFragKey) {
	now := time.Now()
	if len(t.frags) >= pqFragMax {
		var oldest pqFragKey
		var oldestExpiry time.Time
		for k, expiry := range t.frags {
			if now.After(expiry) {
				delete(t.frags, k)
				continue
			}
			if oldestExpiry.IsZero() || expiry.Before(oldestExpiry) {
				oldest, oldestExpiry = k, expiry
			}
		}
		if len(t.frags) >= pqFragMax {
			delete(t.frags, oldest)
		}
	}
	t.frags[key] = now.Add(pqFragTTL)
}

func (t *pqMemTransport) stashEarlyLocked(key pqFragKey, packet []byte) {
	e := &t.early[t.earlyNext]
	e.key, e.at, e.packet = key, time.Now(), append(e.packet[:0], packet...)
	t.earlyNext = (t.earlyNext + 1) % pqEarlyMax
}

// replayEarlyLocked injects the kept trailing fragments of a datagram whose first
// fragment just arrived.
func (t *pqMemTransport) replayEarlyLocked(key pqFragKey) {
	cutoff := time.Now().Add(-pqFragTTL)
	for i := range t.early {
		e := &t.early[i]
		if len(e.packet) == 0 || e.key != key {
			continue
		}
		if e.at.After(cutoff) {
			t.inject(e.packet)
		}
		e.packet = e.packet[:0]
	}
}

func (t *pqMemTransport) inject(packet []byte) {
	d := t.ep.dispatcher.Load()
	if d == nil {
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(append([]byte(nil), packet...)),
	})
	defer pkt.DecRef()
	(*d).DeliverNetworkPacket(ipv4.ProtocolNumber, pkt)
}

// Close implements pqkem.Transport. It is idempotent. A tap call that races it finds the
// transport closed and leaves the packet to the host, without touching the stack.
func (t *pqMemTransport) Close() error {
	t.closeOnce.Do(func() {
		t.tap.SetInboundTap(nil)
		t.mu.Lock()
		t.closed = true
		t.frags = nil
		t.early = [pqEarlyMax]pqEarlyFrag{}
		t.mu.Unlock()

		t.closeErr = t.pqTransport.Close()
		t.stack.Close()
		t.stack.Wait()
		closeReserved(t.reserved)
	})
	return t.closeErr
}

// pqLinkEndpoint is the private stack's NIC: outbound packets go straight into the tunnel.
type pqLinkEndpoint struct {
	dispatcher atomic.Pointer[stack.NetworkDispatcher]
	out        pqOutbound
	mtu        uint32
}

// WritePackets stops at the first packet the tunnel refuses: the stack passes only the
// error up, so returning it is what lets the send fail.
func (e *pqLinkEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	var written int
	for _, pkt := range pkts.AsSlice() {
		if err := e.writePacket(pkt); err != nil {
			log.Debugf("pqkem: write into the tunnel: %v", err)
			return written, &tcpip.ErrHostUnreachable{}
		}
		written++
	}
	return written, nil
}

// writePacket sends one packet into the tunnel. Only UDP leaves the stack: the ICMP
// errors it would generate (port unreachable, reassembly timeout) are not ours to send.
func (e *pqLinkEndpoint) writePacket(pkt *stack.PacketBuffer) error {
	view := stack.PayloadSince(pkt.NetworkHeader())
	if view == nil {
		return errors.New("packet without network header")
	}
	defer view.Release()
	raw := view.AsSlice()
	if len(raw) < header.IPv4MinimumSize || header.IPv4(raw).TransportProtocol() != header.UDPProtocolNumber {
		return nil
	}
	dst := header.IPv4(raw).DestinationAddress().As4()
	return e.out.CreateOutboundPacket(raw, net.IP(dst[:]))
}

func (e *pqLinkEndpoint) Attach(d stack.NetworkDispatcher) {
	if d == nil {
		e.dispatcher.Store(nil)
		return
	}
	e.dispatcher.Store(&d)
}
func (e *pqLinkEndpoint) IsAttached() bool                             { return e.dispatcher.Load() != nil }
func (e *pqLinkEndpoint) MTU() uint32                                  { return e.mtu }
func (e *pqLinkEndpoint) SetMTU(mtu uint32)                            { e.mtu = mtu }
func (e *pqLinkEndpoint) Capabilities() stack.LinkEndpointCapabilities { return stack.CapabilityNone }
func (e *pqLinkEndpoint) MaxHeaderLength() uint16                      { return 0 }
func (e *pqLinkEndpoint) LinkAddress() tcpip.LinkAddress               { return "" }
func (e *pqLinkEndpoint) SetLinkAddress(tcpip.LinkAddress)             {}
func (e *pqLinkEndpoint) Wait()                                        {}
func (e *pqLinkEndpoint) ARPHardwareType() header.ARPHardwareType      { return header.ARPHardwareNone }
func (e *pqLinkEndpoint) AddHeader(*stack.PacketBuffer)                {}
func (e *pqLinkEndpoint) ParseHeader(*stack.PacketBuffer) bool         { return true }
func (e *pqLinkEndpoint) Close()                                       {}
func (e *pqLinkEndpoint) SetOnCloseAction(func())                      {}
