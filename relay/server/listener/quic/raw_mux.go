package quic

import (
	"context"
	"net"
	"net/netip"
	"sync"

	"github.com/quic-go/quic-go"
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/shared/relay/messages"
)

const rawBufferSize = 1500

var rawBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, rawBufferSize)
		return &buf
	},
}

type rawMux struct {
	transport *quic.Transport

	mu      sync.RWMutex
	byProbe map[messages.RawProbeID]*rawBinding
	byAddr  map[netip.AddrPort]*rawBinding
}

func newRawMux(transport *quic.Transport) *rawMux {
	return &rawMux{
		transport: transport,
		byProbe:   make(map[messages.RawProbeID]*rawBinding),
		byAddr:    make(map[netip.AddrPort]*rawBinding),
	}
}

func (m *rawMux) Serve(ctx context.Context) {
	bufPtr := rawBufPool.Get().(*[]byte)
	defer func() {
		rawBufPool.Put(bufPtr)
	}()

	for {
		buf := (*bufPtr)[:rawBufferSize]
		n, addr, err := m.transport.ReadNonQUICPacket(ctx, buf)
		if err != nil {
			log.Debugf("raw path reader stopped: %s", err)
			return
		}

		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok {
			continue
		}
		from := udpAddr.AddrPort()
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())

		if m.handlePacket(bufPtr, n, from) {
			bufPtr = rawBufPool.Get().(*[]byte)
		}
	}
}

func (m *rawMux) Register(binding *rawBinding) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.byProbe[binding.probeID] = binding
}

func (m *rawMux) Unregister(binding *rawBinding) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.byProbe[binding.probeID] == binding {
		delete(m.byProbe, binding.probeID)
	}
	if addr := binding.Address(); addr.IsValid() && m.byAddr[addr] == binding {
		delete(m.byAddr, addr)
	}
}

func (m *rawMux) Confirm(binding *rawBinding, nonce messages.RawNonce) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.byProbe[binding.probeID] != binding {
		return
	}

	addr, previous, ok := binding.Confirm(nonce)
	if !ok {
		return
	}

	if previous.IsValid() && previous != addr && m.byAddr[previous] == binding {
		delete(m.byAddr, previous)
	}
	if other, taken := m.byAddr[addr]; taken && other != binding {
		other.Unbind(addr)
	}
	m.byAddr[addr] = binding
	log.Debugf("raw path bound to %s", addr)
}

func (m *rawMux) WriteTo(b []byte, addr *net.UDPAddr) (int, error) {
	return m.transport.WriteTo(b, addr)
}

func (m *rawMux) handlePacket(bufPtr *[]byte, n int, from netip.AddrPort) bool {
	msg := (*bufPtr)[:n]

	msgType, err := messages.DetermineRawMessageType(msg)
	if err != nil {
		log.Tracef("drop raw packet: %s", err)
		return false
	}

	switch msgType {
	case messages.MsgTypeRawProbe:
		m.handleProbe(msg, from)
	case messages.MsgTypeRawTransport:
		return m.handleTransport(bufPtr, n, from)
	}
	return false
}

func (m *rawMux) handleProbe(msg []byte, from netip.AddrPort) {
	version, err := messages.ReadVersion(msg)
	if err != nil {
		log.Tracef("drop raw probe: %s", err)
		return
	}

	probe, err := messages.UnmarshalRawProbe(msg)
	if err != nil {
		log.Tracef("drop raw probe: %s", err)
		return
	}

	m.mu.RLock()
	binding, ok := m.byProbe[probe.ID]
	m.mu.RUnlock()
	if !ok {
		return
	}

	reply, err := binding.Probe(from, probe.Up)
	if err != nil {
		log.Debugf("failed to handle raw probe: %s", err)
		return
	}
	reply.Echo = probe.Echo

	out := messages.MarshalRawProbeReply(version, reply, len(msg))
	if _, err := m.transport.WriteTo(out, net.UDPAddrFromAddrPort(from)); err != nil {
		log.Debugf("failed to send raw probe reply: %s", err)
	}
}

func (m *rawMux) handleTransport(bufPtr *[]byte, n int, from netip.AddrPort) bool {
	m.mu.RLock()
	binding, ok := m.byAddr[from]
	m.mu.RUnlock()
	if !ok {
		return false
	}
	return binding.Deliver(bufPtr, n)
}
