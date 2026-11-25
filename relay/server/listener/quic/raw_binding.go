package quic

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/netbirdio/netbird/shared/relay/messages"
	"github.com/netbirdio/netbird/shared/relay/rawpath"
)

const (
	rawPendingTTL = 10 * time.Second
	rawQueueSize  = 128
)

type rawBinding struct {
	key     rawpath.Key
	probeID messages.RawProbeID
	packets chan *[]byte

	target    atomic.Pointer[net.UDPAddr]
	lastProbe atomic.Int64

	mu           sync.Mutex
	addr         netip.AddrPort
	pendingAddr  netip.AddrPort
	pendingNonce messages.RawNonce
	pendingAt    time.Time
}

func newRawBinding(key rawpath.Key) *rawBinding {
	return &rawBinding{
		key:     key,
		probeID: key.ProbeID(),
		packets: make(chan *[]byte, rawQueueSize),
	}
}

func (b *rawBinding) Probe(from netip.AddrPort, up bool) (messages.RawProbeReply, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := time.Now()
	if b.addr == from {
		if up {
			b.lastProbe.Store(now.UnixNano())
		}
		return messages.RawProbeReply{Bound: true}, nil
	}

	if b.pendingAddr != from || now.Sub(b.pendingAt) > rawPendingTTL {
		var nonce messages.RawNonce
		if _, err := rand.Read(nonce[:]); err != nil {
			return messages.RawProbeReply{}, fmt.Errorf("generate nonce: %w", err)
		}
		b.pendingAddr = from
		b.pendingNonce = nonce
		b.pendingAt = now
	}
	return messages.RawProbeReply{Nonce: b.pendingNonce}, nil
}

func (b *rawBinding) Confirm(nonce messages.RawNonce) (addr netip.AddrPort, previous netip.AddrPort, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if !b.pendingAddr.IsValid() || time.Since(b.pendingAt) > rawPendingTTL {
		return netip.AddrPort{}, netip.AddrPort{}, false
	}
	if subtle.ConstantTimeCompare(nonce[:], b.pendingNonce[:]) != 1 {
		return netip.AddrPort{}, netip.AddrPort{}, false
	}

	previous = b.addr
	b.addr = b.pendingAddr
	b.pendingAddr = netip.AddrPort{}
	b.lastProbe.Store(time.Now().UnixNano())
	b.target.Store(net.UDPAddrFromAddrPort(b.addr))
	return b.addr, previous, true
}

func (b *rawBinding) Unbind(addr netip.AddrPort) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.addr != addr {
		return
	}
	b.addr = netip.AddrPort{}
	b.target.Store(nil)
}

func (b *rawBinding) Address() netip.AddrPort {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.addr
}

func (b *rawBinding) Target() (*net.UDPAddr, bool) {
	addr := b.target.Load()
	if addr == nil {
		return nil, false
	}
	if time.Since(time.Unix(0, b.lastProbe.Load())) > rawpath.PathTimeout {
		return nil, false
	}
	return addr, true
}

func (b *rawBinding) Deliver(bufPtr *[]byte, n int) bool {
	*bufPtr = (*bufPtr)[:n]
	select {
	case b.packets <- bufPtr:
		return true
	default:
		return false
	}
}
