package device

import (
	"fmt"
	"net/netip"
	"runtime/debug"
	"sync"
	"sync/atomic"

	log "github.com/sirupsen/logrus"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/netbirdio/netbird/client/iface/wgaddr"
	"github.com/netbirdio/netbird/client/iface/wgbackend"
)

// PacketFilter interface for firewall abilities
type PacketFilter interface {
	// FilterOutbound filter outgoing packets from host to external destinations
	FilterOutbound(packetData []byte, size int) bool

	// FilterInbound filter incoming packets from external sources to host
	FilterInbound(packetData []byte, size int) bool

	// SetUDPPacketHook registers a hook for outbound UDP packets matching the given IP and port.
	// Hook function returns true if the packet should be dropped.
	// Only one UDP hook is supported; calling again replaces the previous hook.
	// Pass nil hook to remove.
	SetUDPPacketHook(ip netip.Addr, dPort uint16, hook func(packet []byte) bool)

	// SetTCPPacketHook registers a hook for outbound TCP packets matching the given IP and port.
	// Hook function returns true if the packet should be dropped.
	// Only one TCP hook is supported; calling again replaces the previous hook.
	// Pass nil hook to remove.
	SetTCPPacketHook(ip netip.Addr, dPort uint16, hook func(packet []byte) bool)
}

// PacketCapture captures raw packets for debugging. Implementations must be
// safe for concurrent use and must not block.
type PacketCapture interface {
	// Offer submits a packet for capture. outbound is true for packets
	// leaving the host (Read path), false for packets arriving (Write path).
	Offer(data []byte, outbound bool)
}

// FilteredDevice to override Read or Write of packets
type FilteredDevice struct {
	wgbackend.TUN

	filter  PacketFilter
	capture atomic.Pointer[PacketCapture]
	// inboundTap sees every inbound packet before the filter and consumes the
	// ones it returns true for.
	inboundTap atomic.Pointer[func(packet []byte) bool]
	// panicHandler is invoked after a panic in the underlying device is
	// recovered in Read or Write.
	panicHandler atomic.Pointer[func()]
	// selfAddr is set on platforms whose kernel routes traffic for the own overlay
	// address into the interface instead of looping it back (macOS).
	selfAddr  atomic.Pointer[wgaddr.Address]
	mutex     sync.RWMutex
	closeOnce sync.Once
}

// newDeviceFilter constructor function
func newDeviceFilter(device wgbackend.TUN) *FilteredDevice {
	return &FilteredDevice{
		TUN: device,
	}
}

// Close closes the underlying tun device exactly once.
// wireguard-go's netTun.Close() panics on double-close due to a bare close(channel),
// and multiple code paths can trigger Close on the same device.
func (d *FilteredDevice) Close() error {
	var err error
	d.closeOnce.Do(func() {
		err = d.TUN.Close()
	})
	if err != nil {
		return err
	}
	return nil
}

// Read wraps read method with filtering feature
func (d *FilteredDevice) Read(bufs [][]byte, sizes []int, offset int) (n int, err error) {
	if n, err = d.deviceRead(bufs, sizes, offset); err != nil {
		return 0, err
	}

	self := d.selfAddr.Load()

	d.mutex.RLock()
	filter := d.filter
	d.mutex.RUnlock()

	if filter != nil || self != nil {
		// bufs belongs to the caller: wireguard-go reuses the same slice for every
		// read and pairs each entry with its own outbound element, so the entries
		// must never be moved. Compact the batch by copying the packet data of the
		// kept packets forward instead.
		kept := 0
		for i := 0; i < n; i++ {
			if d.loopBackToSelf(self, bufs[i][:offset+sizes[i]], offset) ||
				(filter != nil && filter.FilterOutbound(bufs[i][offset:offset+sizes[i]], sizes[i])) {
				continue
			}
			if kept != i {
				sizes[kept] = copy(bufs[kept][offset:], bufs[i][offset:offset+sizes[i]])
			}
			kept++
		}
		n = kept
	}

	if pc := d.capture.Load(); pc != nil {
		for i := 0; i < n; i++ {
			(*pc).Offer(bufs[i][offset:offset+sizes[i]], true)
		}
	}

	return n, nil
}

// Write wraps write method with filtering feature
func (d *FilteredDevice) Write(bufs [][]byte, offset int) (int, error) {
	// Capture before filtering so dropped packets are still visible in captures.
	if pc := d.capture.Load(); pc != nil {
		for _, buf := range bufs {
			(*pc).Offer(buf[offset:], false)
		}
	}

	d.mutex.RLock()
	filter := d.filter
	d.mutex.RUnlock()

	tap := d.inboundTap.Load()
	if filter == nil && tap == nil {
		return d.deviceWrite(bufs, offset)
	}

	filteredBufs := make([][]byte, 0, len(bufs))
	dropped := 0
	for _, buf := range bufs {
		if tap != nil && (*tap)(buf[offset:]) {
			dropped++
			continue
		}
		if filter != nil && filter.FilterInbound(buf[offset:], len(buf)) {
			dropped++
			continue
		}
		filteredBufs = append(filteredBufs, buf)
	}

	n, err := d.deviceWrite(filteredBufs, offset)
	if err != nil {
		return n, err
	}
	return n + dropped, nil
}

// loopBackToSelf writes a packet destined to the own overlay address back into the
// device, and returns whether the packet was destined to self.
func (d *FilteredDevice) loopBackToSelf(self *wgaddr.Address, buf []byte, offset int) bool {
	if self == nil || !isToSelf(buf[offset:], *self) {
		return false
	}
	if pc := d.capture.Load(); pc != nil {
		// Capture the packet since it doesn't reach the main capture loop in
		// [FilteredDevice.Read]. Captured as both in- and outbound because it's
		// written back to the interface.
		(*pc).Offer(buf[offset:], true)
		(*pc).Offer(buf[offset:], false)
	}
	if _, err := d.deviceWrite([][]byte{buf}, offset); err != nil {
		log.Debugf("failed to loop back packet to own address: %v", err)
	}
	return true
}

// deviceRead calls the underlying device Read, recovering from panics in the
// wintun read path and converting them into errors.
func (d *FilteredDevice) deviceRead(bufs [][]byte, sizes []int, offset int) (n int, err error) {
	defer d.recoverFromPanic("read", &n, &err)
	return d.TUN.Read(bufs, sizes, offset)
}

// deviceWrite calls the underlying device Write, recovering from panics in the
// wintun write path and converting them into errors.
func (d *FilteredDevice) deviceWrite(bufs [][]byte, offset int) (n int, err error) {
	defer d.recoverFromPanic("write", &n, &err)
	return d.TUN.Write(bufs, offset)
}

// recoverFromPanic converts a panic in the underlying device into a regular
// error and invokes the registered panic handler. The wintun read path is
// known to panic on zero-length packets that third-party filter drivers can
// place in the ring.
func (d *FilteredDevice) recoverFromPanic(op string, n *int, err *error) {
	r := recover()
	if r == nil {
		return
	}

	log.Errorf("recovered panic in tun device %s: %v\n%s", op, r, debug.Stack())
	*n = 0
	*err = fmt.Errorf("tun device %s panic: %v", op, r)

	if handler := d.panicHandler.Load(); handler != nil {
		(*handler)()
	}
}

// SetFilter sets packet filter to device
func (d *FilteredDevice) SetFilter(filter PacketFilter) {
	d.mutex.Lock()
	d.filter = filter
	d.mutex.Unlock()
}

// SetInboundTap registers a function that sees every inbound packet before the filter.
// A packet it returns true for is consumed and not written to the host. The packet
// buffer is only valid for the duration of the call. Pass nil to remove the tap.
func (d *FilteredDevice) SetInboundTap(tap func(packet []byte) bool) {
	if tap == nil {
		d.inboundTap.Store(nil)
		return
	}
	d.inboundTap.Store(&tap)
}

// setSelfAddr enables looping back packets destined to addr's overlay addresses.
func (d *FilteredDevice) setSelfAddr(addr wgaddr.Address) {
	d.selfAddr.Store(&addr)
}

// SetPanicHandler registers a handler invoked after a recovered panic in Read
// or Write. The device is unusable after such a panic; the handler should
// trigger recreation of the interface. Pass nil to remove.
func (d *FilteredDevice) SetPanicHandler(handler func()) {
	if handler == nil {
		d.panicHandler.Store(nil)
		return
	}
	d.panicHandler.Store(&handler)
}

// SetCapture sets or clears the packet capture sink. Pass nil to disable.
// Uses atomic store so the hot path (Read/Write) is a single pointer load
// with no locking overhead when capture is off.
func (d *FilteredDevice) SetCapture(pc PacketCapture) {
	if pc == nil {
		d.capture.Store(nil)
		return
	}
	d.capture.Store(&pc)
}

// isToSelf reports whether the IP packet is destined to one of the own overlay addresses.
func isToSelf(pkt []byte, self wgaddr.Address) bool {
	switch {
	case header.IPv4(pkt).IsValid(len(pkt)):
		return netip.AddrFrom4(header.IPv4(pkt).DestinationAddress().As4()) == self.IP
	case header.IPv6(pkt).IsValid(len(pkt)):
		return netip.AddrFrom16(header.IPv6(pkt).DestinationAddress().As16()) == self.IPv6
	default:
		return false
	}
}
