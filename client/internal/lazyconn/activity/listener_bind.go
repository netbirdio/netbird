package activity

import (
	"fmt"
	"net"
	"net/netip"
	"sync"

	"github.com/netbirdio/netbird/client/iface/device"
	"github.com/netbirdio/netbird/client/internal/lazyconn"
)

type bindProvider interface {
	GetBind() device.EndpointManager
}

const (
	// lazyBindPort is an obscure port used for lazy peer endpoints to avoid confusion with real peers.
	// The actual routing is done via fakeIP in ICEBind, not by this port.
	lazyBindPort = 17473
)

// BindListener uses lazyConn with bind implementations for direct data passing in userspace bind mode.
type BindListener struct {
	wgIface WgInterface
	peerCfg lazyconn.PeerConfig
	done    sync.WaitGroup

	lazyConn *lazyConn
	bind     device.EndpointManager
	fakeIP   netip.Addr
}

// NewBindListener creates a listener that passes data directly through bind using LazyConn.
// It automatically derives a unique fake IP from the peer's NetBird IP in the 127.2.x.x range.
func NewBindListener(wgIface WgInterface, bind device.EndpointManager, cfg lazyconn.PeerConfig) (*BindListener, error) {
	fakeIP, err := deriveFakeIP(wgIface, cfg.AllowedIPs)
	if err != nil {
		return nil, fmt.Errorf("derive fake IP: %w", err)
	}

	d := &BindListener{
		wgIface: wgIface,
		peerCfg: cfg,
		bind:    bind,
		fakeIP:  fakeIP,
	}

	if err := d.setupLazyConn(); err != nil {
		return nil, fmt.Errorf("setup lazy connection: %v", err)
	}

	d.done.Add(1)
	return d, nil
}

// deriveFakeIP creates a deterministic fake IP for bind mode based on peer's NetBird IP.
// Maps peer IP 100.64.x.y to fake IP 127.2.x.y (similar to relay proxy using 127.1.x.y).
// It finds the peer's actual NetBird IP by checking which allowedIP is in the same subnet as our WG interface.
// For IPv6-only peers, the last two bytes of the v6 address are used.
func deriveFakeIP(wgIface WgInterface, allowedIPs []netip.Prefix) (netip.Addr, error) {
	if len(allowedIPs) == 0 {
		return netip.Addr{}, fmt.Errorf("no allowed IPs for peer")
	}

	ourNetwork := wgIface.Address().Network

	// Try v4 first (preferred: deterministic from overlay IP)
	var peerIP netip.Addr
	for _, allowedIP := range allowedIPs {
		ip := allowedIP.Addr()
		if !ip.Is4() {
			continue
		}
		if ourNetwork.Contains(ip) {
			peerIP = ip
			break
		}
	}

	if peerIP.IsValid() {
		octets := peerIP.As4()
		return netip.AddrFrom4([4]byte{127, 2, octets[2], octets[3]}), nil
	}

	// Fallback: use last two bytes of first v6 overlay IP
	addr := wgIface.Address()
	if addr.IPv6Net.IsValid() {
		for _, allowedIP := range allowedIPs {
			ip := allowedIP.Addr()
			if ip.Is6() && addr.IPv6Net.Contains(ip) {
				raw := ip.As16()
				return netip.AddrFrom4([4]byte{127, 2, raw[14], raw[15]}), nil
			}
		}
	}

	return netip.Addr{}, fmt.Errorf("no peer NetBird IP found in allowed IPs")
}

func (d *BindListener) setupLazyConn() error {
	d.lazyConn = newLazyConn()
	d.bind.SetEndpoint(d.fakeIP, d.lazyConn)

	endpoint := &net.UDPAddr{
		IP:   d.fakeIP.AsSlice(),
		Port: lazyBindPort,
	}
	return d.wgIface.UpdatePeer(d.peerCfg.PublicKey, d.peerCfg.AllowedIPs, 0, endpoint, d.peerCfg.IdlePresharedKey())
}

// ReadPackets blocks until activity is detected on the LazyConn or the listener is closed.
func (d *BindListener) ReadPackets() ActivityResult {
	result := ActivityResultTraffic
	select {
	case <-d.lazyConn.ActivityChan():
	case <-d.lazyConn.ctx.Done():
		// Bei gleichzeitigem Schließen zählt bereits gemeldete Aktivität.
		select {
		case <-d.lazyConn.ActivityChan():
		default:
			result = ActivityResultClosed
		}
	}
	if result == ActivityResultTraffic {
		d.peerCfg.Log.Infof("activity detected via LazyConn")
	} else {
		d.peerCfg.Log.Infof("exit from activity listener")
	}

	d.peerCfg.Log.Debugf("removing lazy endpoint for peer %s", d.peerCfg.PublicKey)
	_ = d.lazyConn.Close()
	d.bind.RemoveEndpoint(d.fakeIP)
	d.done.Done()
	return result
}

// CapturedPacket is unused in userspace bind mode: first-packet reinjection is kernel-only.
func (d *BindListener) CapturedPacket() []byte {
	return nil
}

// Close stops the listener and cleans up resources.
func (d *BindListener) Close() {
	d.peerCfg.Log.Infof("closing activity listener (LazyConn)")

	if err := d.lazyConn.Close(); err != nil {
		d.peerCfg.Log.Errorf("failed to close LazyConn: %s", err)
	}

	d.done.Wait()
}
