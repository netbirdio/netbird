//go:build ios

package internal

import (
	"fmt"
	"net"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal/pqkem"
)

// openPQTransport opens the ML-KEM transport on a private stack wired to the tunnel,
// since iOS does not route the tunnel provider's own sockets into its tunnel. It falls
// back to the interface-scoped host socket when the private stack cannot be set up.
func (e *Engine) openPQTransport() (pqkem.Transport, error) {
	dev, wgDev := e.wgInterface.GetDevice(), e.wgInterface.GetWGDevice()
	if dev != nil && wgDev != nil {
		tr, err := e.openPQMemTransport(dev, wgDev)
		if err == nil {
			log.Infof("pqkem: using the in-memory transport")
			return tr, nil
		}
		log.Warnf("pqkem: in-memory transport unavailable, using the host socket: %v", err)
	}
	return newPQTransport(e.config.WgAddr.IP, e.wgInterface.Name(), e.wgInterface.GetNet())
}

// openPQMemTransport reserves the transport port on the host first, on any address: the
// overlay IP is not on the tunnel interface yet when the engine starts, so a bind to it
// fails on a fresh connect.
func (e *Engine) openPQMemTransport(dev pqInboundTapper, wgDev pqOutbound) (*pqMemTransport, error) {
	reserved, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: DefaultPort})
	if err != nil {
		reserved, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	}
	if err != nil {
		return nil, fmt.Errorf("reserve host port: %w", err)
	}
	return newPQMemTransport(e.config.WgAddr.IP, e.wgInterface.MTU(), wgDev, dev, reserved)
}
