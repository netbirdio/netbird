//go:build ios

package internal

import (
	"fmt"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal/pqkem"
)

// openPQTransport opens the ML-KEM transport on a private stack wired to the tunnel,
// since iOS does not route the tunnel provider's own sockets into its tunnel.
func (e *Engine) openPQTransport() (pqkem.Transport, error) {
	dev, wgDev := e.wgInterface.GetDevice(), e.wgInterface.GetWGDevice()
	if dev == nil || wgDev == nil {
		return nil, fmt.Errorf("tunnel device not available")
	}
	tr, err := openPQMemTransport(e.config.WgAddr.IP, e.wgInterface.MTU(), wgDev, dev)
	if err != nil {
		return nil, fmt.Errorf("in-memory transport: %w", err)
	}
	log.Infof("pqkem: using the in-memory transport")
	return tr, nil
}
