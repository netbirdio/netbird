//go:build !ios

package internal

import "github.com/netbirdio/netbird/client/internal/pqkem"

// openPQTransport opens the ML-KEM transport on the overlay IP.
func (e *Engine) openPQTransport() (pqkem.Transport, error) {
	return newPQTransport(e.config.WgAddr.IP, e.wgInterface.Name(), e.wgInterface.GetNet())
}
