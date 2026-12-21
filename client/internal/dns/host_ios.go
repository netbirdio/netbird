package dns

import (
	"encoding/json"
	"fmt"
	"net/netip"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal/statemanager"
)

type iosHostManager struct {
	dnsManager IosDnsManager
	config     HostDNSConfig
}

func newHostManager(dnsManager IosDnsManager) (*iosHostManager, error) {
	return &iosHostManager{
		dnsManager: dnsManager,
	}, nil
}

func (a iosHostManager) getOriginalNameservers() []netip.Addr {
	// Quad9, Cloudflare and Google. A provider that refuses the client's region
	// is followed by another provider, not by its own v6. Cloudflare v6 is third
	// so one v6 upstream still starts before the race deadline when v4 is silent.
	return []netip.Addr{
		netip.AddrFrom4([4]byte{9, 9, 9, 9}),
		netip.AddrFrom4([4]byte{1, 1, 1, 1}),
		netip.AddrFrom16([16]byte{0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11}),
		netip.AddrFrom4([4]byte{8, 8, 8, 8}),
		netip.AddrFrom16([16]byte{0x26, 0x20, 0x00, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfe}),
		netip.AddrFrom16([16]byte{0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88}),
	}
}

func (a iosHostManager) applyDNSConfig(config HostDNSConfig, _ *statemanager.Manager) error {
	jsonData, err := json.Marshal(config)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	jsonString := string(jsonData)
	log.Debugf("Applying DNS settings: %s", jsonString)
	a.dnsManager.ApplyDns(jsonString)
	return nil
}

func (a iosHostManager) restoreHostDNS() error {
	return nil
}

func (a iosHostManager) supportCustomPort() bool {
	return false
}

func (a iosHostManager) string() string {
	return "none"
}
