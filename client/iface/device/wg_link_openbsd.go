package device

import (
	"fmt"
	"os/exec"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/iface/wgaddr"
)

type wgLink struct {
	name string
}

func newWGLink(name string) *wgLink {
	return &wgLink{name: name}
}

// Type returns the interface type
func (l *wgLink) Type() string {
	return "wireguard"
}

// Close deletes the link interface
func (l *wgLink) Close() error {
	if out, err := exec.Command("ifconfig", l.name, "destroy").CombinedOutput(); err != nil {
		return fmt.Errorf("destroy %s: %s: %w", l.name, out, err)
	}
	return nil
}

// assignAddr configures the overlay addresses and network routes. The tun
// device is point-to-point, so the destination points back at the interface
// address (own-address packets then loop back) and the kernel installs no v4
// prefix route; without the explicit route the overlay is unreachable.
func (l *wgLink) assignAddr(address *wgaddr.Address) error {
	addr := fmt.Sprintf("%s/%d", address.IP, address.Network.Bits())
	log.Infof("assign addr %s to %s interface", addr, l.name)

	if out, err := exec.Command("ifconfig", l.name, "inet", addr, address.IP.String()).CombinedOutput(); err != nil {
		return fmt.Errorf("assign addr: %s: %w", out, err)
	}

	if address.HasIPv6() {
		if out, err := exec.Command("ifconfig", l.name, "inet6", address.IPv6String()).CombinedOutput(); err != nil {
			log.Warnf("failed to assign IPv6 address %s to %s, continuing v4-only: %s: %v", address.IPv6String(), l.name, string(out), err)
			address.ClearIPv6()
		}
	}

	if out, err := exec.Command("ifconfig", l.name, "up").CombinedOutput(); err != nil {
		return fmt.Errorf("up: %s: %w", out, err)
	}

	if err := l.addInterfaceRoute("-inet", address.Network.String(), address.IP.String()); err != nil {
		return err
	}

	if address.HasIPv6() {
		if err := l.addInterfaceRoute("-inet6", address.IPv6Net.String(), address.IPv6.String()); err != nil {
			log.Warnf("failed to add IPv6 network route, continuing v4-only: %v", err)
			address.ClearIPv6()
		}
	}

	return nil
}

// addInterfaceRoute routes network through the interface that owns gateway.
// Address reassignment flushes interface routes, so an existing route is
// normally this interface's own; verify that instead of assuming it, so a
// route owned by another interface surfaces as a conflict. An existing route
// means the same destination and mask: the add fails with EEXIST only on an
// exact match, so only the gateway and interface need checking.
func (l *wgLink) addInterfaceRoute(family, network, gateway string) error {
	out, err := exec.Command("route", "-n", "add", family, network, "-iface", gateway).CombinedOutput()
	if err == nil {
		return nil
	}
	if !strings.Contains(string(out), "File exists") {
		return fmt.Errorf("add route %s via %s: %s: %w", network, gateway, out, err)
	}

	get, err := exec.Command("route", "-n", "get", family, network).CombinedOutput()
	if err != nil {
		return fmt.Errorf("inspect existing route %s: %s: %w", network, get, err)
	}
	gotGateway, gotInterface := parseRouteGet(get)
	if gotGateway != gateway || gotInterface != l.name {
		return fmt.Errorf("route %s exists via %q on %q, expected %q on %q", network, gotGateway, gotInterface, gateway, l.name)
	}
	return nil
}

// parseRouteGet extracts the gateway and interface fields from route(8) get
// output. An interface route prints no "gateway" line, only "if address", so
// that fills in when the gateway is absent.
func parseRouteGet(out []byte) (gateway, iface string) {
	var ifAddress string
	for _, line := range strings.Split(string(out), "\n") {
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		switch strings.TrimSpace(key) {
		case "gateway":
			gateway = strings.TrimSpace(value)
		case "if address":
			ifAddress = strings.TrimSpace(value)
		case "interface":
			iface = strings.TrimSpace(value)
		}
	}
	if gateway == "" {
		gateway = ifAddress
	}
	return gateway, iface
}
