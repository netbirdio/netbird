package systemops

import (
	"fmt"
	"net"
	"net/netip"

	"golang.org/x/net/route"
)

// interfaceGateway returns the gateway sockaddr for a route bound to intf.
// The OpenBSD kernel rejects AF_LINK gateways for ordinary routes with
// EINVAL, so the gateway is the interface's own address of the route's
// family, matching route(8)'s -iface behavior.
func interfaceGateway(intf *net.Interface, want6 bool) (route.Addr, error) {
	addrs, err := intf.Addrs()
	if err != nil {
		return nil, fmt.Errorf("interface addrs: %w", err)
	}

	var linkLocal netip.Addr
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if ip.Is6() != want6 {
			continue
		}
		if want6 && ip.IsLinkLocalUnicast() {
			if !linkLocal.IsValid() {
				linkLocal = ip.WithZone(intf.Name)
			}
			continue
		}
		if !ip.IsGlobalUnicast() {
			continue
		}
		return addrToRouteAddr(ip)
	}

	// The v6 split-default blackhole is installed even on v4-only overlays,
	// where the interface's only v6 is its link-local address; the kernel
	// accepts it as gateway when the zone is given.
	if linkLocal.IsValid() {
		return addrToRouteAddr(linkLocal)
	}

	family := "IPv4"
	if want6 {
		family = "IPv6"
	}
	return nil, fmt.Errorf("no usable %s address on %s", family, intf.Name)
}
