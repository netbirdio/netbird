//go:build (darwin && !ios) || dragonfly || freebsd || netbsd

package systemops

import "golang.org/x/net/route"

// inet6AddrWithZone carries the scope in sin6_scope_id, which these kernels
// accept on the routing socket.
func inet6AddrWithZone(ip [16]byte, zone int) *route.Inet6Addr {
	return &route.Inet6Addr{IP: ip, ZoneID: zone}
}
