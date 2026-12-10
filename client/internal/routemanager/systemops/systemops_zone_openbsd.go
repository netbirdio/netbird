package systemops

import "golang.org/x/net/route"

// inet6AddrWithZone embeds the scope KAME-style in bytes 2-3 of a scoped
// address: the OpenBSD routing socket ignores sin6_scope_id and answers
// ENETUNREACH for a link-local gateway without the embedded form.
func inet6AddrWithZone(ip [16]byte, zone int) *route.Inet6Addr {
	linkLocalUnicast := ip[0] == 0xfe && ip[1]&0xc0 == 0x80
	linkLocalMulticast := ip[0] == 0xff && ip[1]&0x0f == 0x02
	// A zone above 16 bits cannot be a real interface index; keep the scope
	// id form so the kernel rejects it instead of embedding a truncated index
	// that routes via the wrong interface.
	if (linkLocalUnicast || linkLocalMulticast) && zone <= 0xffff {
		ip[2] = byte(zone >> 8)
		ip[3] = byte(zone)
		return &route.Inet6Addr{IP: ip}
	}
	return &route.Inet6Addr{IP: ip, ZoneID: zone}
}
