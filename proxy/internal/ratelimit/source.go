// Package ratelimit holds the proxy's per-source request and connection limits.
package ratelimit

import "net/netip"

// ipv6SourceBits is the IPv6 prefix length limits are keyed on. A single IPv6
// subscriber is routinely handed a whole /64, so keying on the full address
// would let one client rotate through 2^64 budgets.
const ipv6SourceBits = 64

// SourcePrefix returns the prefix a client address is limited under: the
// address itself for IPv4 and its /64 for IPv6. A v4-mapped IPv6 address is
// treated as IPv4. An invalid address yields an invalid prefix.
func SourcePrefix(addr netip.Addr) netip.Prefix {
	if !addr.IsValid() {
		return netip.Prefix{}
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return netip.PrefixFrom(addr, addr.BitLen())
	}
	prefix, err := addr.WithZone("").Prefix(ipv6SourceBits)
	if err != nil {
		return netip.Prefix{}
	}
	return prefix
}
