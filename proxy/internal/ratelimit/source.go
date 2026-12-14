// Package ratelimit holds the proxy's per-source request and connection limits.
package ratelimit

import "net/netip"

// ipv6SourceBits is the IPv6 prefix length limits are keyed on. A single IPv6
// subscriber is routinely handed a whole /64, so keying on the full address
// would let one client rotate through 2^64 budgets.
const ipv6SourceBits = 64

// ipv6AggregateBits groups /64s that one holder can be assigned together: a
// single /48 holds 65536 of them.
const ipv6AggregateBits = 48

// maxSourcesPerAggregate is how many /64s of one /48 are tracked on their own.
// Further /64s in it share the /48's entry, so one allocation can neither fill
// the source table nor multiply its budgets.
const maxSourcesPerAggregate = 256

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

// ipv6Aggregate returns the /48 an IPv6 /64 source belongs to.
func ipv6Aggregate(prefix netip.Prefix) (netip.Prefix, bool) {
	if !prefix.Addr().Is6() || prefix.Bits() != ipv6SourceBits {
		return netip.Prefix{}, false
	}
	agg, err := prefix.Addr().Prefix(ipv6AggregateBits)
	return agg, err == nil
}
