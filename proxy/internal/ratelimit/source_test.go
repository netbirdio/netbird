package ratelimit

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSourcePrefix(t *testing.T) {
	tests := []struct {
		name string
		addr netip.Addr
		want netip.Prefix
	}{
		{name: "ipv4 keeps the full address", addr: netip.MustParseAddr("192.0.2.10"), want: netip.MustParsePrefix("192.0.2.10/32")},
		{name: "v4-mapped ipv6 is treated as ipv4", addr: netip.MustParseAddr("::ffff:192.0.2.10"), want: netip.MustParsePrefix("192.0.2.10/32")},
		{name: "ipv6 is grouped by /64", addr: netip.MustParseAddr("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), want: netip.MustParsePrefix("2001:db8:1:2::/64")},
		{name: "ipv6 zone is dropped", addr: netip.MustParseAddr("fe80::1%eth0"), want: netip.MustParsePrefix("fe80::/64")},
		{name: "invalid address", addr: netip.Addr{}, want: netip.Prefix{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, SourcePrefix(tt.addr), "source prefix for %s", tt.addr)
		})
	}
}
