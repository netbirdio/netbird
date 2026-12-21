//go:build privileged

package nftables

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	firewall "github.com/netbirdio/netbird/client/firewall/manager"
)

// A DNS route's set carries every domain in its comment. The kernel rejects a
// set whose user data is too long, which would take the route's rules, drop
// rules included, with it. A route may list up to 32 domains.
func TestNftablesCreateIpSetLongDomainList(t *testing.T) {
	if check() != NFTABLES {
		t.Skip("nftables not supported on this system")
	}

	for _, v6 := range []bool{false, true} {
		for _, count := range []int{8, 9, 32} {
			t.Run(fmt.Sprintf("v6=%t/%d domains", v6, count), func(t *testing.T) {
				r := newBatchTestFamily(t, v6)

				set := firewall.NewDomainSet(numberedDomains("app%02d.internal.example.com", count))

				_, err := r.createIpSet(set.HashedName(), setInput{set: set})
				require.NoError(t, err, "set must be queued")
				require.NoError(t, r.conn.Flush(), "kernel must accept the set")

				_, err = r.conn.GetSetByName(r.workTable, set.HashedName())
				require.NoError(t, err, "set must exist in the kernel")
			})
		}
	}
}
