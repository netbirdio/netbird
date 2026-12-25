//go:build privileged

package nftables

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os/exec"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	fw "github.com/netbirdio/netbird/client/firewall/manager"
	"github.com/netbirdio/netbird/client/iface"
	"github.com/netbirdio/netbird/client/iface/wgaddr"
	nbnet "github.com/netbirdio/netbird/client/net"
)

var ifaceMock = &iFaceMock{
	NameFunc: func() string {
		return "wg-test"
	},
	AddressFunc: func() wgaddr.Address {
		return wgaddr.Address{
			IP:      netip.MustParseAddr("100.96.0.1"),
			Network: netip.MustParsePrefix("100.96.0.0/16"),
		}
	},
}

// iFaceMapper defines subset methods of interface required for manager
type iFaceMock struct {
	NameFunc    func() string
	AddressFunc func() wgaddr.Address
}

func (i *iFaceMock) Name() string {
	if i.NameFunc != nil {
		return i.NameFunc()
	}
	panic("NameFunc is not set")
}

func (i *iFaceMock) Address() wgaddr.Address {
	if i.AddressFunc != nil {
		return i.AddressFunc()
	}
	panic("AddressFunc is not set")
}

func TestNftablesManager(t *testing.T) {

	// just check on the local interface
	manager, err := Create(ifaceMock, iface.DefaultMTU)
	require.NoError(t, err)
	require.NoError(t, manager.Init(nil))
	time.Sleep(time.Second * 3)

	defer func() {
		err = manager.Close(nil)
		require.NoError(t, err, "failed to reset")
		time.Sleep(time.Second)
	}()

	ip := netip.MustParseAddr("100.96.0.1").Unmap()

	testClient := &nftables.Conn{}

	rule, err := manager.AddFilterRule(nil, pfx(ip.AsSlice()), fw.Network{}, fw.ProtocolTCP, nil, &fw.Port{Values: []uint16{53}}, fw.ActionDrop)
	require.NoError(t, err, "failed to add rule")

	err = manager.Flush()
	require.NoError(t, err, "failed to flush")

	rules, err := testClient.GetRules(manager.family4.workTable, manager.family4.chainInputRules)
	require.NoError(t, err, "failed to get rules")

	require.Len(t, rules, 2, "expected 2 rules")

	expectedExprs1 := []expr.Any{
		&expr.Ct{
			Key:      expr.CtKeySTATE,
			Register: 1,
		},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            4,
			Mask:           binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED),
			Xor:            binaryutil.NativeEndian.PutUint32(0),
		},
		&expr.Cmp{
			Op:       expr.CmpOpNeq,
			Register: 1,
			Data:     []byte{0, 0, 0, 0},
		},
		&expr.Counter{},
		&expr.Verdict{
			Kind: expr.VerdictAccept,
		},
	}
	// Since DROP rules are inserted at position 0, the DROP rule comes first
	expectedDropExprs := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{
			Register: 1,
			Op:       expr.CmpOpEq,
			Data:     []byte{unix.IPPROTO_TCP},
		},
		&expr.Payload{
			DestRegister: 1,
			Base:         expr.PayloadBaseNetworkHeader,
			Offset:       12,
			Len:          4,
		},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     ip.AsSlice(),
		},
		&expr.Payload{
			DestRegister: 1,
			Base:         expr.PayloadBaseTransportHeader,
			Offset:       2,
			Len:          2,
		},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     []byte{0, 53},
		},
		&expr.Verdict{Kind: expr.VerdictDrop},
	}

	// Compare DROP rule at position 0 (inserted first due to InsertRule)
	compareExprsIgnoringCounters(t, rules[0].Exprs, expectedDropExprs)

	// Compare connection tracking rule at position 1 (pushed down by DROP rule insertion)
	compareExprsIgnoringCounters(t, rules[1].Exprs, expectedExprs1)

	require.NoError(t, manager.DeleteFilterRule(rule), "failed to delete rule")

	err = manager.Flush()
	require.NoError(t, err, "failed to flush")

	rules, err = testClient.GetRules(manager.family4.workTable, manager.family4.chainInputRules)
	require.NoError(t, err, "failed to get rules")
	// established rule remains
	require.Len(t, rules, 1, "expected 1 rules after deletion")

	err = manager.Close(nil)
	require.NoError(t, err, "failed to reset")
}

func TestNftablesManagerRuleOrder(t *testing.T) {
	// This test verifies rule insertion order in nftables peer ACLs
	// We add accept rule first, then deny rule to test ordering behavior
	manager, err := Create(ifaceMock, iface.DefaultMTU)
	require.NoError(t, err)
	require.NoError(t, manager.Init(nil))

	defer func() {
		err = manager.Close(nil)
		require.NoError(t, err)
	}()

	ip := netip.MustParseAddr("100.96.0.2").Unmap()
	testClient := &nftables.Conn{}

	// Add accept rule first
	_, err = manager.AddFilterRule(nil, pfx(ip.AsSlice()), fw.Network{}, fw.ProtocolTCP, nil, &fw.Port{Values: []uint16{80}}, fw.ActionAccept)
	require.NoError(t, err, "failed to add accept rule")

	// Add deny rule second for the same traffic
	_, err = manager.AddFilterRule(nil, pfx(ip.AsSlice()), fw.Network{}, fw.ProtocolTCP, nil, &fw.Port{Values: []uint16{80}}, fw.ActionDrop)
	require.NoError(t, err, "failed to add deny rule")

	err = manager.Flush()
	require.NoError(t, err, "failed to flush")

	rules, err := testClient.GetRules(manager.family4.workTable, manager.family4.chainInputRules)
	require.NoError(t, err, "failed to get rules")

	t.Logf("Found %d rules in nftables chain", len(rules))

	// Single-source rules emit a direct payload+cmp on the source IP
	// (no set lookup). Match by source-IP + port + verdict instead of
	// the legacy per-(action,port) set names ("deny-http"/"accept-http")
	// that this test predates.
	wantSrc := ip.AsSlice()
	var acceptRuleIndex, denyRuleIndex = -1, -1
	for i, rule := range rules {
		var hasSrc, hasPort80 bool
		var action string
		for _, e := range rule.Exprs {
			if cmp, ok := e.(*expr.Cmp); ok && cmp.Op == expr.CmpOpEq {
				if bytes.Equal(cmp.Data, wantSrc) {
					hasSrc = true
				}
				if len(cmp.Data) == 2 && binary.BigEndian.Uint16(cmp.Data) == 80 {
					hasPort80 = true
				}
			}
			if verdict, ok := e.(*expr.Verdict); ok {
				switch verdict.Kind {
				case expr.VerdictAccept:
					action = "ACCEPT"
				case expr.VerdictDrop:
					action = "DROP"
				}
			}
		}

		if !hasSrc || !hasPort80 {
			continue
		}
		switch action {
		case "ACCEPT":
			t.Logf("Rule [%d]: src=%s port=80 ACCEPT", i, ip)
			acceptRuleIndex = i
		case "DROP":
			t.Logf("Rule [%d]: src=%s port=80 DROP", i, ip)
			denyRuleIndex = i
		}
	}

	require.NotEqual(t, -1, acceptRuleIndex, "accept rule should exist in nftables")
	require.NotEqual(t, -1, denyRuleIndex, "deny rule should exist in nftables")
	require.Less(t, denyRuleIndex, acceptRuleIndex,
		"deny rule should come before accept rule in nftables chain (deny at index %d, accept at index %d)",
		denyRuleIndex, acceptRuleIndex)
}

// TestNftablesManagerDenyRedirectMark verifies the prerouting counterparts
// of peer ACL rules. The forward filter accepts any packet carrying the
// redirect mark without consulting the input chain, so traffic that DNAT
// diverts from input to forward (e.g. a published container port) is
// governed by these counterparts alone: a deny must drop new traffic
// before DNAT rather than leave it to the forward filter, where a route
// ACL could accept it, and it must precede the counterpart of an
// overlapping accept.
func TestNftablesManagerDenyRedirectMark(t *testing.T) {
	manager, err := Create(ifaceMock, iface.DefaultMTU)
	require.NoError(t, err)
	require.NoError(t, manager.Init(nil))

	defer func() {
		err = manager.Close(nil)
		require.NoError(t, err)
	}()

	ip := netip.MustParseAddr("100.96.0.2").Unmap()
	testClient := &nftables.Conn{}

	// Accept everything from the peer first, then deny tcp/80 from it.
	_, err = manager.AddFilterRule(nil, pfx(ip.AsSlice()), fw.Network{}, fw.ProtocolALL, nil, nil, fw.ActionAccept)
	require.NoError(t, err, "failed to add accept rule")

	_, err = manager.AddFilterRule(nil, pfx(ip.AsSlice()), fw.Network{}, fw.ProtocolTCP, nil, &fw.Port{Values: []uint16{80}}, fw.ActionDrop)
	require.NoError(t, err, "failed to add deny rule")

	err = manager.Flush()
	require.NoError(t, err, "failed to flush")

	rules, err := testClient.GetRules(manager.family4.workTable, manager.family4.chainPrerouting)
	require.NoError(t, err, "failed to get prerouting rules")

	wantSrc := ip.AsSlice()
	redirectMark := binaryutil.NativeEndian.PutUint32(nbnet.PreroutingFwmarkRedirected)
	var acceptRuleIndex, denyRuleIndex = -1, -1
	for i, rule := range rules {
		var hasSrc, hasPort80, setsMark bool
		for _, e := range rule.Exprs {
			switch e := e.(type) {
			case *expr.Cmp:
				if e.Op == expr.CmpOpEq && bytes.Equal(e.Data, wantSrc) {
					hasSrc = true
				}
				if len(e.Data) == 2 && binary.BigEndian.Uint16(e.Data) == 80 {
					hasPort80 = true
				}
			case *expr.Immediate:
				if bytes.Equal(e.Data, redirectMark) {
					setsMark = true
				}
			}
		}

		if !hasSrc {
			continue
		}
		if hasPort80 {
			t.Logf("Rule [%d]: src=%s port=80 mark=%v", i, ip, setsMark)
			denyRuleIndex = i
			require.False(t, setsMark, "deny counterpart must not set the redirect mark")
			requireDropUnlessEstablished(t, rule.Exprs)
		} else {
			t.Logf("Rule [%d]: src=%s mark=%v", i, ip, setsMark)
			acceptRuleIndex = i
			require.True(t, setsMark, "accept counterpart must set the redirect mark")
		}
	}

	require.NotEqual(t, -1, acceptRuleIndex, "accept counterpart should exist in the prerouting chain")
	require.NotEqual(t, -1, denyRuleIndex, "deny counterpart should exist in the prerouting chain")
	require.Less(t, denyRuleIndex, acceptRuleIndex,
		"deny counterpart should come before accept counterpart in the prerouting chain (deny at index %d, accept at index %d)",
		denyRuleIndex, acceptRuleIndex)
}

// requireDropUnlessEstablished asserts the rule ends with the conntrack
// state exemption followed by the drop: the state match skips established
// and related packets, and the drop is the last expression so it only
// fires after every other match.
func requireDropUnlessEstablished(t *testing.T, exprs []expr.Any) {
	t.Helper()

	require.GreaterOrEqual(t, len(exprs), 4, "deny counterpart is too short")
	tail := exprs[len(exprs)-4:]

	ct, ok := tail[0].(*expr.Ct)
	require.True(t, ok, "deny counterpart must read the conntrack state before the verdict")
	require.Equal(t, expr.CtKeySTATE, ct.Key, "deny counterpart must read the conntrack state")

	bitwise, ok := tail[1].(*expr.Bitwise)
	require.True(t, ok, "deny counterpart must mask the conntrack state")
	require.Equal(t,
		binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED|expr.CtStateBitRELATED),
		bitwise.Mask, "deny counterpart must mask established and related")

	cmp, ok := tail[2].(*expr.Cmp)
	require.True(t, ok, "deny counterpart must compare the masked state")
	require.Equal(t, expr.CmpOpEq, cmp.Op, "deny counterpart must continue only when neither bit is set")
	require.Equal(t, []byte{0, 0, 0, 0}, cmp.Data, "deny counterpart must compare against no state bits")

	verdict, ok := tail[3].(*expr.Verdict)
	require.True(t, ok, "deny counterpart must end in a verdict")
	require.Equal(t, expr.VerdictDrop, verdict.Kind, "deny counterpart must drop after its matches, before DNAT")
}

// TestNftablesManagerHairpinDropBeforeRouteACLs checks the hairpin drop sits
// in the route ACL chain after the established accept, so established traffic
// skips it, and ahead of the route accept rules, so they can't let a hairpin
// flow through.
func TestNftablesManagerHairpinDropBeforeRouteACLs(t *testing.T) {
	manager, err := Create(ifaceMock, iface.DefaultMTU)
	require.NoError(t, err)
	require.NoError(t, manager.Init(nil))

	defer func() {
		err = manager.Close(nil)
		require.NoError(t, err)
	}()

	// An exit-node style route rule: accept any source to any destination.
	any4 := netip.MustParsePrefix("0.0.0.0/0")
	_, err = manager.AddFilterRule(nil, []netip.Prefix{any4}, fw.Network{Prefix: any4}, fw.ProtocolALL, nil, nil, fw.ActionAccept)
	require.NoError(t, err, "failed to add route accept rule")
	require.NoError(t, manager.Flush(), "failed to flush")

	testClient := &nftables.Conn{}
	rules, err := testClient.GetRules(manager.family4.workTable, manager.family4.chains[chainNameRoutingFw])
	require.NoError(t, err, "failed to get rules")

	var establishedIndex, hairpinIndex = -1, -1
	for i, rule := range rules {
		var iif, oif, ctState bool
		var lastKey expr.MetaKey
		for _, e := range rule.Exprs {
			switch e := e.(type) {
			case *expr.Meta:
				lastKey = e.Key
			case *expr.Cmp:
				// Only count an interface match against the wg interface itself.
				if e.Op == expr.CmpOpEq && bytes.Equal(e.Data, ifname(ifaceMock.Name())) {
					iif = iif || lastKey == expr.MetaKeyIIFNAME
					oif = oif || lastKey == expr.MetaKeyOIFNAME
				}
			case *expr.Ct:
				ctState = ctState || e.Key == expr.CtKeySTATE
			case *expr.Verdict:
				if e.Kind == expr.VerdictDrop && iif && oif {
					hairpinIndex = i
				}
				if e.Kind == expr.VerdictAccept && ctState {
					establishedIndex = i
				}
			}
		}
	}

	require.NotEqual(t, -1, establishedIndex, "established accept should exist in the route chain")
	require.NotEqual(t, -1, hairpinIndex, "hairpin drop rule should exist in the route chain")
	require.Less(t, establishedIndex, hairpinIndex, "hairpin drop should come after the established accept")
	require.Less(t, hairpinIndex, len(rules)-1, "hairpin drop should come before the route accept rule")
}

func TestNFtablesCreatePerformance(t *testing.T) {
	mock := &iFaceMock{
		NameFunc: func() string {
			return "wg-test"
		},
		AddressFunc: func() wgaddr.Address {
			return wgaddr.Address{
				IP:      netip.MustParseAddr("100.96.0.1"),
				Network: netip.MustParsePrefix("100.96.0.0/16"),
			}
		},
	}

	for _, testMax := range []int{10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 200, 300, 400, 500, 600, 700, 800, 900, 1000} {
		t.Run(fmt.Sprintf("Testing %d rules", testMax), func(t *testing.T) {
			// just check on the local interface
			manager, err := Create(mock, iface.DefaultMTU)
			require.NoError(t, err)
			require.NoError(t, manager.Init(nil))
			time.Sleep(time.Second * 3)

			defer func() {
				if err := manager.Close(nil); err != nil {
					t.Errorf("clear the manager state: %v", err)
				}
				time.Sleep(time.Second)
			}()

			ip := netip.MustParseAddr("10.20.0.100")
			start := time.Now()
			for i := 0; i < testMax; i++ {
				port := &fw.Port{Values: []uint16{uint16(1000 + i)}}
				_, err = manager.AddFilterRule(nil, pfx(ip.AsSlice()), fw.Network{}, "tcp", nil, port, fw.ActionAccept)
				require.NoError(t, err, "failed to add rule")

				if i%100 == 0 {
					err = manager.Flush()
					require.NoError(t, err, "failed to flush")
				}
			}

			t.Logf("execution avg per rule: %s", time.Since(start)/time.Duration(testMax))
		})
	}
}

func runIptablesSave(t *testing.T) (string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("iptables-save")
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	require.NoError(t, err, "iptables-save failed to run")

	return stdout.String(), stderr.String()
}

func verifyIptablesOutput(t *testing.T, stdout, stderr string) {
	t.Helper()
	// Check for any incompatibility warnings
	require.NotContains(t,
		stderr,
		"incompatible",
		"iptables-save produced compatibility warning. Full stderr: %s",
		stderr,
	)

	// Verify standard tables are present
	expectedTables := []string{
		"*filter",
		"*nat",
		"*mangle",
	}

	for _, table := range expectedTables {
		require.Contains(t,
			stdout,
			table,
			"iptables-save output missing expected table: %s\nFull stdout: %s",
			table,
			stdout,
		)
	}
}

func TestNftablesManagerCompatibilityWithIptables(t *testing.T) {
	if check() != NFTABLES {
		t.Skip("nftables not supported on this system")
	}

	if _, err := exec.LookPath("iptables-save"); err != nil {
		t.Skipf("iptables-save not available on this system: %v", err)
	}

	// First ensure iptables-nft tables exist by running iptables-save
	stdout, stderr := runIptablesSave(t)
	verifyIptablesOutput(t, stdout, stderr)

	manager, err := Create(ifaceMock, iface.DefaultMTU)
	require.NoError(t, err, "failed to create manager")
	require.NoError(t, manager.Init(nil))

	t.Cleanup(func() {
		err := manager.Close(nil)
		require.NoError(t, err, "failed to reset manager state")

		// Verify iptables output after reset
		stdout, stderr := runIptablesSave(t)
		verifyIptablesOutput(t, stdout, stderr)
	})

	ip := netip.MustParseAddr("100.96.0.1")
	_, err = manager.AddFilterRule(nil, pfx(ip.AsSlice()), fw.Network{}, fw.ProtocolTCP, nil, &fw.Port{Values: []uint16{80}}, fw.ActionAccept)
	require.NoError(t, err, "failed to add peer filtering rule")

	_, err = manager.AddFilterRule(
		nil,
		[]netip.Prefix{netip.MustParsePrefix("192.168.2.0/24")},
		fw.Network{Prefix: netip.MustParsePrefix("10.1.0.0/24")},
		fw.ProtocolTCP,
		nil,
		&fw.Port{Values: []uint16{443}},
		fw.ActionAccept,
	)
	require.NoError(t, err, "failed to add route filtering rule")

	pair := fw.RouterPair{
		Source:      fw.Network{Prefix: netip.MustParsePrefix("192.168.1.0/24")},
		Destination: fw.Network{Prefix: netip.MustParsePrefix("10.0.0.0/24")},
		Masquerade:  true,
	}
	err = manager.AddNatRule(pair)
	require.NoError(t, err, "failed to add NAT rule")

	stdout, stderr = runIptablesSave(t)
	verifyIptablesOutput(t, stdout, stderr)
}

func TestNftablesManagerIPv6CompatibilityWithIp6tables(t *testing.T) {
	if check() != NFTABLES {
		t.Skip("nftables not supported on this system")
	}

	for _, bin := range []string{"ip6tables", "ip6tables-save", "iptables-save"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not available on this system: %v", bin, err)
		}
	}

	// Seed ip6 tables in the nft backend. Docker may not create them.
	seedIp6tables(t)

	ifaceMockV6 := &iFaceMock{
		NameFunc: func() string { return "wt-test" },
		AddressFunc: func() wgaddr.Address {
			return wgaddr.Address{
				IP:      netip.MustParseAddr("100.96.0.1"),
				Network: netip.MustParsePrefix("100.96.0.0/16"),
				IPv6:    netip.MustParseAddr("fd00::1"),
				IPv6Net: netip.MustParsePrefix("fd00::/64"),
			}
		},
	}

	manager, err := Create(ifaceMockV6, iface.DefaultMTU)
	require.NoError(t, err, "create manager")
	require.NoError(t, manager.Init(nil))

	t.Cleanup(func() {
		require.NoError(t, manager.Close(nil), "close manager")

		stdout, stderr := runIp6tablesSave(t)
		verifyIp6tablesOutput(t, stdout, stderr)
	})

	ip := netip.MustParseAddr("fd00::2")
	_, err = manager.AddFilterRule(nil, pfx(ip.AsSlice()), fw.Network{}, fw.ProtocolTCP, nil, &fw.Port{Values: []uint16{80}}, fw.ActionAccept)
	require.NoError(t, err, "add v6 peer filtering rule")

	_, err = manager.AddFilterRule(
		nil,
		[]netip.Prefix{netip.MustParsePrefix("fd00:1::/64")},
		fw.Network{Prefix: netip.MustParsePrefix("2001:db8::/48")},
		fw.ProtocolTCP,
		nil,
		&fw.Port{Values: []uint16{443}},
		fw.ActionAccept,
	)
	require.NoError(t, err, "add v6 route filtering rule")

	err = manager.AddNatRule(fw.RouterPair{
		Source:      fw.Network{Prefix: netip.MustParsePrefix("fd00::/64")},
		Destination: fw.Network{Prefix: netip.MustParsePrefix("2001:db8::/48")},
		Masquerade:  true,
	})
	require.NoError(t, err, "add v6 NAT rule")

	stdout, stderr := runIptablesSave(t)
	verifyIptablesOutput(t, stdout, stderr)

	stdout, stderr = runIp6tablesSave(t)
	verifyIp6tablesOutput(t, stdout, stderr)
}

func seedIp6tables(t *testing.T) {
	t.Helper()
	for _, tc := range []struct{ table, chain string }{
		{"filter", "FORWARD"},
		{"nat", "POSTROUTING"},
		{"mangle", "FORWARD"},
	} {
		add := exec.Command("ip6tables", "-t", tc.table, "-A", tc.chain, "-j", "ACCEPT")
		require.NoError(t, add.Run(), "seed ip6tables -t %s", tc.table)
		del := exec.Command("ip6tables", "-t", tc.table, "-D", tc.chain, "-j", "ACCEPT")
		require.NoError(t, del.Run(), "unseed ip6tables -t %s", tc.table)
	}
}

func runIp6tablesSave(t *testing.T) (string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("ip6tables-save")
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	require.NoError(t, cmd.Run(), "ip6tables-save failed")
	return stdout.String(), stderr.String()
}

func verifyIp6tablesOutput(t *testing.T, stdout, stderr string) {
	t.Helper()
	for _, msg := range []string{
		"Table `nat' is incompatible",
		"Table `mangle' is incompatible",
		"Table `filter' is incompatible",
	} {
		require.NotContains(t, stdout, msg,
			"ip6tables-save stdout reports incompatibility: %s", stdout)
		require.NotContains(t, stderr, msg,
			"ip6tables-save stderr reports incompatibility: %s", stderr)
	}
}

func TestNftablesManagerCompatibilityWithIptablesFor6kPrefixes(t *testing.T) {
	if check() != NFTABLES {
		t.Skip("nftables not supported on this system")
	}

	if _, err := exec.LookPath("iptables-save"); err != nil {
		t.Skipf("iptables-save not available on this system: %v", err)
	}

	// First ensure iptables-nft tables exist by running iptables-save
	stdout, stderr := runIptablesSave(t)
	verifyIptablesOutput(t, stdout, stderr)

	manager, err := Create(ifaceMock, iface.DefaultMTU)
	require.NoError(t, err, "failed to create manager")
	require.NoError(t, manager.Init(nil))

	t.Cleanup(func() {
		err := manager.Close(nil)
		require.NoError(t, err, "failed to reset manager state")

		// Verify iptables output after reset
		stdout, stderr := runIptablesSave(t)
		verifyIptablesOutput(t, stdout, stderr)
	})

	const octet2Count = 25
	const octet3Count = 255
	prefixes := make([]netip.Prefix, 0, (octet2Count-1)*(octet3Count-1))
	for i := 1; i < octet2Count; i++ {
		for j := 1; j < octet3Count; j++ {
			addr := netip.AddrFrom4([4]byte{192, byte(j), byte(i), 0})
			prefixes = append(prefixes, netip.PrefixFrom(addr, 24))
		}
	}
	_, err = manager.AddFilterRule(
		nil,
		prefixes,
		fw.Network{Prefix: netip.MustParsePrefix("10.2.0.0/24")},
		fw.ProtocolTCP,
		nil,
		&fw.Port{Values: []uint16{443}},
		fw.ActionAccept,
	)
	require.NoError(t, err, "failed to add route filtering rule")

	stdout, stderr = runIptablesSave(t)
	verifyIptablesOutput(t, stdout, stderr)
}

func TestNftablesManagerCompatibilityWithIptablesForWildcardSource(t *testing.T) {
	if check() != NFTABLES {
		t.Skip("nftables not supported on this system")
	}

	if _, err := exec.LookPath("iptables-save"); err != nil {
		t.Skipf("iptables-save not available on this system: %v", err)
	}

	// First ensure iptables-nft tables exist by running iptables-save
	stdout, stderr := runIptablesSave(t)
	verifyIptablesOutput(t, stdout, stderr)

	manager, err := Create(ifaceMock, iface.DefaultMTU)
	require.NoError(t, err, "failed to create manager")
	require.NoError(t, manager.Init(nil))

	t.Cleanup(func() {
		err := manager.Close(nil)
		require.NoError(t, err, "failed to reset manager state")

		// Verify iptables output after reset
		stdout, stderr := runIptablesSave(t)
		verifyIptablesOutput(t, stdout, stderr)
	})

	_, err = manager.AddFilterRule(
		nil,
		[]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		fw.Network{Prefix: netip.MustParsePrefix("10.2.0.0/24")},
		fw.ProtocolTCP,
		nil,
		&fw.Port{Values: []uint16{443}},
		fw.ActionAccept,
	)
	require.NoError(t, err, "failed to add route filtering rule")

	stdout, stderr = runIptablesSave(t)
	verifyIptablesOutput(t, stdout, stderr)
}

func TestNftablesManagerMultiPortFilter(t *testing.T) {
	if check() != NFTABLES {
		t.Skip("nftables not supported on this system")
	}

	manager, err := Create(ifaceMock, iface.DefaultMTU)
	require.NoError(t, err)
	require.NoError(t, manager.Init(nil))

	t.Cleanup(func() {
		require.NoError(t, manager.Close(nil), "failed to reset manager state")
	})

	ip := netip.MustParseAddr("100.96.0.1")

	rule, err := manager.AddFilterRule(nil, pfx(ip.AsSlice()), fw.Network{}, fw.ProtocolTCP, nil, &fw.Port{Values: []uint16{80, 443}}, fw.ActionAccept)
	require.NoError(t, err, "failed to add multi-port rule")

	testClient := &nftables.Conn{}
	rules, err := testClient.GetRules(manager.family4.workTable, manager.family4.chainInputRules)
	require.NoError(t, err, "failed to get rules")

	var lookup *expr.Lookup
	for _, kernelRule := range rules {
		if string(kernelRule.UserData) != string(rule.ID()) {
			continue
		}
		for _, e := range kernelRule.Exprs {
			if l, ok := e.(*expr.Lookup); ok {
				lookup = l
			}
		}
	}
	require.NotNil(t, lookup, "multi-port rule must match ports via a set lookup")

	sets, err := testClient.GetSets(manager.family4.workTable)
	require.NoError(t, err, "failed to get sets")

	var portSet *nftables.Set
	for _, s := range sets {
		if s.Name == lookup.SetName {
			portSet = s
		}
	}
	require.NotNil(t, portSet, "anonymous port set not found in kernel")

	portSet.Table = manager.family4.workTable
	elements, err := testClient.GetSetElements(portSet)
	require.NoError(t, err, "failed to get set elements")

	ports := make(map[uint16]bool)
	for _, e := range elements {
		require.Len(t, e.Key, 2, "port set element key should be 2 bytes")
		ports[binary.BigEndian.Uint16(e.Key)] = true
	}
	require.True(t, ports[80], "port set should contain port 80")
	require.True(t, ports[443], "port set should contain port 443")

	require.NoError(t, manager.DeleteFilterRule(rule), "failed to delete rule")

	rules, err = testClient.GetRules(manager.family4.workTable, manager.family4.chainInputRules)
	require.NoError(t, err, "failed to get rules after delete")
	for _, kernelRule := range rules {
		require.NotEqual(t, string(rule.ID()), string(kernelRule.UserData), "rule should be removed from kernel")
	}
}

// TestNftablesPeerFilterNamedSourceSet installs a peer ACL with multiple
// sources, which is backed by a named interval set. The input-chain rule
// must land even if the paired prerouting mangle flush fails.
func TestNftablesPeerFilterNamedSourceSet(t *testing.T) {
	if check() != NFTABLES {
		t.Skip("nftables not supported on this system")
	}

	manager, err := Create(ifaceMock, iface.DefaultMTU)
	require.NoError(t, err)
	require.NoError(t, manager.Init(nil))

	t.Cleanup(func() {
		require.NoError(t, manager.Close(nil), "failed to reset manager state")
	})

	sources := []netip.Prefix{
		netip.MustParsePrefix("100.96.0.10/32"),
		netip.MustParsePrefix("100.96.0.11/32"),
	}
	rule, err := manager.AddFilterRule(nil, sources, fw.Network{}, fw.ProtocolALL, nil, nil, fw.ActionAccept)
	require.NoError(t, err, "add multi-source peer ACL")

	testClient := &nftables.Conn{}
	inputRules, err := testClient.GetRules(manager.family4.workTable, manager.family4.chainInputRules)
	require.NoError(t, err, "get input rules")

	var inputRule *nftables.Rule
	for _, kernelRule := range inputRules {
		if string(kernelRule.UserData) == string(rule.ID()) {
			inputRule = kernelRule
			break
		}
	}
	require.NotNil(t, inputRule, "peer ACL must be present in the input chain")

	var lookup *expr.Lookup
	for _, e := range inputRule.Exprs {
		if l, ok := e.(*expr.Lookup); ok {
			lookup = l
			break
		}
	}
	require.NotNil(t, lookup, "multi-source peer ACL must match via a named set")
	require.NotEmpty(t, lookup.SetName, "lookup must name the source set")

	sets, err := testClient.GetSets(manager.family4.workTable)
	require.NoError(t, err, "get sets")
	var sourceSet *nftables.Set
	for _, s := range sets {
		if s.Name == lookup.SetName {
			sourceSet = s
			break
		}
	}
	require.NotNil(t, sourceSet, "named source set %s must exist", lookup.SetName)

	prerouting := manager.family4.chainPrerouting
	require.NotNil(t, prerouting, "prerouting chain must exist")
	mangleRules, err := testClient.GetRules(manager.family4.workTable, prerouting)
	require.NoError(t, err, "get mangle rules")
	foundMangle := false
	for _, kernelRule := range mangleRules {
		if string(kernelRule.UserData) == string(rule.ID()) {
			foundMangle = true
			break
		}
	}
	if !foundMangle {
		t.Log("paired mangle rule missing; input ACL must still be present")
	}
}

func compareExprsIgnoringCounters(t *testing.T, got, want []expr.Any) {
	t.Helper()
	require.Equal(t, len(got), len(want), "expression count mismatch")

	for i := range got {
		if _, isCounter := got[i].(*expr.Counter); isCounter {
			_, wantIsCounter := want[i].(*expr.Counter)
			require.True(t, wantIsCounter, "expected Counter at index %d", i)
			continue
		}

		require.Equal(t, got[i], want[i], "expression mismatch at index %d", i)
	}
}

// The accept rules NetBird writes into the foreign ip and ip6 filter tables when
// the iptables binary is missing must stay readable by iptables-nft, otherwise
// another component managing those tables through iptables-nft cannot reconcile them.
func TestNftablesNativeFilterAcceptRulesCompatibleWithIptables(t *testing.T) {
	if check() != NFTABLES {
		t.Skip("nftables not supported on this system")
	}

	ifaceMockDual := &iFaceMock{
		NameFunc: func() string { return "wt-test" },
		AddressFunc: func() wgaddr.Address {
			return wgaddr.Address{
				IP:      netip.MustParseAddr("100.96.0.1"),
				Network: netip.MustParsePrefix("100.96.0.0/16"),
				IPv6:    netip.MustParseAddr("fd00::1"),
				IPv6Net: netip.MustParsePrefix("fd00::/64"),
			}
		},
	}

	tests := []struct {
		name     string
		iptables string
		save     string
		family   func(m *Manager) *family
	}{
		{"ipv4", "iptables-nft", "iptables-nft-save", func(m *Manager) *family { return m.family4 }},
		{"ipv6", "ip6tables-nft", "ip6tables-nft-save", func(m *Manager) *family { return m.family6 }},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, bin := range []string{tc.iptables, tc.save} {
				if _, err := exec.LookPath(bin); err != nil {
					t.Skipf("%s not available on this system: %v", bin, err)
				}
			}

			// Seed the iptables-nft filter table and its base chains.
			require.NoError(t, exec.Command(tc.iptables, "-t", "filter", "-A", "INPUT", "-j", "ACCEPT").Run())
			require.NoError(t, exec.Command(tc.iptables, "-t", "filter", "-D", "INPUT", "-j", "ACCEPT").Run())

			manager, err := Create(ifaceMockDual, iface.DefaultMTU)
			require.NoError(t, err, "failed to create manager")
			fam := tc.family(manager)
			require.NotNil(t, fam, "family must exist")
			require.NotNil(t, fam.filterTable, "filter table must exist")

			// The accept rules carry fixed tags, so this also removes any such rule
			// already present: run it on a host without a NetBird agent.
			t.Cleanup(func() {
				require.NoError(t, fam.removeAcceptRulesFromTable(fam.filterTable), "remove accept rules")
			})

			require.NoError(t, fam.acceptFilterRulesNftables(fam.filterTable, true), "add native accept rules")

			var stdout, stderr bytes.Buffer
			cmd := exec.Command(tc.save)
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			require.NoError(t, cmd.Run(), "%s failed: %s", tc.save, stderr.String())

			assert.NotContains(t, stdout.String()+stderr.String(), "incompatible",
				"iptables-nft cannot read the filter table")
			assert.Contains(t, stdout.String(), "-A INPUT -i wt-test -j ACCEPT", "input accept rule missing")
			assert.Contains(t, stdout.String(), "-A FORWARD -i wt-test -j ACCEPT", "forward iif accept rule missing")
			assert.Contains(t, stdout.String(), "-A FORWARD -o wt-test -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
				"forward oif established rule missing")
		})
	}
}
