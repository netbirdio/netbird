package types_test

import (
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map/nmaptest"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
)

func TestPrivateService_NetworkMap_UserPeer_AndProxyPeer(t *testing.T) {
	account := privateZoneTestAccount(t)
	account.Peers["user-peer"].Meta.WtVersion = "0.50.0"
	account.Peers["proxy-peer"].Meta.WtVersion = "0.50.0"

	t.Run("user-peer update", func(t *testing.T) {
		nm := nmaptest.StoreNetworkMap(t, account, "user-peer")
		require.NotNil(t, nm)

		zone, ok := findCustomZone(nm.DNSConfig.CustomZones, "eu.proxy.netbird.io")
		require.True(t, ok)
		require.Len(t, zone.Records, 1)
		assert.Equal(t, "myapp.eu.proxy.netbird.io.", zone.Records[0].Name)
		assert.Equal(t, int(dns.TypeA), zone.Records[0].Type)
		assert.Equal(t, "100.64.0.99", zone.Records[0].RData)

		assert.Contains(t, netmapPeerIDs(nm.Peers), "proxy-peer")
		assertPrivateServiceFirewallRules(t, nm.FirewallRules, "100.64.0.99", types.FirewallRuleDirectionOUT)
	})

	t.Run("proxy-peer update", func(t *testing.T) {
		nm := nmaptest.StoreNetworkMap(t, account, "proxy-peer")
		require.NotNil(t, nm)

		assert.Contains(t, netmapPeerIDs(nm.Peers), "user-peer")
		assertPrivateServiceFirewallRules(t, nm.FirewallRules, "100.64.0.10", types.FirewallRuleDirectionIN)
	})
}

func netmapPeerIDs(peers []*nmdata.Peer) []string {
	ids := make([]string, 0, len(peers))
	for _, p := range peers {
		if p == nil {
			continue
		}
		ids = append(ids, p.ID)
	}
	return ids
}

func assertPrivateServiceFirewallRules(t *testing.T, rules []*types.FirewallRule, peerIP string, direction int) {
	t.Helper()
	wantPorts := map[uint16]bool{80: false, 443: false}
	for _, r := range rules {
		if r == nil || r.PeerIP != peerIP || r.Direction != direction {
			continue
		}
		if r.Protocol != string(types.PolicyRuleProtocolTCP) || r.Action != string(types.PolicyTrafficActionAccept) {
			continue
		}
		switch {
		case r.PortRange.Start == r.PortRange.End && r.PortRange.Start != 0:
			wantPorts[r.PortRange.Start] = true
		case r.Port == "80":
			wantPorts[80] = true
		case r.Port == "443":
			wantPorts[443] = true
		}
	}
	for port, found := range wantPorts {
		assert.Truef(t, found, "missing TCP accept rule on port %d for peer %s direction %d", port, peerIP, direction)
	}
}

func TestInjectPrivateServicePolicies_ProxyPeerGetsInboundRule(t *testing.T) {
	userPeerIP := netip.MustParseAddr("100.64.0.10")
	proxyPeerIP := netip.MustParseAddr("100.64.0.99")

	account := &types.Account{
		Id: "acct-1",
		Network: &types.Network{
			Identifier: "net-1",
			Net:        net.IPNet{IP: net.ParseIP("100.64.0.0"), Mask: net.CIDRMask(10, 32)},
		},
		Settings: &types.Settings{},
		Peers: map[string]*nbpeer.Peer{
			"user-peer": {
				ID:        "user-peer",
				AccountID: "acct-1",
				Key:       "user-peer-key",
				IP:        userPeerIP,
			},
			"proxy-peer": {
				ID:        "proxy-peer",
				AccountID: "acct-1",
				Key:       "proxy-peer-key",
				IP:        proxyPeerIP,
				ProxyMeta: nbpeer.ProxyMeta{
					Embedded: true,
					Cluster:  "eu.proxy.netbird.io",
				},
			},
		},
		Groups: map[string]*types.Group{
			"grp-admins": {
				ID:    "grp-admins",
				Name:  "admins",
				Peers: []string{"user-peer"},
			},
		},
		Services: []*service.Service{
			{
				ID:           "svc-1",
				AccountID:    "acct-1",
				Name:         "myapp",
				Domain:       "myapp.eu.proxy.netbird.io",
				ProxyCluster: "eu.proxy.netbird.io",
				Enabled:      true,
				Private:      true,
				Mode:         service.ModeHTTP,
				AccessGroups: []string{"grp-admins"},
				Targets: []*service.Target{
					{
						TargetId:   "eu.proxy.netbird.io",
						TargetType: service.TargetTypeCluster,
						Protocol:   "http",
						Host:       "127.0.0.1",
						Port:       8080,
						Enabled:    true,
					},
				},
			},
		},
	}

	found := findPolicy(injectedPolicies(t, account), "private-access-svc-1-proxy-peer")
	require.NotNil(t, found, "expected synthesised private-access policy in the store-loaded data")
	require.Len(t, found.Rules, 1, "policy should have exactly one rule")
	rule := found.Rules[0]
	assert.Equal(t, []string{"grp-admins"}, rule.Sources, "sources should be group IDs verbatim")
	assert.Equal(t, "proxy-peer", rule.DestinationResource.ID, "destination resource should be the proxy peer ID")
	assert.Equal(t, string(types.ResourceTypePeer), rule.DestinationResource.Type, "destination resource type should be peer")

	nm := nmaptest.StoreNetworkMap(t, account, "proxy-peer")

	assert.Contains(t, netmapPeerIDs(nm.Peers), "user-peer", "proxy peer should see the user peer as an ACL peer")

	var inboundRules []*types.FirewallRule
	for _, r := range nm.FirewallRules {
		if r.Direction == types.FirewallRuleDirectionIN && r.PeerIP == userPeerIP.String() {
			inboundRules = append(inboundRules, r)
		}
	}
	assert.NotEmpty(t, inboundRules, "proxy peer should have inbound firewall rules from the user peer")
}

func TestInjectPrivateServicePolicies_NotPrivate_NoPolicy(t *testing.T) {
	account := privateServiceTestAccount(t)
	account.Services[0].Private = false

	assert.False(t, hasPrivateAccessPolicy(t, account, "svc-1"), "non-private service must not synthesise an access policy")
}

func TestInjectPrivateServicePolicies_EmptyAccessGroups_NoPolicy(t *testing.T) {
	account := privateServiceTestAccount(t)
	account.Services[0].AccessGroups = nil

	assert.False(t, hasPrivateAccessPolicy(t, account, "svc-1"), "private service with no access groups must not synthesise a policy")
}

func TestInjectPrivateServicePolicies_NoProxyPeers_NoPolicy(t *testing.T) {
	account := privateServiceTestAccount(t)
	delete(account.Peers, "proxy-peer")

	assert.False(t, hasPrivateAccessPolicy(t, account, "svc-1"), "policy must not synthesise when the cluster has no proxy peers")
}

func privateServiceTestAccount(t *testing.T) *types.Account {
	t.Helper()
	return &types.Account{
		Id: "acct-1",
		Network: &types.Network{
			Identifier: "net-1",
			Net:        net.IPNet{IP: net.ParseIP("100.64.0.0"), Mask: net.CIDRMask(10, 32)},
		},
		Peers: map[string]*nbpeer.Peer{
			"user-peer": {
				ID:        "user-peer",
				AccountID: "acct-1",
				Key:       "user-peer-key",
				IP:        netip.MustParseAddr("100.64.0.10"),
			},
			"proxy-peer": {
				ID:        "proxy-peer",
				AccountID: "acct-1",
				Key:       "proxy-peer-key",
				IP:        netip.MustParseAddr("100.64.0.99"),
				ProxyMeta: nbpeer.ProxyMeta{
					Embedded: true,
					Cluster:  "eu.proxy.netbird.io",
				},
			},
		},
		Groups: map[string]*types.Group{
			"grp-admins": {
				ID:    "grp-admins",
				Name:  "admins",
				Peers: []string{"user-peer"},
			},
		},
		Services: []*service.Service{
			{
				ID:           "svc-1",
				AccountID:    "acct-1",
				Name:         "myapp",
				Domain:       "myapp.eu.proxy.netbird.io",
				ProxyCluster: "eu.proxy.netbird.io",
				Enabled:      true,
				Private:      true,
				Mode:         service.ModeHTTP,
				AccessGroups: []string{"grp-admins"},
				Targets: []*service.Target{
					{
						TargetId:   "eu.proxy.netbird.io",
						TargetType: service.TargetTypeCluster,
						Protocol:   "http",
						Host:       "127.0.0.1",
						Port:       8080,
						Enabled:    true,
					},
				},
			},
		},
	}
}

// injectedPolicies returns the store-loaded policies with the synthesised proxy ACLs
// already in place, the way the per-peer computation sees them.
func injectedPolicies(t *testing.T, account *types.Account) []*nmdata.Policy {
	t.Helper()
	return nmaptest.StoreNetworkMapData(t, account).Policies
}

func findPolicy(policies []*nmdata.Policy, id string) *nmdata.Policy {
	for _, p := range policies {
		if p != nil && p.ID == id {
			return p
		}
	}
	return nil
}

func hasPrivateAccessPolicy(t *testing.T, account *types.Account, serviceID string) bool {
	prefix := "private-access-" + serviceID + "-"
	for _, p := range injectedPolicies(t, account) {
		if p != nil && strings.HasPrefix(p.ID, prefix) {
			return true
		}
	}
	return false
}
