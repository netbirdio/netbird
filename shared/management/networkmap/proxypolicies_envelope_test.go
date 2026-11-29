package networkmap_test

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"

	nbnetworkmap "github.com/netbirdio/netbird/shared/management/networkmap"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
)

// A reverse-proxy service whose targets share a path must give the routing peer
// a route firewall rule for every target's destination and port. The
// synthesised proxy-access policies used to share an ID when their paths
// matched; the encoder and the client decoder both key policies by ID, so the
// targets collapsed into one policy and every destination was opened on the
// last target's port only, dropping the proxy's traffic to the others.
func TestEnvelopeToNetworkMap_ProxyTargetsSharingPathKeepTheirPorts(t *testing.T) {
	type routeRule struct {
		destination string
		port        uint32
	}

	tests := []struct {
		name    string
		targets []*nmdata.ServiceTarget
		want    []routeRule
	}{
		{
			name: "different subnets on different ports",
			targets: []*nmdata.ServiceTarget{
				{ID: 1, Enabled: true, Path: "/", Port: 80, Protocol: "http", TargetID: "res-a", TargetType: "subnet"},
				{ID: 2, Enabled: true, Path: "/", Port: 8080, Protocol: "http", TargetID: "res-b", TargetType: "subnet"},
				{ID: 3, Enabled: true, Path: "/", Port: 9090, Protocol: "http", TargetID: "res-c", TargetType: "subnet"},
			},
			want: []routeRule{{"10.1.0.0/24", 80}, {"10.2.0.0/24", 8080}, {"10.3.0.0/24", 9090}},
		},
		{
			name: "one subnet on two ports",
			targets: []*nmdata.ServiceTarget{
				{ID: 1, Enabled: true, Path: "/", Port: 80, Protocol: "http", TargetID: "res-a", TargetType: "subnet"},
				{ID: 2, Enabled: true, Path: "/", Port: 8080, Protocol: "http", TargetID: "res-a", TargetType: "subnet"},
			},
			want: []routeRule{{"10.1.0.0/24", 80}, {"10.1.0.0/24", 8080}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			routerKey := randomWgKey(t)
			proxyIP := netip.AddrFrom4([4]byte{100, 64, 0, 99})
			nmd := proxyTargetsTwin(t, routerKey, proxyIP, tt.targets)

			c := nmd.GetPeerNetworkMapComponents("peer-R", nmdata.CustomZone{})
			result := roundTripComponents(t, c, routerKey)

			proxySource := netip.PrefixFrom(proxyIP, 32).String()
			var got []routeRule
			for _, rule := range result.NetworkMap.RoutesFirewallRules {
				for _, src := range rule.SourceRanges {
					if src != proxySource {
						continue
					}
					got = append(got, routeRule{rule.Destination, rule.GetPortInfo().GetRange().GetStart()})
				}
			}

			assert.ElementsMatch(t, tt.want, got,
				"routing peer must allow the proxy to reach every target on its own port")
		})
	}
}

// proxyTargetsTwin returns a twin in which peer-R routes three subnet resources
// and proxy-1 is an embedded proxy peer serving one service with the given
// targets.
func proxyTargetsTwin(t *testing.T, routerKey string, proxyIP netip.Addr, targets []*nmdata.ServiceTarget) *nbnetworkmap.NetworkMapData {
	t.Helper()

	subnet := func(id, publicID, prefix string) *nmdata.NetworkResource {
		return &nmdata.NetworkResource{
			ID: id, NetworkID: "netid-1", PublicID: publicID, Type: "subnet",
			Prefix: netip.MustParsePrefix(prefix), Enabled: true,
		}
	}

	return &nbnetworkmap.NetworkMapData{
		Peers: map[string]*nmdata.Peer{
			"peer-R": {
				ID: "peer-R", Key: routerKey, DNSLabel: "router",
				IP:   netip.AddrFrom4([4]byte{100, 64, 0, 1}),
				Meta: nmdata.PeerSystemMeta{WtVersion: "0.84.0"},
			},
			"proxy-1": {
				ID: "proxy-1", Key: randomWgKey(t), DNSLabel: "proxy",
				IP:        proxyIP,
				Meta:      nmdata.PeerSystemMeta{WtVersion: "0.84.0"},
				ProxyMeta: nmdata.ProxyMeta{Embedded: true, Cluster: "eu.proxy.example"},
			},
		},
		Groups: map[string]*nmdata.Group{
			"g-routers": {PublicID: "1", Name: "routers", Peers: []string{"peer-R"}},
		},
		NetworkResources: []*nmdata.NetworkResource{
			subnet("res-a", "101", "10.1.0.0/24"),
			subnet("res-b", "102", "10.2.0.0/24"),
			subnet("res-c", "103", "10.3.0.0/24"),
		},
		Network: &nmdata.Network{
			Identifier: "net-proxy-targets",
			Net:        net.IPNet{IP: net.IP{100, 64, 0, 0}, Mask: net.CIDRMask(10, 32)},
			Serial:     1,
		},
		AccountSettings: &nmdata.AccountSettingsInfo{},
		DNSSettings:     &nmdata.DNSSettings{},
		ValidatedPeers:  map[string]struct{}{"peer-R": {}, "proxy-1": {}},
		Routers: map[string]map[string]*nmdata.NetworkRouter{
			"netid-1": {"peer-R": {PublicID: "200", PeerGroups: []string{"g-routers"}, Metric: 9999, Enabled: true}},
		},
		NetworkXIDToPublicID: map[string]string{"netid-1": "1"},
		Services: []*nmdata.Service{{
			ID: "svc-1", Enabled: true, Mode: "http", ProxyCluster: "eu.proxy.example",
			Targets: targets,
		}},
	}
}
