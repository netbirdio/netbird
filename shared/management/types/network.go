package types

import (
	nbdns "github.com/netbirdio/netbird/dns"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
)

const (
	// AllowedIPsFormat generates Wireguard AllowedIPs format (e.g. 100.64.30.1/32)
	AllowedIPsFormat = "%s/32"
	// AllowedIPsV6Format generates AllowedIPs format for v6 (e.g. fd12:3456:7890::1/128)
	AllowedIPsV6Format = "%s/128"
)

type NetworkMap struct {
	Peers               []*nmdata.Peer
	Network             *nmdata.Network
	Routes              []*nmdata.Route
	DNSConfig           nbdns.Config
	OfflinePeers        []*nmdata.Peer
	FirewallRules       []*FirewallRule
	RoutesFirewallRules []*RouteFirewallRule
	AuthorizedUsers     map[string]map[string]struct{}
	VNCAuthorizedUsers  map[string]map[string]struct{}
	VNCSessionPubKeys   []VNCSessionPubKey
	EnableSSH           bool
	// ForceRoutingPeerDNSResolution forces the peer to run/use routing-peer DNS
	// resolution regardless of the account-global setting, for reverse-proxy
	// domain targets.
	ForceRoutingPeerDNSResolution bool
}

// affectedPeerIDs returns the peer IDs referenced by a peer's
// network map (its connected and offline peers, which include routing and proxy
// peers), excluding the peer itself. For a freshly added peer these are, by ACL
// symmetry, exactly the peers its addition affects.
func (nmap *NetworkMap) AffectedPeerIDs(selfPeerID string) []string {
	if nmap == nil {
		return make([]string, 0)
	}

	seen := make(map[string]struct{}, len(nmap.Peers)+len(nmap.OfflinePeers))
	ids := make([]string, 0, len(nmap.Peers)+len(nmap.OfflinePeers))
	add := func(peers []*nmdata.Peer) {
		for _, p := range peers {
			if p == nil || p.ID == "" || p.ID == selfPeerID {
				continue
			}
			if _, ok := seen[p.ID]; ok {
				continue
			}
			seen[p.ID] = struct{}{}
			ids = append(ids, p.ID)
		}
	}
	add(nmap.Peers)
	add(nmap.OfflinePeers)

	return ids
}
