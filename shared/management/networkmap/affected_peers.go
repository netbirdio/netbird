package networkmap

import (
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
)

// affectedPeerIDsFromNetworkMap returns the peer IDs referenced by a peer's
// network map (its connected and offline peers, which include routing and proxy
// peers), excluding the peer itself. For a freshly added peer these are, by ACL
// symmetry, exactly the peers its addition affects.
func (nmapData *NetworkMapData) AffectedPeerIDsFromNetworkMap(selfPeerID string) []string {
	if nmapData == nil {
		return nil
	}
	seen := make(map[string]struct{}, len(nmapData.Peers)) //+len(nmap.OfflinePeers))
	ids := make([]string, 0, len(nmapData.Peers))          //+len(nmap.OfflinePeers))
	add := func(peers map[string]*nmdata.Peer) {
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
	add(nmapData.Peers)
	// add(nmap.OfflinePeers)
	return ids
}
