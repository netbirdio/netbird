package affectedpeers

import (
	"context"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/networkmap"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	log "github.com/sirupsen/logrus"
)

type AffectedPeersHelper struct { //nolint:revive
	ctx       context.Context
	s         store.Store
	accountId string
}

func NewAffectedPeersHelper(ctx context.Context, s store.Store, accountId string) *AffectedPeersHelper {
	return &AffectedPeersHelper{
		ctx:       ctx,
		s:         s,
		accountId: accountId,
	}
}

// resolveAffectedPeersForPeerChanges loads a snapshot and expands it for a peer
// change. The graph is unchanged by these paths, so it runs out of the mutating
// transaction (after commit); the resolver derives the peers' group memberships
// during the walk, so the caller passes only the changed peer IDs.
func (aph *AffectedPeersHelper) ResolveAffectedPeersForPeerChanges(changedPeerIDs []string) []string {
	change := Change{ChangedPeerIDs: changedPeerIDs}
	snap, err := Load(aph.ctx, aph.s, aph.accountId, change)
	if err != nil {
		log.WithContext(aph.ctx).Errorf("failed to load snapshot for affected peers: %v", err)
		return nil
	}
	return snap.Expand(aph.ctx, aph.accountId, change)
}

// SyncPeerAffectedPeers resolves the peers affected by a SyncPeer change. The
// peer's own validated network map is bidirectional for policy and routing
// reachability, so when the peer stays valid and no source-posture gate is in
// play it already lists every affected peer — reuse it and skip the full
// dependency walk. Posture checks gate the source side of a policy only, so a
// metadata change that flips a posture result removes this peer from others'
// maps asymmetrically; that case (and an invalid peer, whose map is empty) falls
// back to the resolver.
func (aph *AffectedPeersHelper) SyncPeerAffectedPeers(peerID string, nmapData *networkmap.NetworkMapData, peerNotValid, requiresPeerUpdate bool, diff *nbpeer.MetaDiff, checks []*nmdata.PostureChecks) []string {
	if peerNotValid || metaDiffAffectsPosture(diff, checks) {
		// peerNotValid == true means our nmap is empty
		return aph.ResolveAffectedPeersForPeerChanges([]string{peerID})
	}

	if requiresPeerUpdate {
		nmap := nmapData.GetPeerNetworkMap(context.Background(), peerID, nmdata.CustomZone{}, nil)
		return nmap.AffectedPeerIDs(peerID)
	}

	return make([]string, 0)
}

// MarkConnectedAffectedPeers resolves the peers affected when an embedded proxy
// peer connects. The connecting peer's
// network map already lists them bidirectionally — the synthesized
// private-service policy puts proxy access-group members in the proxy peer's own
// map, and these edges carry no source-posture gate. An invalid peer has an
// empty map, so fall back to the resolver in that case.
func (aph *AffectedPeersHelper) MarkConnectedAffectedPeers(peerID string, nmapData *networkmap.NetworkMapData) []string {
	if nmapData == nil {
		return aph.ResolveAffectedPeersForPeerChanges([]string{peerID})
	}

	nmap := nmapData.GetPeerNetworkMap(context.Background(), peerID, nmdata.CustomZone{}, nil)
	if len(nmap.Peers)+len(nmap.OfflinePeers) == 0 { // an empty nmap contains no peers or offlinepeers, only network is set
		return aph.ResolveAffectedPeersForPeerChanges([]string{peerID})
	}

	return nmap.AffectedPeerIDs(peerID)
}

// metaDiffAffectsPosture reports whether the meta change flips the verdict of any of
// the peer's posture checks, replaying them against the old and new state.
func metaDiffAffectsPosture(diff *nbpeer.MetaDiff, checks []*nmdata.PostureChecks) bool {
	oldPeer := types.TwinPeer(&nbpeer.Peer{Meta: diff.OldMeta, Location: diff.OldLocation})
	newPeer := types.TwinPeer(&nbpeer.Peer{Meta: diff.NewMeta, Location: diff.NewLocation})
	return nmdata.PostureVerdictChanged(checks, oldPeer, newPeer)
}
