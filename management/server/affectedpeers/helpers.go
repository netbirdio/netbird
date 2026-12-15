package affectedpeers

import (
	"context"

	"github.com/netbirdio/netbird/management/server/store"
	log "github.com/sirupsen/logrus"
)

// resolveAffectedPeersForPeerChanges loads a snapshot and expands it for a peer
// change. The graph is unchanged by these paths, so it runs out of the mutating
// transaction (after commit); the resolver derives the peers' group memberships
// during the walk, so the caller passes only the changed peer IDs.
func ResolveAffectedPeersForPeerChanges(ctx context.Context, s store.Store, accountID string, changedPeerIDs []string) []string {
	change := Change{ChangedPeerIDs: changedPeerIDs}
	snap, err := Load(ctx, s, accountID, change)
	if err != nil {
		log.WithContext(ctx).Errorf("failed to load snapshot for affected peers: %v", err)
		return nil
	}
	return snap.Expand(ctx, accountID, change)
}
