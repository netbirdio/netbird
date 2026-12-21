package store

import (
	"context"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm/clause"

	"github.com/netbirdio/netbird/management/internals/modules/exitnodes"
	"github.com/netbirdio/netbird/shared/management/status"
)

// GetExitNodeRoutingPeers returns the IDs of the peers routing for each of the account's
// enabled exit nodes, keyed by exit node ID. Disabled peers route nothing, so they are
// left out, as are exit nodes left without a routing peer.
func (s *SqlStore) GetExitNodeRoutingPeers(ctx context.Context, lockStrength LockingStrength, accountID string) (map[string][]string, error) {
	tx := s.db
	if lockStrength != LockingStrengthNone {
		tx = tx.Clauses(clause.Locking{Strength: string(lockStrength)})
	}

	var rows []struct {
		ExitNodeID string
		PeerID     string
	}
	result := tx.Model(&exitnodes.Peer{}).
		Select("exit_node_peers.exit_node_id, exit_node_peers.peer_id").
		Joins("JOIN exit_nodes ON exit_nodes.id = exit_node_peers.exit_node_id").
		Where("exit_nodes.account_id = ? AND exit_nodes.enabled = ? AND exit_node_peers.enabled = ?", accountID, true, true).
		Order("exit_node_peers.exit_node_id, exit_node_peers.peer_id").
		Scan(&rows)
	if result.Error != nil {
		log.WithContext(ctx).Errorf("failed to get exit node routing peers from store: %v", result.Error)
		return nil, status.Errorf(status.Internal, "failed to get exit node routing peers from store")
	}

	peers := make(map[string][]string)
	for _, row := range rows {
		peers[row.ExitNodeID] = append(peers[row.ExitNodeID], row.PeerID)
	}
	return peers, nil
}
