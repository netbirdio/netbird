package store

import (
	"context"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm/clause"

	"github.com/netbirdio/netbird/management/internals/modules/exitnodes"
	"github.com/netbirdio/netbird/shared/management/status"
)

// GetPeerExitNodeID returns the ID of the exit node the peer routes for, or an empty
// string when it routes for none. A peer belongs to at most one exit node per account.
func (s *SqlStore) GetPeerExitNodeID(ctx context.Context, lockStrength LockingStrength, accountID, peerID string) (string, error) {
	tx := s.db
	if lockStrength != LockingStrengthNone {
		tx = tx.Clauses(clause.Locking{Strength: string(lockStrength)})
	}

	var ids []string
	result := tx.Model(&exitnodes.Peer{}).
		Where("account_id = ? AND peer_id = ?", accountID, peerID).
		Limit(1).
		Pluck("exit_node_id", &ids)
	if result.Error != nil {
		log.WithContext(ctx).Errorf("failed to get the exit node of peer %s from store: %v", peerID, result.Error)
		return "", status.Errorf(status.Internal, "failed to get the exit node of the peer from store")
	}
	if len(ids) == 0 {
		return "", nil
	}
	return ids[0], nil
}
