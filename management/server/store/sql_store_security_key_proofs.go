package store

import (
	"context"
	"fmt"
	"time"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
)

// SecurityKeyProofsQuery selects the peer_id and proven_at of every unexpired security key
// proof of an account made with an approved key of the proving peer's user. Its only
// argument is the account ID.
const SecurityKeyProofsQuery = `SELECT p.peer_id, p.proven_at
	FROM peer_security_key_proofs p
	JOIN peers ON peers.id = p.peer_id AND peers.account_id = p.account_id
	JOIN user_security_keys k ON k.account_id = p.account_id AND k.id = p.key_id AND k.user_id = peers.user_id
	WHERE p.account_id = ? AND p.expired = false AND k.approved = true`

// SecurityKeyProofRow is a row of SecurityKeyProofsQuery.
type SecurityKeyProofRow struct {
	PeerID   string
	ProvenAt time.Time
}

// LatestSecurityKeyProofs returns the latest proven_at of the rows per peer ID.
func LatestSecurityKeyProofs(rows []SecurityKeyProofRow) map[string]time.Time {
	latest := make(map[string]time.Time, len(rows))
	for _, row := range rows {
		if current, ok := latest[row.PeerID]; !ok || row.ProvenAt.After(current) {
			latest[row.PeerID] = row.ProvenAt
		}
	}
	return latest
}

// attachSecurityKeyProofs sets SecurityKeyProvenAt of the account's peers from their
// unexpired proofs of approved security keys of their users.
func (s *SqlStore) attachSecurityKeyProofs(ctx context.Context, accountID string, peers []nbpeer.Peer) error {
	var rows []SecurityKeyProofRow
	if err := s.db.WithContext(ctx).Raw(SecurityKeyProofsQuery, accountID).Scan(&rows).Error; err != nil {
		return fmt.Errorf("load security key proofs: %w", err)
	}
	latest := LatestSecurityKeyProofs(rows)
	for i := range peers {
		if provenAt, ok := latest[peers[i].ID]; ok {
			peers[i].SecurityKeyProvenAt = &provenAt
		}
	}
	return nil
}
