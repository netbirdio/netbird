package manager

import (
	"context"
	"errors"
	"time"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/netbirdio/netbird/management/internals/modules/securitykeys"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/shared/management/status"
)

type sqlRepository struct {
	conn *db.Conn
	db   *gorm.DB
}

// NewRepository returns the security key repository backed by conn.
func NewRepository(conn *db.Conn) securitykeys.Repository {
	return &sqlRepository{conn: conn, db: conn.DB(nil)}
}

func (r *sqlRepository) WithTx(tx *db.Tx) securitykeys.Repository {
	return &sqlRepository{conn: r.conn, db: r.conn.DB(tx)}
}

func (r *sqlRepository) ListKeysByUser(ctx context.Context, lockStrength db.LockingStrength, accountID, userID string) ([]*securitykeys.UserSecurityKey, error) {
	var keys []*securitykeys.UserSecurityKey
	if err := db.WithLock(r.db, lockStrength).Where("account_id = ? AND user_id = ?", accountID, userID).Order("created_at").Find(&keys).Error; err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "user_id": userID}).Errorf("failed to list security keys: %v", err)
		return nil, status.Errorf(status.Internal, "failed to list security keys")
	}
	return keys, nil
}

func (r *sqlRepository) ListKeysByAccount(ctx context.Context, lockStrength db.LockingStrength, accountID string) ([]*securitykeys.UserSecurityKey, error) {
	var keys []*securitykeys.UserSecurityKey
	if err := db.WithLock(r.db, lockStrength).Where("account_id = ?", accountID).Find(&keys).Error; err != nil {
		log.WithContext(ctx).WithField("account_id", accountID).Errorf("failed to list security keys: %v", err)
		return nil, status.Errorf(status.Internal, "failed to list security keys")
	}
	return keys, nil
}

func (r *sqlRepository) GetKeyByCredentialID(ctx context.Context, lockStrength db.LockingStrength, accountID string, credentialID []byte) (*securitykeys.UserSecurityKey, error) {
	var key securitykeys.UserSecurityKey
	if err := db.WithLock(r.db, lockStrength).Where("account_id = ? AND credential_id = ?", accountID, credentialID).Take(&key).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, status.Errorf(status.NotFound, "security key not found")
		}
		log.WithContext(ctx).WithField("account_id", accountID).Errorf("failed to get security key: %v", err)
		return nil, status.Errorf(status.Internal, "failed to get security key")
	}
	return &key, nil
}

func (r *sqlRepository) CreateKey(ctx context.Context, key *securitykeys.UserSecurityKey) error {
	if err := r.db.Create(key).Error; err != nil {
		if db.IsDuplicateKey(err) {
			return status.Errorf(status.AlreadyExists, "security key is already registered in this account")
		}
		log.WithContext(ctx).WithFields(log.Fields{"account_id": key.AccountID, "user_id": key.UserID, "key_id": key.ID}).Errorf("failed to create security key: %v", err)
		return status.Errorf(status.Internal, "failed to create security key")
	}
	return nil
}

func (r *sqlRepository) ApproveKey(ctx context.Context, accountID, keyID, approvedBy string) error {
	err := r.db.Model(&securitykeys.UserSecurityKey{}).
		Where("account_id = ? AND id = ?", accountID, keyID).
		Updates(map[string]any{"approved": true, "approved_by": approvedBy}).Error
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "key_id": keyID}).Errorf("failed to approve security key: %v", err)
		return status.Errorf(status.Internal, "failed to approve security key")
	}
	return nil
}

func (r *sqlRepository) UpdateSignCount(ctx context.Context, accountID, keyID string, signCount int64) error {
	err := r.db.Model(&securitykeys.UserSecurityKey{}).
		Where("account_id = ? AND id = ?", accountID, keyID).
		Update("sign_count", signCount).Error
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "key_id": keyID}).Errorf("failed to update security key signature counter: %v", err)
		return status.Errorf(status.Internal, "failed to update security key signature counter")
	}
	return nil
}

func (r *sqlRepository) DeleteKey(ctx context.Context, accountID, userID, keyID string) error {
	result := r.db.Where("account_id = ? AND user_id = ? AND id = ?", accountID, userID, keyID).Delete(&securitykeys.UserSecurityKey{})
	if result.Error != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "user_id": userID, "key_id": keyID}).Errorf("failed to delete security key: %v", result.Error)
		return status.Errorf(status.Internal, "failed to delete security key")
	}
	if result.RowsAffected == 0 {
		return status.Errorf(status.NotFound, "security key %s not found", keyID)
	}
	return nil
}

func (r *sqlRepository) ListProofsByPeers(ctx context.Context, lockStrength db.LockingStrength, peerIDs []string) ([]*securitykeys.PeerProof, error) {
	if len(peerIDs) == 0 {
		return nil, nil
	}
	var proofs []*securitykeys.PeerProof
	if err := db.WithLock(r.db, lockStrength).Where("peer_id IN ?", peerIDs).Find(&proofs).Error; err != nil {
		log.WithContext(ctx).Errorf("failed to list security key proofs of %d peers: %v", len(peerIDs), err)
		return nil, status.Errorf(status.Internal, "failed to list security key proofs")
	}
	return proofs, nil
}

func (r *sqlRepository) ListProofsByKeys(ctx context.Context, lockStrength db.LockingStrength, accountID string, keyIDs []string) ([]*securitykeys.PeerProof, error) {
	if len(keyIDs) == 0 {
		return nil, nil
	}
	var proofs []*securitykeys.PeerProof
	if err := db.WithLock(r.db, lockStrength).Where("account_id = ? AND key_id IN ?", accountID, keyIDs).Find(&proofs).Error; err != nil {
		log.WithContext(ctx).WithField("account_id", accountID).Errorf("failed to list security key proofs of %d keys: %v", len(keyIDs), err)
		return nil, status.Errorf(status.Internal, "failed to list security key proofs")
	}
	return proofs, nil
}

func (r *sqlRepository) UpsertProofs(ctx context.Context, proofs []*securitykeys.PeerProof) error {
	if len(proofs) == 0 {
		return nil
	}
	err := r.db.Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "peer_id"}, {Name: "key_id"}},
		DoUpdates: clause.Assignments(map[string]any{
			"proven_at": gorm.Expr("CASE WHEN excluded.proven_at > peer_security_key_proofs.proven_at THEN excluded.proven_at ELSE peer_security_key_proofs.proven_at END"),
			"expired":   false,
		}),
	}).Create(proofs).Error
	if err != nil {
		log.WithContext(ctx).WithField("peer_id", proofs[0].PeerID).Errorf("failed to upsert security key proofs: %v", err)
		return status.Errorf(status.Internal, "failed to save security key proofs")
	}
	return nil
}

func (r *sqlRepository) DeletePeerProofsExcept(ctx context.Context, peerID string, keepKeyIDs []string) error {
	query := r.db.Where("peer_id = ?", peerID)
	if len(keepKeyIDs) > 0 {
		query = query.Where("key_id NOT IN ?", keepKeyIDs)
	}
	if err := query.Delete(&securitykeys.PeerProof{}).Error; err != nil {
		log.WithContext(ctx).WithField("peer_id", peerID).Errorf("failed to delete security key proofs: %v", err)
		return status.Errorf(status.Internal, "failed to delete security key proofs")
	}
	return nil
}

func (r *sqlRepository) DeleteProofsByKey(ctx context.Context, accountID, keyID string) error {
	if err := r.db.Where("account_id = ? AND key_id = ?", accountID, keyID).Delete(&securitykeys.PeerProof{}).Error; err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "key_id": keyID}).Errorf("failed to delete security key proofs: %v", err)
		return status.Errorf(status.Internal, "failed to delete security key proofs")
	}
	return nil
}

func (r *sqlRepository) DeleteKeyProofsExceptPeer(ctx context.Context, accountID string, keyIDs []string, peerID string) error {
	if len(keyIDs) == 0 {
		return nil
	}
	err := r.db.Where("account_id = ? AND key_id IN ? AND peer_id <> ?", accountID, keyIDs, peerID).Delete(&securitykeys.PeerProof{}).Error
	if err != nil {
		log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "peer_id": peerID}).Errorf("failed to delete security key proofs of other peers: %v", err)
		return status.Errorf(status.Internal, "failed to delete security key proofs")
	}
	return nil
}

func (r *sqlRepository) ListStaleProofs(ctx context.Context, lockStrength db.LockingStrength, provenBefore time.Time, limit int) ([]*securitykeys.PeerProof, error) {
	var proofs []*securitykeys.PeerProof
	err := db.WithLock(r.db, lockStrength).Where("expired = ? AND proven_at < ?", false, provenBefore.UTC()).
		Order("proven_at").
		Limit(limit).
		Find(&proofs).Error
	if err != nil {
		log.WithContext(ctx).Errorf("failed to list stale security key proofs: %v", err)
		return nil, status.Errorf(status.Internal, "failed to list stale security key proofs")
	}
	return proofs, nil
}

func (r *sqlRepository) ClaimStaleProof(ctx context.Context, proof *securitykeys.PeerProof) (bool, error) {
	result := r.db.Model(&securitykeys.PeerProof{}).
		Where("peer_id = ? AND key_id = ? AND proven_at = ? AND expired = ?", proof.PeerID, proof.KeyID, proof.ProvenAt, false).
		Update("expired", true)
	if result.Error != nil {
		log.WithContext(ctx).WithFields(log.Fields{"peer_id": proof.PeerID, "key_id": proof.KeyID}).Errorf("failed to claim stale security key proof: %v", result.Error)
		return false, status.Errorf(status.Internal, "failed to claim stale security key proof")
	}
	return result.RowsAffected == 1, nil
}
