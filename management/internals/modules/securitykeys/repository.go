package securitykeys

import (
	"context"
	"time"

	"github.com/netbirdio/netbird/management/internals/shared/db"
)

//go:generate go tool mockgen -package securitykeys -destination=repository_mock.go -source=./repository.go -build_flags=-mod=mod

// Repository persists registered security keys and the proofs peers make of them.
type Repository interface {
	WithTx(tx *db.Tx) Repository
	ListKeysByUser(ctx context.Context, lockStrength db.LockingStrength, accountID, userID string) ([]*UserSecurityKey, error)
	ListKeysByAccount(ctx context.Context, lockStrength db.LockingStrength, accountID string) ([]*UserSecurityKey, error)
	GetKeyByCredentialID(ctx context.Context, lockStrength db.LockingStrength, accountID string, credentialID []byte) (*UserSecurityKey, error)
	CreateKey(ctx context.Context, key *UserSecurityKey) error
	ApproveKey(ctx context.Context, accountID, keyID, approvedBy string) error
	UpdateSignCount(ctx context.Context, accountID, keyID string, signCount int64) error
	DeleteKey(ctx context.Context, accountID, userID, keyID string) error
	ListProofsByPeers(ctx context.Context, lockStrength db.LockingStrength, peerIDs []string) ([]*PeerProof, error)
	ListProofsByKeys(ctx context.Context, lockStrength db.LockingStrength, accountID string, keyIDs []string) ([]*PeerProof, error)
	UpsertProofs(ctx context.Context, proofs []*PeerProof) error
	DeleteProofsByKey(ctx context.Context, accountID, keyID string) error
	DeleteKeyProofsExceptPeer(ctx context.Context, accountID string, keyIDs []string, peerID string) error
	DeletePeerProofsExcept(ctx context.Context, peerID string, keepKeyIDs []string) error
	ListStaleProofs(ctx context.Context, lockStrength db.LockingStrength, provenBefore time.Time, limit int) ([]*PeerProof, error)
	ClaimStaleProof(ctx context.Context, proof *PeerProof) (bool, error)
}
