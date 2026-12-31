package securitykeys

import (
	"time"
)

// UserSecurityKey is a FIDO2 credential registered to a user. A credential belongs to at
// most one user per account and counts for the posture check once approved.
type UserSecurityKey struct {
	ID           string `gorm:"primaryKey"`
	AccountID    string `gorm:"index;uniqueIndex:idx_user_security_keys_account_credential,priority:1"`
	UserID       string `gorm:"index"`
	CredentialID []byte `gorm:"size:1023;uniqueIndex:idx_user_security_keys_account_credential,priority:2"`
	PublicKey    []byte
	RPID         string
	AAGUID       []byte
	Name         string
	Approved     bool
	// ApprovedBy is empty for a key approved at registration.
	ApprovedBy string
	// SignCount is the authenticator's signature counter at registration or at the latest
	// accepted proof, zero for authenticators without one.
	SignCount int64
	CreatedBy string
	CreatedAt time.Time

	// LastProvenAt is the latest proof of the key on any of the user's peers, filled when listing.
	LastProvenAt *time.Time `gorm:"-"`
}

// TableName returns the table of registered security keys.
func (UserSecurityKey) TableName() string {
	return "user_security_keys"
}

// PeerProof records that the security key KeyID was proven present on a peer at ProvenAt.
// Expired is set once the expiry sweep has handled the proof running out.
type PeerProof struct {
	PeerID    string    `gorm:"primaryKey"`
	KeyID     string    `gorm:"primaryKey"`
	AccountID string    `gorm:"index"`
	ProvenAt  time.Time `gorm:"index:idx_peer_security_key_proofs_expiry,priority:2"`
	Expired   bool      `gorm:"default:false;index:idx_peer_security_key_proofs_expiry,priority:1"`
}

// TableName returns the table of security key proofs.
func (PeerProof) TableName() string {
	return "peer_security_key_proofs"
}

// Proven is a verified proof of the security key KeyID, the earliest time the key could
// have signed it and the signature counter it was signed with.
type Proven struct {
	KeyID     string
	ProvenAt  time.Time
	SignCount uint32
}

// RegistrationOptions are the parameters a browser needs to create a credential for a user.
type RegistrationOptions struct {
	Challenge          []byte
	RPID               string
	RPName             string
	UserHandle         []byte
	UserName           string
	UserDisplayName    string
	Algorithms         []int
	ExcludeCredentials [][]byte
	Timeout            time.Duration
}
