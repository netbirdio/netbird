package securitykeys

import (
	"context"

	"github.com/netbirdio/netbird/shared/management/securitykey"
)

//go:generate go tool mockgen -package securitykeys -destination=manager_mock.go -source=./interface.go -build_flags=-mod=mod

// Manager manages the security keys registered to users and the proofs peers make of them.
// Callers check permissions before calling it; it only scopes every call to the account.
type Manager interface {
	// ListKeys returns the keys registered to the user with the latest proof of each on the user's peers.
	ListKeys(ctx context.Context, accountID, userID string) ([]*UserSecurityKey, error)
	// RegistrationOptions returns the parameters to create a credential for the user at the
	// relying party rpID.
	RegistrationOptions(ctx context.Context, accountID, userID, rpID string) (*RegistrationOptions, error)
	// RegisterKey verifies the registration and registers the credential to the user.
	RegisterKey(ctx context.Context, accountID, initiatorUserID, userID, name string, reg securitykey.Registration, approved bool) (*UserSecurityKey, error)
	// ApproveKey approves the key so it counts for the posture check.
	ApproveKey(ctx context.Context, accountID, initiatorUserID, userID, keyID string) (*UserSecurityKey, error)
	// DeleteKey removes the key from the user.
	DeleteKey(ctx context.Context, accountID, initiatorUserID, userID, keyID string) error
	// SelfManagementEnabled reports whether users of the account may manage their own keys.
	SelfManagementEnabled(ctx context.Context, accountID string) (bool, error)
	// PeerCredentials returns the approved keys of the peer's user, none for a peer without one.
	PeerCredentials(ctx context.Context, accountID, peerID string) ([]*UserSecurityKey, error)
	// RecordProofs replaces the proofs of the peer with the keys it proved present now. A
	// proof does not count if its key is not an approved key of the peer's user, or if its
	// signature counter is not above the stored one while either of them is non-zero; if every
	// proof is rejected for its counter, an InvalidArgument error is returned and nothing
	// changes. A key
	// counts on one peer only: proofs of it on other peers are deleted. Network maps are
	// pushed for the peers for which this changes whether they pass.
	RecordProofs(ctx context.Context, accountID, peerID string, proven []Proven) error
	// StartExpirySweep starts the background loop that pushes network maps when proofs expire.
	StartExpirySweep(ctx context.Context)
	// StopExpirySweep stops the loop started by StartExpirySweep.
	StopExpirySweep()
}
