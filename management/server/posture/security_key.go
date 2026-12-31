package posture

import (
	"context"
	"time"

	"github.com/netbirdio/netbird/shared/management/securitykey/keyproof"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
)

// SecurityKeyCheck passes while an approved security key of the peer's user has been
// proven on the peer within the proof TTL.
type SecurityKeyCheck struct{}

var _ Check = (*SecurityKeyCheck)(nil)

// Check reports whether the peer passes the security key check now.
func (c *SecurityKeyCheck) Check(_ context.Context, peer nbpeer.Peer) (bool, error) {
	return keyproof.Satisfied(peer.UserID, peer.SecurityKeyProvenAt, time.Now()), nil
}

// Name returns SecurityKeyCheckName.
func (c *SecurityKeyCheck) Name() string {
	return SecurityKeyCheckName
}

// Validate always succeeds: the check has no settings.
func (c *SecurityKeyCheck) Validate() error {
	return nil
}
