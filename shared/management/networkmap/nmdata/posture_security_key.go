package nmdata

import (
	"time"

	"github.com/netbirdio/netbird/shared/management/securitykey/keyproof"
)

// SecurityKeyCheck is the slim twin of posture.SecurityKeyCheck.
type SecurityKeyCheck struct{}

func (c *SecurityKeyCheck) check(peer *Peer) (bool, error) {
	return keyproof.Satisfied(peer.UserID, peer.SecurityKeyProvenAt, time.Now()), nil
}
