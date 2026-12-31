// Package keyproof holds the security key proof a peer sends to management, without the
// verification management does, so clients do not link the attestation verifier.
package keyproof

import (
	"crypto/sha256"
	"os"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	domain = "netbird-security-key-v1"

	// DefaultProofTTL is how long an accepted proof stays valid unless EnvProofTTL overrides it.
	DefaultProofTTL = 30 * time.Minute
	// EnvProofTTL overrides DefaultProofTTL. Every management instance has to be given the
	// same value, since each evaluates proofs any instance stored.
	EnvProofTTL = "NB_SECURITY_KEY_PROOF_TTL"

	minProofTTL = 5 * time.Minute
	maxProofTTL = 24 * time.Hour
)

var effectiveTTL = sync.OnceValue(resolveProofTTL)

// Proof is a FIDO2 assertion of a credential over a management nonce.
type Proof struct {
	Nonce             []byte
	CredentialID      []byte
	AuthenticatorData []byte
	Signature         []byte
}

// Digest returns the client data hash a security key signs for nonce and the peer's WireGuard key.
func Digest(nonce, peerKey []byte) []byte {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(nonce)
	h.Write(peerKey)
	return h.Sum(nil)
}

// ProofTTL returns how long an accepted proof stays valid, DefaultProofTTL unless
// EnvProofTTL sets a valid override.
func ProofTTL() time.Duration {
	return effectiveTTL()
}

func resolveProofTTL() time.Duration {
	val := os.Getenv(EnvProofTTL)
	if val == "" {
		return DefaultProofTTL
	}
	ttl, err := time.ParseDuration(val)
	if err != nil {
		log.Warnf("failed to parse %s, keeping the %s security key proof TTL: %v", EnvProofTTL, DefaultProofTTL, err)
		return DefaultProofTTL
	}
	if ttl < minProofTTL || ttl > maxProofTTL {
		log.Warnf("%s of %s is outside %s..%s, keeping the %s security key proof TTL", EnvProofTTL, ttl, minProofTTL, maxProofTTL, DefaultProofTTL)
		return DefaultProofTTL
	}
	log.Infof("security key proof TTL set to %s by %s", ttl, EnvProofTTL)
	return ttl
}

// Satisfied reports whether a peer of userID whose latest accepted proof is provenAt
// passes a security key posture check at now. Peers without a user never pass.
func Satisfied(userID string, provenAt *time.Time, now time.Time) bool {
	return userID != "" && provenAt != nil && now.Sub(*provenAt) <= ProofTTL()
}
