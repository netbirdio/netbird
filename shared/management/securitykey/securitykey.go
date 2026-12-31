// Package securitykey verifies that a peer holds a registered FIDO2 security key right now.
// A key is registered through a WebAuthn ceremony whose hardware attestation chains to
// Yubico's roots, and proves its presence by a WebAuthn assertion over a short-lived
// management nonce. The assertion needs neither a touch nor a PIN.
package securitykey

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"github.com/netbirdio/netbird/shared/management/certposture"
	"github.com/netbirdio/netbird/shared/management/securitykey/keyproof"
)

const (
	// ChallengeWindow is the window of a security key nonce. A proof counts from the start
	// of its nonce's window, so a short window keeps that close to when the key signed.
	ChallengeWindow = time.Minute

	// RegistrationWindow is the window of a registration challenge, which stays valid
	// through the window after the one it was issued in.
	RegistrationWindow = 5 * time.Minute

	registrationDomain = "netbird-security-key-registration-v1"

	rpIDHashLen = sha256.Size
	// authDataMinLen is the length of authenticator data without credential or extensions:
	// rpIdHash, flags and signature counter.
	authDataMinLen = rpIDHashLen + 1 + 4
)

// Algorithms are the COSE algorithms accepted for credentials, in order of preference (ES256, EdDSA).
var Algorithms = []int{int(webauthncose.AlgES256), int(webauthncose.AlgEdDSA)}

var (
	//go:embed roots.pem
	rootsPEM []byte
	//go:embed intermediates.pem
	intermediatesPEM []byte
	//go:embed issuers.pem
	issuersPEM []byte

	yubicoPools = sync.OnceValues(func() (*x509.CertPool, *x509.CertPool) {
		return mustPool(rootsPEM), mustPool(intermediatesPEM)
	})
	yubicoIssuers = sync.OnceValue(func() []*x509.Certificate {
		return mustCerts(issuersPEM)
	})
)

var (
	// ErrChallengeInvalid reports a registration challenge that was not issued for this
	// account, user and relying party, or has expired.
	ErrChallengeInvalid = errors.New("security key registration challenge is invalid")
	// ErrRegistrationInvalid reports client or authenticator data that cannot be accepted.
	ErrRegistrationInvalid = errors.New("security key registration is invalid")
	// ErrAttestationInvalid reports an attestation that cannot be parsed or verified.
	ErrAttestationInvalid = errors.New("security key attestation is invalid")
	// ErrAttestationUntrusted reports an attestation that does not chain to a Yubico root.
	ErrAttestationUntrusted = errors.New("security key attestation does not chain to a Yubico root")
	// ErrUnsupportedKey reports a credential key of an algorithm not in Algorithms.
	ErrUnsupportedKey = errors.New("security key algorithm is not supported")
	// ErrSignatureInvalid reports an assertion the registered credential did not make.
	ErrSignatureInvalid = errors.New("security key signature is invalid")
)

// Credential is a registered security key credential.
type Credential struct {
	// ID is the credential ID.
	ID []byte
	// PublicKey is the COSE_Key from the attested credential data.
	PublicKey []byte
	RPID      string
	AAGUID    []byte
	// SignCount is the signature counter at registration, zero for authenticators without one.
	SignCount uint32
}

// Proof is a FIDO2 assertion of a credential over a management nonce.
type Proof = keyproof.Proof

// Verifier issues security key challenges and verifies the answers to them.
type Verifier struct {
	challenger    *certposture.Challenger
	registrations *certposture.Challenger
	roots         *x509.CertPool
	intermediates *x509.CertPool
	// issuers are the CAs that issue FIDO attestation certificates; the same roots also
	// issue attestation certificates for other applets of the key.
	issuers []*x509.Certificate
}

// NewVerifier returns a Verifier whose challenges are derived from secret. Every management
// instance must share the secret so any of them verifies a challenge another issued.
func NewVerifier(secret []byte) *Verifier {
	roots, intermediates := yubicoPools()
	return &Verifier{
		challenger:    certposture.NewChallengerWithWindow(secret, ChallengeWindow),
		registrations: certposture.NewChallengerWithWindow(secret, RegistrationWindow),
		roots:         roots,
		intermediates: intermediates,
		issuers:       yubicoIssuers(),
	}
}

// Nonce returns the nonce for peerKey in the window of now.
func (v *Verifier) Nonce(peerKey []byte, now time.Time) []byte {
	return v.challenger.Nonce(peerKey, now)
}

// Verify verifies a proof made with cred for peerKey and returns when it was proven
// (start of the nonce window) and the signature counter it was signed with.
func (v *Verifier) Verify(proof Proof, cred Credential, peerKey []byte, now time.Time) (time.Time, uint32, error) {
	if err := v.challenger.VerifyNonce(proof.Nonce, peerKey, now); err != nil {
		return time.Time{}, 0, err
	}
	if !bytes.Equal(proof.CredentialID, cred.ID) {
		return time.Time{}, 0, fmt.Errorf("%w: proof is for another credential", ErrSignatureInvalid)
	}
	if !matchesRPID(proof.AuthenticatorData, cred.RPID) {
		return time.Time{}, 0, fmt.Errorf("%w: proof is for another relying party", ErrSignatureInvalid)
	}
	key, err := parsePublicKey(cred.PublicKey)
	if err != nil {
		return time.Time{}, 0, err
	}
	signed := slices.Concat(proof.AuthenticatorData, keyproof.Digest(proof.Nonce, peerKey))
	valid, err := webauthncose.VerifySignature(key, signed, proof.Signature)
	if err != nil || !valid {
		return time.Time{}, 0, ErrSignatureInvalid
	}
	signCount, err := SignCount(proof.AuthenticatorData)
	if err != nil {
		return time.Time{}, 0, fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
	}
	return v.challenger.IssuedAt(proof.Nonce), signCount, nil
}

// SignCount returns the signature counter of WebAuthn authenticator data.
func SignCount(authData []byte) (uint32, error) {
	if len(authData) < authDataMinLen {
		return 0, fmt.Errorf("authenticator data of %d bytes is truncated", len(authData))
	}
	return binary.BigEndian.Uint32(authData[rpIDHashLen+1:]), nil
}

func matchesRPID(authData []byte, rpID string) bool {
	if len(authData) < authDataMinLen {
		return false
	}
	hash := sha256.Sum256([]byte(rpID))
	return bytes.Equal(authData[:rpIDHashLen], hash[:])
}

// parsePublicKey parses a COSE_Key and requires its key type to match an accepted algorithm.
func parsePublicKey(coseKey []byte) (any, error) {
	key, err := webauthncose.ParsePublicKey(coseKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsupportedKey, err)
	}
	switch k := key.(type) {
	case webauthncose.EC2PublicKeyData:
		if k.Algorithm == int64(webauthncose.AlgES256) && k.Curve == int64(webauthncose.P256) {
			return k, nil
		}
	case webauthncose.OKPPublicKeyData:
		if k.Algorithm == int64(webauthncose.AlgEdDSA) {
			return k, nil
		}
	}
	return nil, ErrUnsupportedKey
}

func mustPool(data []byte) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, cert := range mustCerts(data) {
		pool.AddCert(cert)
	}
	return pool
}

func mustCerts(data []byte) []*x509.Certificate {
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return certs
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			panic(fmt.Sprintf("embedded Yubico certificate: %v", err))
		}
		certs = append(certs, cert)
	}
}
