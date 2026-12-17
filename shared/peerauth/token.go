// Package peerauth authenticates peers to Signal and Relay: Management issues a token bound to
// the peer's keys, and the peer proves possession of its signing key on every connection.
package peerauth

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// AlgoMLDSA44Ed25519 is the only token algorithm. 1 is the legacy HMAC token and 2 the retired
// Ed25519 token.
const AlgoMLDSA44Ed25519 Algo = 3

const (
	tokenContext = "netbird-peer-auth-token-v1" //nolint:gosec // G101: domain separation label, not a credential

	sizeAlgo    = 1
	sizeKeyID   = 4
	sizeExpiry  = 8
	payloadSize = sizeKeyID + sizeExpiry + wgtypes.KeyLen + PublicKeySize
	tokenSize   = sizeAlgo + SignatureSize + payloadSize
)

var (
	ErrMalformedToken  = errors.New("malformed token")
	ErrAlgoNotAccepted = errors.New("token algorithm not accepted by this verifier")
	ErrUnknownKeyID    = errors.New("unknown token key id")
	ErrBadTokenSig     = errors.New("invalid token signature")
	ErrTokenExpired    = errors.New("token expired")
	ErrKeyConfig       = errors.New("token verifier needs Management public keys of valid size, each under its derived key ID")
)

// Algo is the algorithm Management signs the token with.
type Algo byte

// KeyID identifies the Management key that signed a token. It is derived from the public key, so
// verifiers pick the key without configuring IDs and rotated keys never share one.
type KeyID uint32

// Token is the content Management vouches for: the peer's WireGuard key and its signing key.
type Token struct {
	Algo    Algo
	KeyID   KeyID
	Expiry  time.Time
	WGPub   wgtypes.Key
	AuthPub *PublicKey
}

// TokenKeys holds the Management public keys a verifier checks tokens with. Verifiers hold no
// secret, so no Relay or Signal can mint a token.
type TokenKeys struct {
	// ByID maps each accepted Management public key by its ID; build it with NewTokenKeys.
	ByID map[KeyID]*PublicKey
}

// NewTokenKeys returns verifier keys accepting tokens signed by any of the given Management
// public keys, refusing keys whose IDs collide.
func NewTokenKeys(pubs []*PublicKey) (TokenKeys, error) {
	keys := make(map[KeyID]*PublicKey, len(pubs))
	for _, pub := range pubs {
		if pub == nil {
			return TokenKeys{}, fmt.Errorf("no public key: %w", ErrKeyConfig)
		}
		id := pub.ID()
		if _, ok := keys[id]; ok {
			return TokenKeys{}, fmt.Errorf("duplicate or colliding public key, key id %d: %w", id, ErrKeyConfig)
		}
		keys[id] = pub
	}
	return TokenKeys{ByID: keys}, nil
}

// IssueToken signs the token with Management's private key.
func IssueToken(priv *PrivateKey, t Token) ([]byte, error) {
	if priv == nil || priv.pub == nil {
		return nil, errors.New("no signing key")
	}
	if t.AuthPub == nil || len(t.AuthPub.raw) != PublicKeySize {
		return nil, errors.New("no auth public key")
	}
	t.Algo = AlgoMLDSA44Ed25519
	t.KeyID = priv.Public().ID()

	buf := make([]byte, tokenSize)
	buf[0] = byte(t.Algo)
	payload := buf[sizeAlgo+SignatureSize:]
	binary.BigEndian.PutUint32(payload, uint32(t.KeyID))
	binary.BigEndian.PutUint64(payload[sizeKeyID:], uint64(t.Expiry.Unix()))
	copy(payload[sizeKeyID+sizeExpiry:], t.WGPub[:])
	copy(payload[sizeKeyID+sizeExpiry+wgtypes.KeyLen:], t.AuthPub.raw)

	sig, err := priv.sign(tokenSignedMessage(payload), []byte(tokenContext))
	if err != nil {
		return nil, err
	}
	copy(buf[sizeAlgo:], sig)
	return buf, nil
}

// KeyIDs returns the IDs of the accepted keys in ascending order, for logging.
func (k TokenKeys) KeyIDs() []KeyID {
	ids := make([]KeyID, 0, len(k.ByID))
	for id := range k.ByID {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// Validate refuses key material that would make verification panic or never match a token.
func (k TokenKeys) Validate() error {
	if len(k.ByID) == 0 {
		return ErrKeyConfig
	}
	for id, pub := range k.ByID {
		if pub == nil || pub.mldsa == nil || pub.ID() != id {
			return ErrKeyConfig
		}
	}
	return nil
}

// VerifyToken checks the token against the verifier keys and its expiry.
func VerifyToken(raw []byte, keys TokenKeys, now time.Time) (*Token, error) {
	if err := keys.Validate(); err != nil {
		return nil, err
	}
	if len(raw) < sizeAlgo {
		return nil, ErrMalformedToken
	}
	if algo := Algo(raw[0]); algo != AlgoMLDSA44Ed25519 {
		return nil, fmt.Errorf("%d: %w", algo, ErrAlgoNotAccepted)
	}
	if len(raw) != tokenSize {
		return nil, ErrMalformedToken
	}

	sig := raw[sizeAlgo : sizeAlgo+SignatureSize]
	payload := raw[sizeAlgo+SignatureSize:]
	keyID := KeyID(binary.BigEndian.Uint32(payload))

	pub, ok := keys.ByID[keyID]
	if !ok {
		return nil, fmt.Errorf("%d: %w", keyID, ErrUnknownKeyID)
	}
	if !pub.verify(tokenSignedMessage(payload), sig, []byte(tokenContext)) {
		return nil, ErrBadTokenSig
	}
	t, err := parsePayload(payload)
	if err != nil {
		return nil, err
	}
	if !now.Before(t.Expiry) {
		return nil, ErrTokenExpired
	}
	return t, nil
}

func parsePayload(p []byte) (*Token, error) {
	authPub, err := NewPublicKey(p[sizeKeyID+sizeExpiry+wgtypes.KeyLen:])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedToken, err)
	}
	t := &Token{
		Algo:    AlgoMLDSA44Ed25519,
		KeyID:   KeyID(binary.BigEndian.Uint32(p)),
		Expiry:  time.Unix(int64(binary.BigEndian.Uint64(p[sizeKeyID:])), 0),
		AuthPub: authPub,
	}
	copy(t.WGPub[:], p[sizeKeyID+sizeExpiry:])
	return t, nil
}

func tokenSignedMessage(payload []byte) []byte {
	msg := make([]byte, 0, sizeAlgo+len(payload))
	msg = append(msg, byte(AlgoMLDSA44Ed25519))
	return append(msg, payload...)
}
