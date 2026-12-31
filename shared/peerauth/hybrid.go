package peerauth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
)

// Sizes of the ML-DSA-44 + Ed25519 composite of RFC 10073.
const (
	SeedSize      = mldsa.PrivateKeySize + ed25519.SeedSize
	PublicKeySize = mldsa.MLDSA44PublicKeySize + ed25519.PublicKeySize
	SignatureSize = mldsa.MLDSA44SignatureSize + ed25519.SignatureSize
)

const (
	compositePrefix = "CompositeAlgorithmSignatures2025"
	compositeLabel  = "COMPSIG-MLDSA44-Ed25519-SHA512"
	maxContextSize  = 255
)

// oidMLDSA44Ed25519 is id-MLDSA44-Ed25519-SHA512.
var oidMLDSA44Ed25519 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 39}

// PrivateKey is an ML-DSA-44 + Ed25519 composite signing key (RFC 10073).
type PrivateKey struct {
	seed  []byte
	mldsa *mldsa.PrivateKey
	ed    ed25519.PrivateKey
	pub   *PublicKey
}

// PublicKey is an ML-DSA-44 + Ed25519 composite public key (RFC 10073).
type PublicKey struct {
	raw   []byte
	mldsa *mldsa.PublicKey
	ed    ed25519.PublicKey
}

// GenerateKey returns a new random key.
func GenerateKey() (*PrivateKey, error) {
	ml, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, err
	}
	_, ed, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	return NewPrivateKey(append(ml.Bytes(), ed.Seed()...))
}

// NewPrivateKey returns the key of a seed: the ML-DSA-44 seed followed by the Ed25519 seed.
func NewPrivateKey(seed []byte) (*PrivateKey, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("seed size %d, want %d", len(seed), SeedSize)
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, err
	}
	ed := ed25519.NewKeyFromSeed(seed[mldsa.PrivateKeySize:])
	pub, err := NewPublicKey(append(ml.PublicKey().Bytes(), ed.Public().(ed25519.PublicKey)...))
	if err != nil {
		return nil, err
	}
	return &PrivateKey{seed: bytes.Clone(seed), mldsa: ml, ed: ed, pub: pub}, nil
}

// Seed returns the seed the key was created from.
func (k *PrivateKey) Seed() []byte {
	return bytes.Clone(k.seed)
}

// Public returns the public key.
func (k *PrivateKey) Public() *PublicKey {
	return k.pub
}

// NewPublicKey parses a public key: the ML-DSA-44 key followed by the Ed25519 key.
func NewPublicKey(raw []byte) (*PublicKey, error) {
	if len(raw) != PublicKeySize {
		return nil, fmt.Errorf("public key size %d, want %d", len(raw), PublicKeySize)
	}
	ml, err := mldsa.NewPublicKey(mldsa.MLDSA44(), raw[:mldsa.MLDSA44PublicKeySize])
	if err != nil {
		return nil, err
	}
	raw = bytes.Clone(raw)
	return &PublicKey{raw: raw, mldsa: ml, ed: ed25519.PublicKey(raw[mldsa.MLDSA44PublicKeySize:])}, nil
}

// Bytes returns the encoded key.
func (k *PublicKey) Bytes() []byte {
	return bytes.Clone(k.raw)
}

// ID returns the key ID, derived from the key's SHA-256 digest.
func (k *PublicKey) ID() KeyID {
	sum := sha256.Sum256(k.raw)
	return KeyID(binary.BigEndian.Uint32(sum[:]))
}

func (k *PrivateKey) sign(msg, ctx []byte) ([]byte, error) {
	if k == nil || k.mldsa == nil {
		return nil, errors.New("no signing key")
	}
	m, err := messageRepresentative(msg, ctx)
	if err != nil {
		return nil, err
	}
	sig, err := k.mldsa.Sign(nil, m, &mldsa.Options{Context: compositeLabel})
	if err != nil {
		return nil, err
	}
	return append(sig, ed25519.Sign(k.ed, m)...), nil
}

func (k *PublicKey) verify(msg, sig, ctx []byte) bool {
	if k == nil || k.mldsa == nil || len(sig) != SignatureSize {
		return false
	}
	m, err := messageRepresentative(msg, ctx)
	if err != nil {
		return false
	}
	if err := mldsa.Verify(k.mldsa, m, sig[:mldsa.MLDSA44SignatureSize], &mldsa.Options{Context: compositeLabel}); err != nil {
		return false
	}
	return ed25519.Verify(k.ed, m, sig[mldsa.MLDSA44SignatureSize:])
}

// messageRepresentative returns M' of RFC 10073 section 2.2.
func messageRepresentative(msg, ctx []byte) ([]byte, error) {
	if len(ctx) > maxContextSize {
		return nil, fmt.Errorf("context size %d, max %d", len(ctx), maxContextSize)
	}
	digest := sha512.Sum512(msg)
	m := make([]byte, 0, len(compositePrefix)+len(compositeLabel)+1+len(ctx)+len(digest))
	m = append(m, compositePrefix...)
	m = append(m, compositeLabel...)
	m = append(m, byte(len(ctx)))
	m = append(m, ctx...)
	return append(m, digest[:]...), nil
}

type pkcs8 struct {
	Version    int
	Algo       pkix.AlgorithmIdentifier
	PrivateKey []byte
}

func (k *PrivateKey) marshalPKCS8() ([]byte, error) {
	if k == nil {
		return nil, errors.New("no signing key")
	}
	return asn1.Marshal(pkcs8{
		Algo:       pkix.AlgorithmIdentifier{Algorithm: oidMLDSA44Ed25519},
		PrivateKey: k.seed,
	})
}

func parsePKCS8(der []byte) (*PrivateKey, error) {
	var p pkcs8
	rest, err := asn1.Unmarshal(der, &p)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS#8: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("trailing data after PKCS#8")
	}
	if p.Version != 0 {
		return nil, fmt.Errorf("PKCS#8 version %d, want 0", p.Version)
	}
	if !p.Algo.Algorithm.Equal(oidMLDSA44Ed25519) || len(p.Algo.Parameters.FullBytes) != 0 {
		return nil, fmt.Errorf("key algorithm %v, want %v", p.Algo.Algorithm, oidMLDSA44Ed25519)
	}
	return NewPrivateKey(p.PrivateKey)
}
