package peerauth

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const pemTypePrivateKey = "PRIVATE KEY"

// ErrEd25519Key is returned for an Ed25519 key where an ML-DSA-44 + Ed25519 key is expected.
var ErrEd25519Key = errors.New("Ed25519 key, peer auth takes ML-DSA-44 + Ed25519 keys from peer-auth-keygen")

// CreateSigningKeyFile generates Management's signing key and writes it to path, which must not
// exist yet.
func CreateSigningKeyFile(path string) (*PrivateKey, error) {
	key, err := GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("generate peer auth signing key: %w", err)
	}
	data, err := MarshalSigningKeyPEM(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create peer auth signing key directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create peer auth signing key: %w", err)
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
		return nil, fmt.Errorf("write peer auth signing key: %w", err)
	}
	return key, nil
}

// LoadSigningKeyFile reads Management's signing key from a PEM PKCS#8 file.
func LoadSigningKeyFile(path string) (*PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read peer auth signing key: %w", err)
	}
	key, err := ParseSigningKeyPEM(data)
	if err != nil {
		return nil, fmt.Errorf("parse peer auth signing key %s: %w", path, err)
	}
	return key, nil
}

// MarshalSigningKeyPEM encodes Management's signing key as a PEM PKCS#8 block, the format
// ParseSigningKeyPEM reads.
func MarshalSigningKeyPEM(key *PrivateKey) ([]byte, error) {
	der, err := key.marshalPKCS8()
	if err != nil {
		return nil, fmt.Errorf("marshal PKCS#8: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: pemTypePrivateKey, Bytes: der}), nil
}

// ParseSigningKeyPEM parses Management's signing key from a PEM PKCS#8 block.
func ParseSigningKeyPEM(data []byte) (*PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	if block.Type != pemTypePrivateKey {
		return nil, fmt.Errorf("PEM block %q, want %q", block.Type, pemTypePrivateKey)
	}
	key, err := parsePKCS8(block.Bytes)
	if err != nil && isEd25519PKCS8(block.Bytes) {
		return nil, ErrEd25519Key
	}
	return key, err
}

func isEd25519PKCS8(der []byte) bool {
	key, err := x509.ParsePKCS8PrivateKey(der)
	_, ok := key.(ed25519.PrivateKey)
	return err == nil && ok
}

// ParsePublicKeys builds verifier keys from base64 Management public keys, as Management logs
// them. Several keys let a verifier accept tokens of the old and the new key during a rotation.
func ParsePublicKeys(b64Keys []string) (TokenKeys, error) {
	pubs := make([]*PublicKey, 0, len(b64Keys))
	for i, s := range b64Keys {
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return TokenKeys{}, fmt.Errorf("decode public key %d: %w", i, err)
		}
		if len(raw) == ed25519.PublicKeySize {
			return TokenKeys{}, fmt.Errorf("public key %d: %w", i, ErrEd25519Key)
		}
		pub, err := NewPublicKey(raw)
		if err != nil {
			return TokenKeys{}, fmt.Errorf("public key %d: %w", i, err)
		}
		pubs = append(pubs, pub)
	}
	return NewTokenKeys(pubs)
}
