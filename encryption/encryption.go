package encryption

import (
	"crypto/rand"
	"fmt"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/salsa20/salsa"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const nonceSize = 24

// A set of tools to encrypt/decrypt messages being sent through the Signal Exchange Service or Management Service
// These tools use Golang crypto package (Curve25519, XSalsa20 and Poly1305 to encrypt and authenticate)
// Wireguard keys are used for encryption

// Encrypt encrypts a message using local Wireguard private key and remote peer's public key.
func Encrypt(msg []byte, peerPublicKey wgtypes.Key, privateKey wgtypes.Key) ([]byte, error) {
	shared, err := precompute(peerPublicKey, privateKey)
	if err != nil {
		return nil, err
	}
	nonce, err := genNonce()
	if err != nil {
		return nil, err
	}
	return box.SealAfterPrecomputation(nonce[:], msg, nonce, shared), nil
}

// Decrypt decrypts a message that has been encrypted by the remote peer using Wireguard private key and remote peer's public key.
func Decrypt(encryptedMsg []byte, peerPublicKey wgtypes.Key, privateKey wgtypes.Key) ([]byte, error) {
	nonce, err := genNonce()
	if err != nil {
		return nil, err
	}
	if len(encryptedMsg) < nonceSize {
		return nil, fmt.Errorf("invalid encrypted message length")
	}
	copy(nonce[:], encryptedMsg[:nonceSize])
	shared, err := precompute(peerPublicKey, privateKey)
	if err != nil {
		return nil, err
	}
	opened, ok := box.OpenAfterPrecomputation(nil, encryptedMsg[nonceSize:], nonce, shared)
	if !ok {
		return nil, fmt.Errorf("failed to decrypt message from peer %s", peerPublicKey.String())
	}

	return opened, nil
}

// precompute derives the same shared key as box.Precompute (X25519, then HSalsa20) and
// refuses a low-order peer key, whose shared secret would not depend on our private key.
// curve25519.X25519 reports that case as an error; box.Precompute returns a constant key
// before golang.org/x/crypto v0.60.0 and panics from then on, so it can't be used here.
func precompute(peerPublicKey, privateKey wgtypes.Key) (*[32]byte, error) {
	secret, err := curve25519.X25519(privateKey[:], peerPublicKey[:])
	if err != nil {
		return nil, fmt.Errorf("derive shared key with peer %s: %w", peerPublicKey.String(), err)
	}
	shared := new([32]byte)
	copy(shared[:], secret)
	salsa.HSalsa20(shared, &[16]byte{}, shared, &salsa.Sigma)
	return shared, nil
}

// Generates nonce of size 24
func genNonce() (*[nonceSize]byte, error) {
	var nonce [nonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	return &nonce, nil
}
