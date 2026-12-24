package encryption

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"

	"golang.org/x/crypto/nacl/box"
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

// lowOrderBoxKey is the box key every low-order peer key produces: X25519 yields all
// zeros for any private key, so the key is a constant anyone can compute.
var lowOrderBoxKey = func() [32]byte {
	var key, zeroPeer, anyPriv [32]byte
	anyPriv[0] = 1
	box.Precompute(&key, &zeroPeer, &anyPriv)
	return key
}()

// precompute derives the box shared key with box.Precompute and refuses a low-order peer
// key, whose box key would be independent of our private key.
func precompute(peerPublicKey, privateKey wgtypes.Key) (*[32]byte, error) {
	shared := new([32]byte)
	box.Precompute(shared, (*[32]byte)(&peerPublicKey), (*[32]byte)(&privateKey))
	if subtle.ConstantTimeCompare(shared[:], lowOrderBoxKey[:]) == 1 {
		return nil, fmt.Errorf("derive shared key with peer %s: low-order public key", peerPublicKey.String())
	}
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
