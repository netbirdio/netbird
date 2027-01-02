package encryption

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/salsa20/salsa"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// lowOrderKeys are X25519 public keys of small order: the scalar multiplication with any
// private key lands on the identity, so the box shared key would be a constant anyone
// can compute. The list is the one libsodium rejects.
var lowOrderKeys = []string{
	"0000000000000000000000000000000000000000000000000000000000000000",
	"0100000000000000000000000000000000000000000000000000000000000000",
	"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
	"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
}

func lowOrderKey(t *testing.T, s string) wgtypes.Key {
	t.Helper()
	raw, err := hex.DecodeString(s)
	require.NoError(t, err)
	key, err := wgtypes.NewKey(raw)
	require.NoError(t, err)
	return key
}

// The shared key must stay byte-identical to box.Precompute, so peers running older
// clients and Management keep interoperating.
func TestPrecomputeMatchesBox(t *testing.T) {
	for i := 0; i < 32; i++ {
		priv, _ := newKeyPair(t)
		_, peerPub := newKeyPair(t)

		var want [32]byte
		box.Precompute(&want, (*[32]byte)(&peerPub), (*[32]byte)(&priv))

		got, err := precompute(peerPub, priv)
		require.NoError(t, err)
		assert.Equal(t, want, *got, "shared key must match box.Precompute")
	}
}

// Without the check, every low-order key gives the same box key whatever our private
// key is, so a party that distributes such a key could read and forge the messages.
func TestLowOrderPeerKeyRefused(t *testing.T) {
	priv, _ := newKeyPair(t)
	msg := []byte("offer")

	for _, s := range lowOrderKeys {
		t.Run(s[:8], func(t *testing.T) {
			bad := lowOrderKey(t, s)

			_, err := Encrypt(msg, bad, priv)
			assert.Error(t, err, "Encrypt must refuse a low-order peer key")

			// X25519 with a low-order point gives an all-zero secret whatever the private
			// key, so the attacker knows the box key and forges a message that claims to
			// come from the low-order key.
			var constant [32]byte
			salsa.HSalsa20(&constant, &[16]byte{}, &constant, &salsa.Sigma)
			nonce, err := genNonce()
			require.NoError(t, err)
			sealed := box.SealAfterPrecomputation(nonce[:], msg, nonce, &constant)

			_, err = Decrypt(sealed, bad, priv)
			assert.Error(t, err, "Decrypt must refuse a message forged with the constant key")

			cache := NewSharedKeyCache(priv)
			_, err = cache.Encrypt(msg, bad)
			assert.Error(t, err, "cached Encrypt must refuse a low-order peer key")
			_, err = cache.Decrypt(sealed, bad)
			assert.Error(t, err, "cached Decrypt must refuse a low-order peer key")
			_, cached := cache.cached(bad)
			assert.False(t, cached, "a refused key must not be cached")
		})
	}
}
