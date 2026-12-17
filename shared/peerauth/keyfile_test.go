package peerauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// opensslKeyPEM was written by `openssl genpkey -algorithm ed25519`, the signing key format
// before the ML-DSA-44 + Ed25519 key.
const opensslKeyPEM = `-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIA5nRdTx3a75pWVM+BenOvuWHyxI7/x3KUAQgz+mvdYG
-----END PRIVATE KEY-----
`

func TestParseSigningKeyPEM(t *testing.T) {
	t.Run("RFC 10073 key", func(t *testing.T) {
		v := loadRFCVector(t)
		key, err := ParseSigningKeyPEM(pem.EncodeToMemory(&pem.Block{Type: pemTypePrivateKey, Bytes: v.SKPKCS8}))
		require.NoError(t, err)
		assert.Equal(t, v.PK, key.Public().Bytes(), "public key of the RFC key")
	})

	t.Run("round trip", func(t *testing.T) {
		priv, err := GenerateKey()
		require.NoError(t, err)
		data, err := MarshalSigningKeyPEM(priv)
		require.NoError(t, err)
		key, err := ParseSigningKeyPEM(data)
		require.NoError(t, err)
		assert.Equal(t, priv.Seed(), key.Seed(), "the parsed key must be the encoded key")
	})

	t.Run("no key", func(t *testing.T) {
		_, err := MarshalSigningKeyPEM(nil)
		assert.Error(t, err, "a nil key must be an error, not a panic")
	})

	t.Run("openssl Ed25519 key", func(t *testing.T) {
		_, err := ParseSigningKeyPEM([]byte(opensslKeyPEM))
		assert.ErrorIs(t, err, ErrEd25519Key, "an Ed25519 key must be refused with the reason")
	})

	priv, err := GenerateKey()
	require.NoError(t, err)
	der, err := priv.marshalPKCS8()
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)

	for name, data := range map[string][]byte{
		"not PEM":          []byte("not a key"),
		"wrong block type": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}),
		"not PKCS#8":       pem.EncodeToMemory(&pem.Block{Type: pemTypePrivateKey, Bytes: []byte("junk")}),
		"ECDSA":            pkcs8PEM(t, ecKey),
		"ML-DSA-44 alone":  pkcs8PEM(t, mlKey),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseSigningKeyPEM(data)
			assert.Error(t, err, "only a PEM PKCS#8 ML-DSA-44 + Ed25519 private key may be accepted")
			assert.NotErrorIs(t, err, ErrEd25519Key, "not an Ed25519 key")
		})
	}
}

func TestCreateSigningKeyFile(t *testing.T) {
	t.Run("new file", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "keys")
		path := filepath.Join(dir, "peer_auth.pem")
		key, err := CreateSigningKeyFile(context.Background(), path)
		require.NoError(t, err)

		// Windows has no Unix permission bits.
		if runtime.GOOS != "windows" {
			info, err := os.Stat(path)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "the private key must be readable by the owner only")
		}
		loaded, err := LoadSigningKeyFile(path)
		require.NoError(t, err, "the key must load as Management loads it")
		assert.Equal(t, key.Seed(), loaded.Seed(), "the file must hold the returned key")

		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Len(t, entries, 1, "no temporary file may be left next to the key")
	})

	t.Run("existing file is kept", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "peer_auth.pem")
		require.NoError(t, os.WriteFile(path, []byte("existing"), 0o600))

		_, err := CreateSigningKeyFile(context.Background(), path)
		assert.ErrorIs(t, err, fs.ErrExist, "an existing file must be refused")
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, "existing", string(data), "an existing file must never be replaced")
	})

	t.Run("cancelled write leaves no file", func(t *testing.T) {
		dir := t.TempDir()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := CreateSigningKeyFile(ctx, filepath.Join(dir, "peer_auth.pem"))
		assert.ErrorIs(t, err, context.Canceled)
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Empty(t, entries, "a write that did not finish must leave no file")
	})

	t.Run("parent is not a directory", func(t *testing.T) {
		notADir := filepath.Join(t.TempDir(), "file")
		require.NoError(t, os.WriteFile(notADir, nil, 0o600))
		_, err := CreateSigningKeyFile(context.Background(), filepath.Join(notADir, "peer_auth.pem"))
		assert.Error(t, err)
	})
}

func pkcs8PEM(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: pemTypePrivateKey, Bytes: der})
}

func TestParsePublicKeys(t *testing.T) {
	oldPriv, err := GenerateKey()
	require.NoError(t, err)
	newPriv, err := GenerateKey()
	require.NoError(t, err)
	oldPub, newPub := oldPriv.Public(), newPriv.Public()
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	b64 := base64.StdEncoding.EncodeToString

	keys, err := ParsePublicKeys([]string{b64(oldPub.Bytes()), b64(newPub.Bytes())})
	require.NoError(t, err)
	assert.ElementsMatch(t, []KeyID{oldPub.ID(), newPub.ID()}, keys.KeyIDs(), "both keys of a rotation must be accepted")
	assert.NoError(t, keys.Validate(), "each key must be filed under its derived id")

	_, err = ParsePublicKeys([]string{b64(edPub)})
	assert.ErrorIs(t, err, ErrEd25519Key, "an Ed25519 key must be refused with the reason")

	for name, in := range map[string][]string{
		"not base64": {"not base64!"},
		"wrong size": {b64([]byte("short"))},
		"duplicate":  {b64(oldPub.Bytes()), b64(oldPub.Bytes())},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParsePublicKeys(in)
			assert.Error(t, err, "an unusable public key list must be refused")
		})
	}
}
