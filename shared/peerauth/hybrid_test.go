package peerauth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rfcVector is the id-MLDSA44-Ed25519-SHA512 test vector of RFC 10073 Appendix E.
type rfcVector struct {
	M            []byte `json:"m"`
	Ctx          []byte `json:"ctx"`
	PK           []byte `json:"pk"`
	SK           []byte `json:"sk"`
	SKPKCS8      []byte `json:"sk_pkcs8"`
	S            []byte `json:"s"`
	SWithContext []byte `json:"sWithContext"`
}

func loadRFCVector(t *testing.T) rfcVector {
	t.Helper()
	raw, err := os.ReadFile("testdata/rfc10073_mldsa44_ed25519.json")
	require.NoError(t, err)
	var v rfcVector
	require.NoError(t, json.Unmarshal(raw, &v))
	return v
}

func TestHybrid_RFC10073Vector(t *testing.T) {
	v := loadRFCVector(t)

	priv, err := NewPrivateKey(v.SK)
	require.NoError(t, err)
	assert.Equal(t, v.PK, priv.Public().Bytes(), "public key derived from the RFC seed")

	pub, err := NewPublicKey(v.PK)
	require.NoError(t, err)
	assert.True(t, pub.verify(v.M, v.S, nil), "RFC signature without context")
	assert.True(t, pub.verify(v.M, v.SWithContext, v.Ctx), "RFC signature with context")
	assert.False(t, pub.verify(v.M, v.S, v.Ctx), "RFC signature under another context")

	der, err := priv.marshalPKCS8()
	require.NoError(t, err)
	assert.Equal(t, v.SKPKCS8, der, "PKCS#8 encoding of the RFC key")

	parsed, err := parsePKCS8(v.SKPKCS8)
	require.NoError(t, err)
	assert.Equal(t, v.SK, parsed.Seed(), "seed of the RFC PKCS#8 key")
}

func TestHybrid_SignVerify(t *testing.T) {
	priv, err := GenerateKey()
	require.NoError(t, err)
	pub := priv.Public()
	msg, ctx := []byte("message"), []byte("context")

	sig, err := priv.sign(msg, ctx)
	require.NoError(t, err)
	require.Len(t, sig, SignatureSize)
	assert.True(t, pub.verify(msg, sig, ctx), "own signature")

	assert.False(t, pub.verify([]byte("other message"), sig, ctx), "other message")
	assert.False(t, pub.verify(msg, sig, nil), "other context")
	assert.False(t, pub.verify(msg, sig[:SignatureSize-1], ctx), "truncated signature")
	assert.False(t, pub.verify(msg, append(bytes.Clone(sig), 0), ctx), "extended signature")

	// Each half is checked: a valid other half does not carry a corrupted one.
	for name, i := range map[string]int{"ML-DSA-44": 0, "Ed25519": mldsa.MLDSA44SignatureSize} {
		bad := bytes.Clone(sig)
		bad[i] ^= 1
		assert.False(t, pub.verify(msg, bad, ctx), "signature with a corrupted %s half", name)
	}

	other, err := GenerateKey()
	require.NoError(t, err)
	assert.NotEqual(t, pub.Bytes(), other.Public().Bytes(), "two generated keys")
	assert.False(t, other.Public().verify(msg, sig, ctx), "signature checked with another key")

	_, err = priv.sign(msg, make([]byte, maxContextSize+1))
	assert.Error(t, err, "context over the maximum size")
}

func TestHybrid_RoundTrip(t *testing.T) {
	priv, err := GenerateKey()
	require.NoError(t, err)

	fromSeed, err := NewPrivateKey(priv.Seed())
	require.NoError(t, err)
	assert.Equal(t, priv.Public().Bytes(), fromSeed.Public().Bytes(), "key from the same seed")

	pub, err := NewPublicKey(priv.Public().Bytes())
	require.NoError(t, err)
	assert.Equal(t, priv.Public().ID(), pub.ID(), "key ID of the parsed public key")

	der, err := priv.marshalPKCS8()
	require.NoError(t, err)
	parsed, err := parsePKCS8(der)
	require.NoError(t, err)
	assert.Equal(t, priv.Seed(), parsed.Seed(), "seed through PKCS#8")
}

func TestHybrid_RefusesOtherKeys(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	ml, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)

	for name, seed := range map[string][]byte{
		"Ed25519 seed":   edPriv.Seed(),
		"ML-DSA-44 seed": ml.Bytes(),
		"one byte short": make([]byte, SeedSize-1),
		"one byte long":  make([]byte, SeedSize+1),
	} {
		_, err := NewPrivateKey(seed)
		assert.Error(t, err, name)
	}

	for name, raw := range map[string][]byte{
		"Ed25519 key":    edPub,
		"ML-DSA-44 key":  ml.PublicKey().Bytes(),
		"one byte short": make([]byte, PublicKeySize-1),
		"one byte long":  make([]byte, PublicKeySize+1),
	} {
		_, err := NewPublicKey(raw)
		assert.Error(t, err, name)
	}

	edDER, err := x509.MarshalPKCS8PrivateKey(edPriv)
	require.NoError(t, err)
	mlDER, err := x509.MarshalPKCS8PrivateKey(ml)
	require.NoError(t, err)
	shortDER, err := asn1.Marshal(pkcs8{
		Algo:       pkix.AlgorithmIdentifier{Algorithm: oidMLDSA44Ed25519},
		PrivateKey: make([]byte, SeedSize-1),
	})
	require.NoError(t, err)
	key, err := GenerateKey()
	require.NoError(t, err)
	v1DER, err := asn1.Marshal(pkcs8{
		Version:    1,
		Algo:       pkix.AlgorithmIdentifier{Algorithm: oidMLDSA44Ed25519},
		PrivateKey: key.seed,
	})
	require.NoError(t, err)
	v := loadRFCVector(t)

	for name, der := range map[string][]byte{
		"Ed25519 PKCS#8":   edDER,
		"ML-DSA-44 PKCS#8": mlDER,
		"short seed":       shortDER,
		"trailing data":    append(bytes.Clone(v.SKPKCS8), 0),
		"version 1":        v1DER,
	} {
		_, err := parsePKCS8(der)
		assert.Error(t, err, name)
	}
}
