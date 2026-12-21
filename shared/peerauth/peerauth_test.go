package peerauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/metadata"
)

type fixture struct {
	mgmtPriv ed25519.PrivateKey
	authPriv ed25519.PrivateKey
	wg       wgtypes.Key
	token    []byte
	verifier *Verifier
	now      time.Time
}

func newFixture(t *testing.T, svc Service) *fixture {
	t.Helper()
	mgmtPub, mgmtPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	authPub, authPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	wgPriv, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)

	now := time.Unix(1_800_000_000, 0)
	content := Token{Expiry: now.Add(time.Hour), WGPub: wgPriv.PublicKey(), AuthPub: authPub}
	f := &fixture{
		mgmtPriv: mgmtPriv,
		authPriv: authPriv,
		wg:       wgPriv.PublicKey(),
		now:      now,
		verifier: &Verifier{Service: svc, Hostnames: []string{"relay.netbird.io", "eu-1.relay.netbird.io"}, Skew: DefaultSkew},
	}
	f.token, err = IssueEd25519Token(mgmtPriv, content)
	require.NoError(t, err)
	f.verifier.Keys, err = NewEd25519Keys([]ed25519.PublicKey{mgmtPub})
	require.NoError(t, err)
	return f
}

func TestVerify_RelayRoundTrip(t *testing.T) {
	f := newFixture(t, ServiceRelay)

	p, err := SignProof(f.authPriv, ServiceRelay, f.token, "EU-1.Relay.NetBird.io.", f.now)
	require.NoError(t, err)
	ext, err := MarshalRelayExtension(p)
	require.NoError(t, err)

	// An unknown entry ahead of the proof must be skipped, as a newer client may add one.
	ext = append([]byte{0x7f, 0x00, 0x02, 0xaa, 0xbb}, ext...)
	got, err := UnmarshalRelayExtension(ext)
	require.NoError(t, err)

	tok, err := f.verifier.Verify(f.token, got, f.now.Add(30*time.Second))
	require.NoError(t, err)
	assert.Equal(t, f.wg, tok.WGPub, "token must carry the WireGuard key it was issued for")
	assert.Equal(t, Ed25519KeyID(f.mgmtPriv.Public().(ed25519.PublicKey)), tok.KeyID, "token must carry the ID of the signing key")
}

func TestVerify_SignalMetadataRoundTrip(t *testing.T) {
	f := newFixture(t, ServiceSignal)

	p, err := SignProof(f.authPriv, ServiceSignal, f.token, "relay.netbird.io", f.now)
	require.NoError(t, err)
	md := metadata.Pairs(MetadataPairs(f.token, p)...)

	token, got, err := FromMetadata(md)
	require.NoError(t, err)
	_, err = f.verifier.Verify(token, got, f.now)
	assert.NoError(t, err)
}

func TestVerify_Rejects(t *testing.T) {
	f := newFixture(t, ServiceRelay)
	sign := func(svc Service, token []byte, host string, ts time.Time) Proof {
		p, err := SignProof(f.authPriv, svc, token, host, ts)
		require.NoError(t, err)
		return p
	}
	otherPub, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	foreign, err := IssueEd25519Token(otherPriv, Token{Expiry: f.now.Add(time.Hour), WGPub: f.wg, AuthPub: otherPub})
	require.NoError(t, err)
	tampered := append([]byte(nil), f.token...)
	tampered[len(tampered)-1] ^= 1
	unknownKey := append([]byte(nil), f.token...)
	unknownKey[1+ed25519.SignatureSize+3] ^= 1
	// A token of another key relabeled with the known key ID: the signature gives it away.
	relabeled := append([]byte(nil), foreign...)
	copy(relabeled[1+ed25519.SignatureSize:], f.token[1+ed25519.SignatureSize:1+ed25519.SignatureSize+sizeKeyID])

	tests := []struct {
		name  string
		token []byte
		proof Proof
		now   time.Time
		want  error
	}{
		{"expired token", f.token, sign(ServiceRelay, f.token, "relay.netbird.io", f.now.Add(time.Hour)), f.now.Add(time.Hour), ErrTokenExpired},
		{"token signed by another key", foreign, sign(ServiceRelay, foreign, "relay.netbird.io", f.now), f.now, ErrUnknownKeyID},
		{"token of another key with the known key id", relabeled, sign(ServiceRelay, relabeled, "relay.netbird.io", f.now), f.now, ErrBadTokenSig},
		{"tampered token", tampered, sign(ServiceRelay, tampered, "relay.netbird.io", f.now), f.now, ErrBadTokenSig},
		{"unknown key id", unknownKey, sign(ServiceRelay, unknownKey, "relay.netbird.io", f.now), f.now, ErrUnknownKeyID},
		{"truncated token", f.token[:10], sign(ServiceRelay, f.token[:10], "relay.netbird.io", f.now), f.now, ErrMalformedToken},
		{"stale proof", f.token, sign(ServiceRelay, f.token, "relay.netbird.io", f.now), f.now.Add(2 * DefaultSkew), ErrStaleProof},
		{"proof from the future", f.token, sign(ServiceRelay, f.token, "relay.netbird.io", f.now.Add(2*DefaultSkew)), f.now, ErrStaleProof},
		{"other verifier hostname", f.token, sign(ServiceRelay, f.token, "evil.example.com", f.now), f.now, ErrHostMismatch},
		{"proof for signal replayed to relay", f.token, sign(ServiceSignal, f.token, "relay.netbird.io", f.now), f.now, ErrBadProofSig},
		{"proof over another token", f.token, sign(ServiceRelay, foreign, "relay.netbird.io", f.now), f.now, ErrBadProofSig},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.verifier.Verify(tc.token, tc.proof, tc.now)
			assert.ErrorIs(t, err, tc.want)
		})
	}
}

func TestVerify_ProofHostnameIsSigned(t *testing.T) {
	f := newFixture(t, ServiceRelay)
	p, err := SignProof(f.authPriv, ServiceRelay, f.token, "evil.example.com", f.now)
	require.NoError(t, err)

	// A replayer rewrites the hostname to a name the verifier accepts: the signature no longer matches.
	p.Hostname = "relay.netbird.io"
	_, err = f.verifier.Verify(f.token, p, f.now)
	assert.ErrorIs(t, err, ErrBadProofSig)
}

func TestVerify_NoHostnameListStillBindsName(t *testing.T) {
	f := newFixture(t, ServiceRelay)
	f.verifier.Hostnames = nil
	p, err := SignProof(f.authPriv, ServiceRelay, f.token, "any.example.com", f.now)
	require.NoError(t, err)

	_, err = f.verifier.Verify(f.token, p, f.now)
	assert.NoError(t, err)
}

// An internationalized Signal or Relay name must travel as its A-label: gRPC refuses a
// non-ASCII header value, and the client and the allowlist may spell the name either way.
func TestVerify_InternationalizedHostname(t *testing.T) {
	const aLabel = "relay.xn--bcher-kva.example"
	for _, dialed := range []string{"Relay.Bücher.example.", aLabel} {
		for _, allowed := range []string{"relay.bücher.example", "RELAY.XN--BCHER-KVA.EXAMPLE"} {
			t.Run(dialed+" vs "+allowed, func(t *testing.T) {
				f := newFixture(t, ServiceSignal)
				f.verifier.Hostnames = []string{allowed}

				p, err := SignProof(f.authPriv, ServiceSignal, f.token, dialed, f.now)
				require.NoError(t, err)
				assert.Equal(t, aLabel, p.Hostname, "the proof must carry the A-label")

				_, err = f.verifier.Verify(f.token, p, f.now)
				assert.NoError(t, err, "a U-label and an A-label of one name must match")
			})
		}
	}
}

// The dialed address comes from Management's config and the allowlist from a flag, so an
// operator may spell one IP address two ways.
func TestVerify_IPAddressSpellings(t *testing.T) {
	tests := []struct{ dialed, allowed string }{
		{"2001:db8::1", "2001:DB8:0:0:0:0:0:1"},
		{"2001:0db8::0001", "2001:db8::1"},
		{"::ffff:10.0.0.1", "10.0.0.1"},
		{"10.0.0.1", " 10.0.0.1"},
	}
	for _, tc := range tests {
		t.Run(tc.dialed+" vs "+tc.allowed, func(t *testing.T) {
			f := newFixture(t, ServiceRelay)
			f.verifier.Hostnames = []string{tc.allowed}

			p, err := SignProof(f.authPriv, ServiceRelay, f.token, tc.dialed, f.now)
			require.NoError(t, err)
			_, err = f.verifier.Verify(f.token, p, f.now)
			assert.NoError(t, err, "two spellings of one address must match")
		})
	}
}

func TestValidateHostnames(t *testing.T) {
	assert.NoError(t, ValidateHostnames(nil), "no list")
	assert.NoError(t, ValidateHostnames([]string{"relay.example.com", "Relay.Example.com.", "2001:db8::1"}), "bare names")
	assert.Error(t, ValidateHostnames([]string{"relay.example.com:443"}), "a port never matches a proof")
	assert.Error(t, ValidateHostnames([]string{"[2001:db8::1]:443"}), "a bracketed address with a port")
	assert.Error(t, ValidateHostnames([]string{"https://relay.example.com"}), "a URL is not a hostname")
	assert.Error(t, ValidateHostnames([]string{""}), "an empty entry")
}

// The proof encodes the hostname length in one byte, so no form of the name may exceed 255 bytes.
func TestNormalizeHostname_LengthCap(t *testing.T) {
	longZone := "fe80::1%" + strings.Repeat("z", 300)
	_, err := NormalizeHostname(longZone)
	assert.ErrorIs(t, err, ErrMalformedHost, "an IP address with a long zone")

	_, err = SignProof(make(ed25519.PrivateKey, ed25519.PrivateKeySize), ServiceRelay, []byte("token"), longZone, time.Now())
	assert.ErrorIs(t, err, ErrMalformedHost, "a proof must not carry a truncated hostname length")

	long := strings.Repeat("a.", 128) + "example"
	_, err = NormalizeHostname(long)
	assert.ErrorIs(t, err, ErrMalformedHost, "a name over 255 bytes")
}

// A malformed key must be an error, not a panic inside ed25519.Sign.
func TestMalformedKeysAreRefused(t *testing.T) {
	_, err := SignProof(make(ed25519.PrivateKey, 31), ServiceRelay, []byte("token"), "relay.example.com", time.Now())
	assert.Error(t, err, "a wrong-size auth key must be refused")
	_, err = IssueEd25519Token(nil, Token{})
	assert.Error(t, err, "a missing signing key must be refused")
}

// Without the timestamp check a proof is valid as long as its token, whatever the peer clock;
// the signature still covers the timestamp, and the token expiry still applies.
func TestVerify_NoSkewSkipsTimestampCheck(t *testing.T) {
	f := newFixture(t, ServiceRelay)
	f.verifier.Skew = 0
	sign := func(ts time.Time) Proof {
		p, err := SignProof(f.authPriv, ServiceRelay, f.token, "relay.netbird.io", ts)
		require.NoError(t, err)
		return p
	}

	for name, ts := range map[string]time.Time{
		"peer clock behind":    f.now.Add(-24 * time.Hour),
		"peer clock ahead":     f.now.Add(24 * time.Hour),
		"proof reused for 50m": f.now.Add(-50 * time.Minute),
	} {
		_, err := f.verifier.Verify(f.token, sign(ts), f.now)
		assert.NoError(t, err, name)
	}

	tampered := sign(f.now.Add(-24 * time.Hour))
	tampered.Timestamp = f.now
	_, err := f.verifier.Verify(f.token, tampered, f.now)
	assert.ErrorIs(t, err, ErrBadProofSig, "the timestamp must stay signed")

	_, err = f.verifier.Verify(f.token, sign(f.now), f.now.Add(2*time.Hour))
	assert.ErrorIs(t, err, ErrTokenExpired, "the token expiry bounds the proof")
}

func TestUnmarshalRelayExtension_Malformed(t *testing.T) {
	for name, ext := range map[string][]byte{
		"short header":    {extTypeProof, 0x00},
		"length overflow": {extTypeProof, 0x00, 0x50, 0x01},
		"proof too short": {extTypeProof, 0x00, 0x01, 0x01},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := UnmarshalRelayExtension(ext)
			assert.ErrorIs(t, err, ErrMalformedExtension, "garbled credentials must not look like a legacy client")
		})
	}
}

func TestUnmarshalRelayExtension_NoProof(t *testing.T) {
	for name, ext := range map[string][]byte{
		"empty":          nil,
		"no proof entry": {0x7f, 0x00, 0x00},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := UnmarshalRelayExtension(ext)
			assert.ErrorIs(t, err, ErrNoProof, "an extension without a proof is a legacy client")
		})
	}
}

func TestFromMetadata_MissingVsMalformed(t *testing.T) {
	_, _, err := FromMetadata(metadata.Pairs())
	assert.ErrorIs(t, err, ErrMissingCredentials, "no credentials is a legacy client")

	// A peer that presents anything must be validated, never treated as legacy.
	for name, md := range map[string]metadata.MD{
		"token only":   metadata.Pairs(MetadataToken, "x"),
		"no signature": metadata.Pairs(MetadataToken, "x", MetadataTimestamp, "1", MetadataHostname, "signal.netbird.io"),
		"bad timestamp": metadata.Pairs(MetadataToken, "x", MetadataTimestamp, "yesterday",
			MetadataHostname, "signal.netbird.io", MetadataSignature, "sig"),
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := FromMetadata(md)
			assert.ErrorIs(t, err, ErrMalformedCredentials, "partial credentials must be refused")
		})
	}
}

func TestVerifyToken_RejectsUnsafeKeys(t *testing.T) {
	ed := newFixture(t, ServiceRelay)
	_, err := VerifyToken(ed.token, TokenKeys{}, ed.now)
	assert.ErrorIs(t, err, ErrKeyConfig, "a verifier without keys must be refused")

	_, err = VerifyToken(ed.token, TokenKeys{Ed25519: map[KeyID]ed25519.PublicKey{7: make([]byte, 31)}}, ed.now)
	assert.ErrorIs(t, err, ErrKeyConfig, "a wrong-size Ed25519 key must be refused, not panic")

	pub := ed.mgmtPriv.Public().(ed25519.PublicKey)
	_, err = VerifyToken(ed.token, TokenKeys{Ed25519: map[KeyID]ed25519.PublicKey{Ed25519KeyID(pub) + 1: pub}}, ed.now)
	assert.ErrorIs(t, err, ErrKeyConfig, "a key filed under an ID not derived from it must be refused")
}

func TestNewEd25519Keys(t *testing.T) {
	oldPub, oldPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	newPub, newPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	authPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	now := time.Unix(1_800_000_000, 0)

	// During a rotation verifiers accept tokens of both keys, each found by its own key ID.
	keys, err := NewEd25519Keys([]ed25519.PublicKey{oldPub, newPub})
	require.NoError(t, err)
	for name, priv := range map[string]ed25519.PrivateKey{"old key": oldPriv, "new key": newPriv} {
		token, err := IssueEd25519Token(priv, Token{Expiry: now.Add(time.Hour), AuthPub: authPub})
		require.NoError(t, err)
		_, err = VerifyToken(token, keys, now)
		assert.NoError(t, err, "token of the %s must verify", name)
	}

	_, err = NewEd25519Keys([]ed25519.PublicKey{oldPub, oldPub})
	assert.ErrorIs(t, err, ErrKeyConfig, "a repeated key must be refused")
	_, err = NewEd25519Keys([]ed25519.PublicKey{make([]byte, 31)})
	assert.ErrorIs(t, err, ErrKeyConfig, "a wrong-size key must be refused")
}

// A valid token relabelled with another algorithm must be refused on the algorithm alone: every
// holder of the relay secret could otherwise produce one.
func TestVerifyToken_HMACTokenRejected(t *testing.T) {
	f := newFixture(t, ServiceRelay)
	hmacToken := append([]byte(nil), f.token...)
	hmacToken[0] = 1

	_, err := VerifyToken(hmacToken, f.verifier.Keys, f.now)
	assert.ErrorIs(t, err, ErrAlgoNotAccepted, "an HMAC-signed token must be refused")
}

func TestVerifyToken_LegacyRelayTokenRejected(t *testing.T) {
	f := newFixture(t, ServiceRelay)
	// Legacy Relay token: algo 1, HMAC over the decimal expiry.
	legacy := append([]byte{1}, make([]byte, 32)...)
	legacy = append(legacy, []byte("1800003600")...)

	_, err := VerifyToken(legacy, f.verifier.Keys, f.now)
	assert.ErrorIs(t, err, ErrAlgoNotAccepted, "a legacy Relay token must never be taken for a bound one")
}

func TestMetadataKeysMatchMetadataPairs(t *testing.T) {
	pairs := MetadataPairs([]byte("token"), Proof{Timestamp: time.Now(), Hostname: "host", Signature: make([]byte, ed25519.SignatureSize)})
	var pairKeys []string
	for i := 0; i < len(pairs); i += 2 {
		pairKeys = append(pairKeys, pairs[i])
	}
	assert.ElementsMatch(t, MetadataKeys(), pairKeys, "every key MetadataPairs writes must be one Signal reads and strips")

	keys := MetadataKeys()
	keys[0] = "mutated"
	assert.Equal(t, MetadataToken, MetadataKeys()[0], "a caller must not be able to change the keys")
}
