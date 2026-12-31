package securitykey

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/management/certposture"
	"github.com/netbirdio/netbird/shared/management/securitykey/keyproof"
)

// The fixtures come from a YubiKey 5 (firmware 5.8.0): a packed-attested ES256 credential and
// a CTAP2 assertion of it without user presence. The assertion answers the nonce a Verifier
// with secret "test-secret" issues to fixturePeerKey at fixtureTime.
var (
	fixtureTime    = time.Unix(1767225600, 0)
	fixturePeerKey = bytes.Repeat([]byte{0x11}, 32)
)

const (
	fixtureRPID   = "app.cloud.localbird.sh"
	fixtureOrigin = "https://app.cloud.localbird.sh"
	testAccountID = "account"
	testUserID    = "user"
)

// registrationTime lies within the validity of the fixture attestation certificate.
var registrationTime = fixtureTime

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return data
}

func encodeCBOR(t *testing.T, value any) []byte {
	t.Helper()
	data, err := cbor.Marshal(value)
	require.NoError(t, err)
	return data
}

func attestationCBOR(t *testing.T, format string, statement map[string]any, authData []byte) []byte {
	t.Helper()
	return encodeCBOR(t, map[string]any{"fmt": format, "attStmt": statement, "authData": authData})
}

func fixtureRegistration(t *testing.T) Registration {
	t.Helper()
	statement := map[string]any{
		"alg": -7,
		"sig": readFile(t, "testdata/yubikey5_registration_signature.bin"),
		"x5c": [][]byte{readFile(t, "testdata/yubikey5_attestation.der")},
	}
	return Registration{
		RPID:              fixtureRPID,
		ClientDataJSON:    readFile(t, "testdata/yubikey5_registration_client_data.json"),
		AttestationObject: attestationCBOR(t, "packed", statement, readFile(t, "testdata/yubikey5_registration_auth_data.bin")),
	}
}

func fixtureCredential(t *testing.T) Credential {
	t.Helper()
	v := NewVerifier([]byte("test-secret"))
	cred, err := v.verifyRegistration(fixtureRegistration(t), readFile(t, "testdata/yubikey5_registration_challenge.bin"), registrationTime)
	require.NoError(t, err)
	return *cred
}

func fixtureProof(t *testing.T) Proof {
	t.Helper()
	return Proof{
		Nonce:             readFile(t, "testdata/yubikey5_nonce.bin"),
		CredentialID:      readFile(t, "testdata/yubikey5_credential_id.bin"),
		AuthenticatorData: readFile(t, "testdata/yubikey5_assertion_auth_data.bin"),
		Signature:         readFile(t, "testdata/yubikey5_assertion_signature.bin"),
	}
}

func TestVerifyRegistration_RealYubiKey(t *testing.T) {
	cred := fixtureCredential(t)

	assert.Equal(t, readFile(t, "testdata/yubikey5_credential_id.bin"), cred.ID)
	assert.Equal(t, fixtureRPID, cred.RPID)
	assert.Len(t, cred.AAGUID, 16)
	assert.Equal(t, uint32(4), cred.SignCount)

	block, _ := pem.Decode(readFile(t, "testdata/yubikey5_credential_public_key.pem"))
	require.NotNil(t, block)
	want, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)
	parsed, err := parsePublicKey(cred.PublicKey)
	require.NoError(t, err)
	ec, ok := parsed.(webauthncose.EC2PublicKeyData)
	require.True(t, ok)
	got, err := ec.ToECDSA()
	require.NoError(t, err)
	assert.True(t, got.Equal(want))
}

func TestVerify_RealYubiKey(t *testing.T) {
	v := NewVerifier([]byte("test-secret"))
	proof := fixtureProof(t)
	require.Equal(t, v.Nonce(fixturePeerKey, fixtureTime), proof.Nonce, "fixture nonce must match the challenger")

	provenAt, signCount, err := v.Verify(proof, fixtureCredential(t), fixturePeerKey, fixtureTime.Add(30*time.Second))
	require.NoError(t, err)
	assert.Equal(t, fixtureTime, provenAt, "a proof counts from the start of its nonce's window")
	assert.Equal(t, uint32(8), signCount)
}

func TestSignCount(t *testing.T) {
	count, err := SignCount(readFile(t, "testdata/yubikey5_assertion_auth_data.bin"))
	require.NoError(t, err)
	assert.Equal(t, uint32(8), count)

	_, err = SignCount(make([]byte, 36))
	assert.Error(t, err)
}

func TestVerify_Rejects(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(proof *Proof, cred *Credential)
		peerKey []byte
		now     time.Time
		want    error
	}{
		{name: "another peer", peerKey: bytes.Repeat([]byte{0x22}, 32), want: certposture.ErrNonceMismatch},
		{name: "expired nonce", now: fixtureTime.Add(3 * ChallengeWindow), want: certposture.ErrNonceExpired},
		{name: "tampered signature", mutate: func(p *Proof, _ *Credential) { p.Signature[len(p.Signature)-1] ^= 0x01 }, want: ErrSignatureInvalid},
		{name: "tampered authenticator data", mutate: func(p *Proof, _ *Credential) { p.AuthenticatorData[36] ^= 0x01 }, want: ErrSignatureInvalid},
		{name: "another credential ID", mutate: func(p *Proof, _ *Credential) { p.CredentialID[0] ^= 0x01 }, want: ErrSignatureInvalid},
		{name: "another relying party", mutate: func(_ *Proof, c *Credential) { c.RPID = "other.example.com" }, want: ErrSignatureInvalid},
		{name: "short authenticator data", mutate: func(p *Proof, _ *Credential) { p.AuthenticatorData = p.AuthenticatorData[:36] }, want: ErrSignatureInvalid},
		{name: "unparsable public key", mutate: func(_ *Proof, c *Credential) { c.PublicKey = []byte{0xff} }, want: ErrUnsupportedKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proof, cred := fixtureProof(t), fixtureCredential(t)
			if tt.mutate != nil {
				tt.mutate(&proof, &cred)
			}
			peerKey, now := fixturePeerKey, fixtureTime
			if tt.peerKey != nil {
				peerKey = tt.peerKey
			}
			if !tt.now.IsZero() {
				now = tt.now
			}

			_, _, err := NewVerifier([]byte("test-secret")).Verify(proof, cred, peerKey, now)
			assert.ErrorIs(t, err, tt.want)
		})
	}
}

func TestVerifyRegistration_RoundTrip(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name   string
		format string
		key    crypto.Signer
	}{
		{name: "packed ES256", format: "packed", key: newECKey(t)},
		{name: "packed EdDSA", format: "packed", key: edKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			f.format, f.key = tt.format, tt.key

			cred, err := f.verifier.VerifyRegistration(f.registration(t), testAccountID, testUserID, registrationTime.Add(time.Minute))
			require.NoError(t, err)
			assert.Equal(t, f.credentialID, cred.ID)

			peerKey := fixturePeerKey
			nonce := f.verifier.Nonce(peerKey, registrationTime)
			rpIDHash := sha256.Sum256([]byte(fixtureRPID))
			authData := append(rpIDHash[:], 0, 0, 0, 0, 1)
			proof := Proof{
				Nonce:             nonce,
				CredentialID:      cred.ID,
				AuthenticatorData: authData,
				Signature:         sign(t, tt.key, slices.Concat(authData, keyproof.Digest(nonce, peerKey))),
			}
			_, _, err = f.verifier.Verify(proof, *cred, peerKey, registrationTime)
			require.NoError(t, err)
		})
	}
}

func TestVerifyRegistration_RejectsChallenge(t *testing.T) {
	tests := []struct {
		name      string
		accountID string
		userID    string
		rpID      string
		now       time.Time
		want      error
	}{
		{name: "another account", accountID: "other", userID: testUserID, rpID: fixtureRPID, now: registrationTime, want: certposture.ErrNonceMismatch},
		{name: "another user", accountID: testAccountID, userID: "other", rpID: fixtureRPID, now: registrationTime, want: certposture.ErrNonceMismatch},
		{name: "another relying party", accountID: testAccountID, userID: testUserID, rpID: "cloud.localbird.sh", now: registrationTime, want: certposture.ErrNonceMismatch},
		{name: "shifted field boundary", accountID: testAccountID + "u", userID: "ser", rpID: fixtureRPID, now: registrationTime, want: certposture.ErrNonceMismatch},
		{name: "expired", accountID: testAccountID, userID: testUserID, rpID: fixtureRPID, now: registrationTime.Add(2 * RegistrationWindow), want: certposture.ErrNonceExpired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			reg := f.registration(t)
			reg.RPID = tt.rpID

			_, err := f.verifier.VerifyRegistration(reg, tt.accountID, tt.userID, tt.now)
			assert.ErrorIs(t, err, ErrChallengeInvalid)
			assert.ErrorIs(t, err, tt.want)
		})
	}
}

func TestVerifyRegistration_Origin(t *testing.T) {
	tests := []struct {
		origin string
		rpID   string
		ok     bool
	}{
		{origin: fixtureOrigin, ok: true},
		{origin: fixtureOrigin + ":8443", ok: true},
		{origin: "https://eu.app.cloud.localbird.sh", ok: true},
		{origin: "http://app.cloud.localbird.sh"},
		{origin: "http://localhost", rpID: "localhost"},
		{origin: "https://evil-app.cloud.localbird.sh.evil.com"},
		{origin: "https://xapp.cloud.localbird.sh"},
		{origin: "https://cloud.localbird.sh"},
		{origin: "https://evil.com/.app.cloud.localbird.sh"},
		{origin: "https://evil.com@app.cloud.localbird.sh"},
		{origin: fixtureOrigin, rpID: fixtureOrigin},
		{origin: fixtureOrigin + ":8443", rpID: fixtureRPID + ":8443"},
		{origin: "https://127.0.0.1", rpID: "127.0.0.1"},
	}
	for _, tt := range tests {
		t.Run(tt.origin+" "+tt.rpID, func(t *testing.T) {
			f := newFixture(t)
			f.origin = tt.origin
			if tt.rpID != "" {
				f.rpID = tt.rpID
			}

			_, err := f.verifier.VerifyRegistration(f.registration(t), testAccountID, testUserID, registrationTime)
			if tt.ok {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, ErrRegistrationInvalid)
		})
	}
}

func TestVerifyRegistration_Rejects(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(t *testing.T, f *registrationFixture)
		want   error
	}{
		{name: "assertion client data", mutate: func(_ *testing.T, f *registrationFixture) { f.clientType = "webauthn.get" }, want: ErrRegistrationInvalid},
		{name: "cross-origin frame", mutate: func(_ *testing.T, f *registrationFixture) { f.crossOrigin = true }, want: ErrRegistrationInvalid},
		{name: "issued by another CA of the same root", mutate: func(t *testing.T, f *registrationFixture) {
			intermediate := f.root.issue(t, caTemplate("PIV Attestation"))
			f.signer = intermediate.issue(t, attestationTemplate("EE", nil))
			f.verifier.intermediates = x509.NewCertPool()
			f.verifier.intermediates.AddCert(intermediate.cert)
		}, want: ErrAttestationUntrusted},
		{name: "rpIdHash mismatch", mutate: func(_ *testing.T, f *registrationFixture) { f.authRPID = "other.example.com" }, want: ErrRegistrationInvalid},
		{name: "user not present", mutate: func(_ *testing.T, f *registrationFixture) { f.flags = flagAttestedData }, want: ErrRegistrationInvalid},
		{name: "no attested data", mutate: func(_ *testing.T, f *registrationFixture) { f.flags = flagUserPresent }, want: ErrRegistrationInvalid},
		{name: "unsupported algorithm", mutate: func(_ *testing.T, f *registrationFixture) { f.coseAlg = int(webauthncose.AlgES384) }, want: ErrUnsupportedKey},
		{name: "fmt none", mutate: func(_ *testing.T, f *registrationFixture) { f.format = "none" }, want: ErrAttestationUntrusted},
		{name: "self attestation", mutate: func(_ *testing.T, f *registrationFixture) { f.signer = nil }, want: ErrAttestationUntrusted},
		{name: "self-signed leaf", mutate: func(t *testing.T, f *registrationFixture) {
			f.signer = newTestCA(t, attestationTemplate("Self", nil))
		}, want: ErrAttestationUntrusted},
		{name: "leaf without attestation unit", mutate: func(t *testing.T, f *registrationFixture) {
			tmpl := attestationTemplate("YubiKey PIV Attestation 9e", nil)
			tmpl.Subject.OrganizationalUnit = nil
			f.signer = f.root.issue(t, tmpl)
		}, want: ErrAttestationInvalid},
		{name: "CA leaf", mutate: func(t *testing.T, f *registrationFixture) {
			tmpl := attestationTemplate("CA", nil)
			tmpl.IsCA = true
			f.signer = f.root.issue(t, tmpl)
		}, want: ErrAttestationInvalid},
		{name: "another AAGUID", mutate: func(t *testing.T, f *registrationFixture) {
			value, err := asn1.Marshal(bytes.Repeat([]byte{0x99}, 16))
			require.NoError(t, err)
			f.signer = f.root.issue(t, attestationTemplate("EE", []pkix.Extension{{Id: oidAAGUID, Value: value}}))
		}, want: ErrAttestationInvalid},
		{name: "signature by another key", mutate: func(t *testing.T, f *registrationFixture) {
			f.signer = &testCA{der: f.signer.der, key: newECKey(t)}
		}, want: ErrAttestationInvalid},
		{name: "fido-u2f", mutate: func(t *testing.T, f *registrationFixture) {
			f.format = "fido-u2f"
		}, want: ErrAttestationUntrusted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			tt.mutate(t, f)

			_, err := f.verifier.VerifyRegistration(f.registration(t), testAccountID, testUserID, registrationTime)
			assert.ErrorIs(t, err, tt.want)
		})
	}
}

func TestVerifyRegistration_RealAttestationNeedsYubicoRoot(t *testing.T) {
	v := NewVerifier([]byte("test-secret"))
	v.roots = x509.NewCertPool()

	_, err := v.verifyRegistration(fixtureRegistration(t), readFile(t, "testdata/yubikey5_registration_challenge.bin"), registrationTime)
	assert.ErrorIs(t, err, ErrAttestationUntrusted)
}

type registrationFixture struct {
	verifier     *Verifier
	root         *testCA
	signer       *testCA
	key          crypto.Signer
	credentialID []byte
	coseAlg      int
	format       string
	clientType   string
	origin       string
	crossOrigin  bool
	rpID         string
	authRPID     string
	flags        byte
}

func newFixture(t *testing.T) *registrationFixture {
	t.Helper()
	root := newTestCA(t, caTemplate("Test Root"))
	v := NewVerifier([]byte("test-secret"))
	v.roots = x509.NewCertPool()
	v.roots.AddCert(root.cert)
	v.issuers = []*x509.Certificate{root.cert}
	return &registrationFixture{
		verifier:     v,
		root:         root,
		signer:       root.issue(t, attestationTemplate("EE", nil)),
		key:          newECKey(t),
		credentialID: []byte("credential"),
		format:       "packed",
		clientType:   "webauthn.create",
		origin:       fixtureOrigin,
		rpID:         fixtureRPID,
		flags:        flagUserPresent | flagAttestedData,
	}
}

// registration builds what a browser returns. A nil signer makes it self-attested.
func (f *registrationFixture) registration(t *testing.T) Registration {
	t.Helper()
	challenge := f.verifier.RegistrationChallenge(testAccountID, testUserID, f.rpID, registrationTime)
	clientDataJSON, err := json.Marshal(clientData{
		Type:        f.clientType,
		Challenge:   base64.RawURLEncoding.EncodeToString(challenge),
		Origin:      f.origin,
		CrossOrigin: f.crossOrigin,
	})
	require.NoError(t, err)
	clientDataHash := sha256.Sum256(clientDataJSON)

	var coseKey map[int]any
	alg := f.coseAlg
	switch pub := f.key.Public().(type) {
	case *ecdsa.PublicKey:
		raw, err := pub.Bytes()
		require.NoError(t, err)
		if alg == 0 {
			alg = int(webauthncose.AlgES256)
		}
		coseKey = map[int]any{1: 2, 3: alg, -1: 1, -2: raw[1:33], -3: raw[33:]}
	case ed25519.PublicKey:
		coseKey = map[int]any{1: 1, 3: int(webauthncose.AlgEdDSA), -1: 6, -2: []byte(pub)}
	}

	authRPID := f.authRPID
	if authRPID == "" {
		authRPID = f.rpID
	}
	rpIDHash := sha256.Sum256([]byte(authRPID))
	authData := slices.Concat(rpIDHash[:], []byte{f.flags, 0, 0, 0, 0}, make([]byte, 16))
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(f.credentialID)))
	authData = slices.Concat(authData, f.credentialID, encodeCBOR(t, coseKey))

	signed := slices.Concat(authData, clientDataHash[:])
	statement := map[string]any{"alg": -7}
	if f.signer == nil {
		statement["sig"] = sign(t, f.key, signed)
	} else {
		statement["sig"] = sign(t, f.signer.key, signed)
		statement["x5c"] = [][]byte{f.signer.der}
	}
	return Registration{
		RPID:              f.rpID,
		ClientDataJSON:    clientDataJSON,
		AttestationObject: attestationCBOR(t, f.format, statement, authData),
	}
}

func sign(t *testing.T, key crypto.Signer, data []byte) []byte {
	t.Helper()
	opts := crypto.SignerOpts(crypto.SHA256)
	if _, ok := key.(ed25519.PrivateKey); ok {
		opts = crypto.Hash(0)
	} else {
		digest := sha256.Sum256(data)
		data = digest[:]
	}
	signature, err := key.Sign(rand.Reader, data, opts)
	require.NoError(t, err)
	return signature
}

func newECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

type testCA struct {
	cert *x509.Certificate
	der  []byte
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T, tmpl *x509.Certificate) *testCA {
	t.Helper()
	return createCert(t, tmpl, nil)
}

func (ca *testCA) issue(t *testing.T, tmpl *x509.Certificate) *testCA {
	t.Helper()
	return createCert(t, tmpl, ca)
}

func createCert(t *testing.T, tmpl *x509.Certificate, issuer *testCA) *testCA {
	t.Helper()
	key := newECKey(t)
	parent, signer := tmpl, key
	if issuer != nil {
		parent, signer = issuer.cert, issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &testCA{cert: cert, der: der, key: key}
}

func certTemplate(cn string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             fixtureTime.Add(-time.Hour),
		NotAfter:              fixtureTime.Add(24 * time.Hour),
		BasicConstraintsValid: true,
	}
}

func caTemplate(cn string) *x509.Certificate {
	tmpl := certTemplate(cn)
	tmpl.IsCA = true
	tmpl.KeyUsage = x509.KeyUsageCertSign
	return tmpl
}

func attestationTemplate(cn string, ext []pkix.Extension) *x509.Certificate {
	tmpl := certTemplate(cn)
	tmpl.Subject.OrganizationalUnit = []string{attestationUnit}
	tmpl.ExtraExtensions = ext
	return tmpl
}
