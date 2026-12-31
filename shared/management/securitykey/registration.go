package securitykey

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

const (
	clientDataTypeCreate = "webauthn.create"

	formatPacked = "packed"

	flagUserPresent    = 0x01
	flagAttestedData   = 0x40
	flagExtensionData  = 0x80
	aaguidLen          = 16
	maxCredentialIDLen = 1023

	attestationUnit = "Authenticator Attestation"
)

var (
	oidAAGUID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}

	hostName = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)*$`)
)

// Registration is the result of a WebAuthn credential creation.
type Registration struct {
	RPID              string
	ClientDataJSON    []byte
	AttestationObject []byte
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

type attestationObject struct {
	Format    string          `cbor:"fmt"`
	Statement cbor.RawMessage `cbor:"attStmt"`
	AuthData  []byte          `cbor:"authData"`
}

type attestationStatement struct {
	Algorithm int64    `cbor:"alg"`
	Signature []byte   `cbor:"sig"`
	X5C       [][]byte `cbor:"x5c"`
}

// RegistrationChallenge returns a challenge bound to accountID, userID and rpID valid for RegistrationWindow.
func (v *Verifier) RegistrationChallenge(accountID, userID, rpID string, now time.Time) []byte {
	return v.registrations.Nonce(registrationBinding(accountID, userID, rpID), now)
}

// VerifyRegistration verifies a WebAuthn registration made for a challenge from RegistrationChallenge with
// the same accountID, userID and reg.RPID, and returns the credential.
func (v *Verifier) VerifyRegistration(reg Registration, accountID, userID string, now time.Time) (*Credential, error) {
	_, challenge, err := parseClientData(reg.ClientDataJSON)
	if err != nil {
		return nil, err
	}
	if err := v.registrations.VerifyNonce(challenge, registrationBinding(accountID, userID, reg.RPID), now); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrChallengeInvalid, err)
	}
	return v.verifyRegistration(reg, challenge, now)
}

func (v *Verifier) verifyRegistration(reg Registration, expectedChallenge []byte, now time.Time) (*Credential, error) {
	data, challenge, err := parseClientData(reg.ClientDataJSON)
	if err != nil {
		return nil, err
	}
	if data.Type != clientDataTypeCreate {
		return nil, fmt.Errorf("%w: client data type %q", ErrRegistrationInvalid, data.Type)
	}
	if !bytes.Equal(challenge, expectedChallenge) {
		return nil, ErrChallengeInvalid
	}
	if err := verifyOrigin(data.Origin, reg.RPID); err != nil {
		return nil, err
	}
	if data.CrossOrigin {
		return nil, fmt.Errorf("%w: registered from a cross-origin frame", ErrRegistrationInvalid)
	}

	var object attestationObject
	if err := cbor.Unmarshal(reg.AttestationObject, &object); err != nil {
		return nil, fmt.Errorf("%w: parse attestation object: %v", ErrAttestationInvalid, err)
	}
	cred, err := parseCredential(object.AuthData, reg.RPID)
	if err != nil {
		return nil, err
	}
	if _, err := parsePublicKey(cred.PublicKey); err != nil {
		return nil, err
	}
	clientDataHash := sha256.Sum256(reg.ClientDataJSON)
	if err := v.verifyAttestation(object, cred, clientDataHash[:], now); err != nil {
		return nil, err
	}
	return cred, nil
}

func (v *Verifier) verifyAttestation(object attestationObject, cred *Credential, clientDataHash []byte, now time.Time) error {
	if object.Format != formatPacked {
		return fmt.Errorf("%w: attestation format %q", ErrAttestationUntrusted, object.Format)
	}
	var statement attestationStatement
	if err := cbor.Unmarshal(object.Statement, &statement); err != nil {
		return fmt.Errorf("%w: parse attestation statement: %v", ErrAttestationInvalid, err)
	}
	if len(statement.X5C) == 0 {
		return fmt.Errorf("%w: no attestation certificate", ErrAttestationUntrusted)
	}
	certs := make([]*x509.Certificate, 0, len(statement.X5C))
	for _, der := range statement.X5C {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("%w: parse attestation certificate: %v", ErrAttestationInvalid, err)
		}
		certs = append(certs, cert)
	}

	signed := slices.Concat(object.AuthData, clientDataHash)
	return v.verifyPacked(certs, statement, signed, cred.AAGUID, now)
}

// verifyPacked verifies a packed attestation and its certificate requirements (WebAuthn §8.2.1).
func (v *Verifier) verifyPacked(certs []*x509.Certificate, statement attestationStatement, signed, aaguid []byte, now time.Time) error {
	leaf := certs[0]
	alg := webauthncose.SigAlgFromCOSEAlg(webauthncose.COSEAlgorithmIdentifier(statement.Algorithm))
	if err := leaf.CheckSignature(alg, signed, statement.Signature); err != nil {
		return fmt.Errorf("%w: signature: %v", ErrAttestationInvalid, err)
	}
	if err := v.verifyChain(certs, now); err != nil {
		return err
	}
	if leaf.Version != 3 || !slices.Contains(leaf.Subject.OrganizationalUnit, attestationUnit) || !leaf.BasicConstraintsValid || leaf.IsCA {
		return fmt.Errorf("%w: not an authenticator attestation certificate", ErrAttestationInvalid)
	}
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(oidAAGUID) {
			continue
		}
		var certified []byte
		rest, err := asn1.Unmarshal(ext.Value, &certified)
		if err != nil || len(rest) != 0 || !bytes.Equal(certified, aaguid) {
			return fmt.Errorf("%w: certificate is for another authenticator model", ErrAttestationInvalid)
		}
	}
	return nil
}

func (v *Verifier) verifyChain(certs []*x509.Certificate, now time.Time) error {
	intermediates := v.intermediates.Clone()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	chains, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         v.roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAttestationUntrusted, err)
	}
	for _, chain := range chains {
		if len(chain) > 1 && slices.ContainsFunc(v.issuers, chain[1].Equal) {
			return nil
		}
	}
	return fmt.Errorf("%w: not issued by a FIDO attestation CA", ErrAttestationUntrusted)
}

// parseCredential reads the attested credential data of a registration's authenticator data.
func parseCredential(authData []byte, rpID string) (*Credential, error) {
	if !matchesRPID(authData, rpID) {
		return nil, fmt.Errorf("%w: authenticator data is for another relying party", ErrRegistrationInvalid)
	}
	flags := authData[rpIDHashLen]
	if flags&flagUserPresent == 0 {
		return nil, fmt.Errorf("%w: user was not present", ErrRegistrationInvalid)
	}
	if flags&flagAttestedData == 0 {
		return nil, fmt.Errorf("%w: no attested credential data", ErrRegistrationInvalid)
	}

	data := authData[authDataMinLen:]
	if len(data) < aaguidLen+2 {
		return nil, fmt.Errorf("%w: attested credential data is truncated", ErrRegistrationInvalid)
	}
	aaguid, data := data[:aaguidLen], data[aaguidLen:]
	idLen, data := int(binary.BigEndian.Uint16(data)), data[2:]
	if idLen == 0 || idLen > maxCredentialIDLen || idLen > len(data) {
		return nil, fmt.Errorf("%w: credential ID length %d", ErrRegistrationInvalid, idLen)
	}
	id, data := data[:idLen], data[idLen:]

	var publicKey cbor.RawMessage
	rest, err := cbor.UnmarshalFirst(data, &publicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: parse credential public key: %v", ErrRegistrationInvalid, err)
	}
	if flags&flagExtensionData != 0 {
		var extensions map[string]cbor.RawMessage
		if err := cbor.Unmarshal(rest, &extensions); err != nil {
			return nil, fmt.Errorf("%w: parse extensions: %v", ErrRegistrationInvalid, err)
		}
	} else if len(rest) != 0 {
		return nil, fmt.Errorf("%w: trailing authenticator data", ErrRegistrationInvalid)
	}

	signCount, err := SignCount(authData)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRegistrationInvalid, err)
	}
	return &Credential{
		ID:        bytes.Clone(id),
		PublicKey: bytes.Clone(publicKey),
		RPID:      rpID,
		AAGUID:    bytes.Clone(aaguid),
		SignCount: signCount,
	}, nil
}

func parseClientData(clientDataJSON []byte) (clientData, []byte, error) {
	var data clientData
	if err := json.Unmarshal(clientDataJSON, &data); err != nil {
		return clientData{}, nil, fmt.Errorf("%w: parse client data: %v", ErrRegistrationInvalid, err)
	}
	challenge, err := base64.RawURLEncoding.DecodeString(data.Challenge)
	if err != nil {
		return clientData{}, nil, fmt.Errorf("%w: %v", ErrChallengeInvalid, err)
	}
	return data, challenge, nil
}

// verifyOrigin requires an https origin on rpID or one of its subdomains.
func verifyOrigin(origin, rpID string) error {
	if _, err := netip.ParseAddr(rpID); err == nil || !hostName.MatchString(rpID) {
		return fmt.Errorf("%w: relying party ID %q is not a host name", ErrRegistrationInvalid, rpID)
	}
	u, err := url.Parse(origin)
	if err != nil || origin != "https://"+u.Host {
		return fmt.Errorf("%w: origin %q is not an https origin", ErrRegistrationInvalid, origin)
	}
	if host := u.Hostname(); host != rpID && !strings.HasSuffix(host, "."+rpID) {
		return fmt.Errorf("%w: origin %q does not belong to %q", ErrRegistrationInvalid, origin, rpID)
	}
	return nil
}

// registrationBinding length-prefixes each value so no two sets of them collide.
func registrationBinding(accountID, userID, rpID string) []byte {
	binding := []byte(registrationDomain)
	for _, value := range []string{accountID, userID, rpID} {
		binding = binary.BigEndian.AppendUint32(binding, uint32(len(value)))
		binding = append(binding, value...)
	}
	return binding
}
