package securitykey

import (
	"context"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

const (
	ctapGetAssertion = 0x02
	ctapGetInfo      = 0x04

	statusOK             = 0x00
	statusNoCredentials  = 0x2e
	statusPINNotSet      = 0x35
	statusPINRequired    = 0x36
	statusUVBlocked      = 0x3c
	minAuthenticatorData = 37

	publicKeyCredentialType = "public-key"
)

var errNoCredentials = errors.New("the security key holds none of the credentials")

type authenticatorInfo struct {
	Versions                 []string        `cbor:"1,keyasint"`
	AAGUID                   []byte          `cbor:"3,keyasint"`
	Options                  map[string]bool `cbor:"4,keyasint"`
	MaxCredentialCountInList int             `cbor:"7,keyasint"`
	MaxCredentialIDLength    int             `cbor:"8,keyasint"`
}

type credentialDescriptor struct {
	ID   []byte `cbor:"id"`
	Type string `cbor:"type"`
}

type assertionRequest struct {
	RPID           string                 `cbor:"1,keyasint"`
	ClientDataHash []byte                 `cbor:"2,keyasint"`
	AllowList      []credentialDescriptor `cbor:"3,keyasint"`
	Options        map[string]bool        `cbor:"5,keyasint"`
}

type assertionResponse struct {
	Credential credentialDescriptor `cbor:"1,keyasint"`
	AuthData   []byte               `cbor:"2,keyasint"`
	Signature  []byte               `cbor:"3,keyasint"`
}

type assertion struct {
	credentialID []byte
	authData     []byte
	signature    []byte
}

func (c *channel) getInfo(ctx context.Context) (*authenticatorInfo, error) {
	info := &authenticatorInfo{}
	if err := c.command(ctx, ctapGetInfo, nil, info); err != nil {
		return nil, fmt.Errorf("get authenticator info: %w", err)
	}
	return info, nil
}

// getAssertion asks for a signature over hash by one of the credentials ids of rpID,
// without user presence.
func (c *channel) getAssertion(ctx context.Context, rpID string, hash []byte, ids [][]byte) (*assertion, error) {
	req := assertionRequest{
		RPID:           rpID,
		ClientDataHash: hash,
		Options:        map[string]bool{"up": false},
	}
	for _, id := range ids {
		req.AllowList = append(req.AllowList, credentialDescriptor{ID: id, Type: publicKeyCredentialType})
	}

	var resp assertionResponse
	if err := c.command(ctx, ctapGetAssertion, req, &resp); err != nil {
		return nil, fmt.Errorf("get assertion: %w", err)
	}
	// An authenticator may leave the credential out when only one was allowed.
	if len(resp.Credential.ID) == 0 && len(ids) == 1 {
		resp.Credential.ID = ids[0]
	}
	if len(resp.Credential.ID) == 0 || len(resp.AuthData) < minAuthenticatorData || len(resp.Signature) == 0 {
		return nil, errors.New("get assertion: incomplete answer")
	}
	return &assertion{credentialID: resp.Credential.ID, authData: resp.AuthData, signature: resp.Signature}, nil
}

// command runs a CTAP2 command, encoding req when set and decoding the answer into resp.
func (c *channel) command(ctx context.Context, cmd byte, req, resp any) error {
	payload := []byte{cmd}
	if req != nil {
		mode, err := cbor.CTAP2EncOptions().EncMode()
		if err != nil {
			return fmt.Errorf("create CBOR encoder: %w", err)
		}
		body, err := mode.Marshal(req)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		payload = append(payload, body...)
	}

	answer, err := c.transact(ctx, cmdCBOR, payload)
	if err != nil {
		return err
	}
	if len(answer) == 0 {
		return errors.New("empty answer")
	}
	if err := statusError(answer[0]); err != nil {
		return err
	}
	if err := cbor.Unmarshal(answer[1:], resp); err != nil {
		return fmt.Errorf("decode answer: %w", err)
	}
	return nil
}

func statusError(status byte) error {
	switch status {
	case statusOK:
		return nil
	case statusNoCredentials:
		return errNoCredentials
	case statusPINNotSet, statusPINRequired, statusUVBlocked:
		return fmt.Errorf("CTAP status 0x%02x: %w", status, ErrUserVerificationRequired)
	default:
		return fmt.Errorf("CTAP status 0x%02x", status)
	}
}
