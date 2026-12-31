// Package securitykey answers security key posture challenges with the FIDO2 security keys
// plugged into the device. It speaks CTAP2 over raw USB HID and asks for assertions without
// user presence, so no touch or PIN is needed.
package securitykey

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/netbirdio/netbird/shared/management/securitykey/keyproof"
)

var (
	// ErrUnsupported reports that this platform has no FIDO HID support.
	ErrUnsupported = errors.New("security keys are not supported on this platform")
	// ErrBusy reports that a security key cannot be opened or is serving another program.
	ErrBusy = errors.New("the security key cannot be opened or is in use by another program")
	// ErrUserVerificationRequired reports a security key that demands a PIN or other user
	// verification for every use.
	ErrUserVerificationRequired = errors.New("the security key requires user verification for every use")
)

// BusyHint tells the user what to do about ErrBusy.
const BusyHint = "NetBird cannot use the security key: another program holds it or access to it is denied. " +
	"Close programs using the key, then unplug it and plug it in again."

// deviceLock is held by the one device operation running, which may outlive its caller.
var deviceLock sync.Mutex

// Credential identifies a registered FIDO2 credential.
type Credential struct {
	ID   []byte
	RPID string
}

// Device is what a plugged-in FIDO device states about itself. Fields after Product are
// set as far as the device answered; Err says why they are missing.
type Device struct {
	Path                     string
	Product                  string
	Versions                 []string
	AAGUID                   []byte
	Options                  map[string]bool
	MaxCredentialCountInList int
	Err                      error
}

// deviceInfo is a FIDO HID device found without talking to it.
type deviceInfo struct {
	path    string
	product string
}

// hidDevice exchanges raw reports of reportSize bytes with a FIDO HID device.
type hidDevice interface {
	write(report []byte) error
	// read returns the next input report, or nil when none arrived within timeout.
	read(timeout time.Duration) ([]byte, error)
	close()
}

// Present returns the paths of the FIDO devices plugged in, sorted, without talking to them.
func Present() ([]string, error) {
	devices, err := enumerate()
	if err != nil {
		return nil, fmt.Errorf("enumerate security keys: %w", err)
	}
	var paths []string
	for _, device := range devices {
		paths = append(paths, device.path)
	}
	slices.Sort(paths)
	return paths, nil
}

// Collect asks every plugged-in security key to sign for nonce and peerKey with one of
// creds, without user presence, and returns a proof per relying party each key holds a
// credential of. The error joins why other keys could not prove; proofs and error may
// both be set. Without creds no device is opened.
func Collect(ctx context.Context, nonce, peerKey []byte, creds []Credential) ([]keyproof.Proof, error) {
	if len(creds) == 0 {
		return nil, nil
	}
	type collected struct {
		proofs []keyproof.Proof
		err    error
	}
	result, err := abandonable(ctx, func() (collected, error) {
		devices, err := enumerate()
		if err != nil {
			return collected{}, fmt.Errorf("enumerate security keys: %w", err)
		}
		var all collected
		var errs []error
		for _, device := range devices {
			proofs, err := collectDevice(ctx, device.path, nonce, peerKey, creds)
			all.proofs = append(all.proofs, proofs...)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", device.path, err))
			}
		}
		all.err = errors.Join(errs...)
		return all, nil
	})
	if err != nil {
		return nil, err
	}
	return result.proofs, result.err
}

// Inspect asks every plugged-in FIDO device for its CTAP information.
func Inspect(ctx context.Context) ([]Device, error) {
	return abandonable(ctx, func() ([]Device, error) {
		found, err := enumerate()
		if err != nil {
			return nil, fmt.Errorf("enumerate security keys: %w", err)
		}
		var devices []Device
		for _, info := range found {
			devices = append(devices, inspectDevice(ctx, info))
		}
		return devices, nil
	})
}

// abandonable runs work, which may block in the operating system, and stops waiting for it
// when ctx ends. Only one work runs at a time.
func abandonable[T any](ctx context.Context, work func() (T, error)) (T, error) {
	var zero T
	if !deviceLock.TryLock() {
		return zero, fmt.Errorf("previous security key operation is still running: %w", ErrBusy)
	}
	type result struct {
		value T
		err   error
	}
	done := make(chan result, 1)
	go func() {
		value, err := work()
		deviceLock.Unlock()
		done <- result{value: value, err: err}
	}()
	select {
	case r := <-done:
		return r.value, r.err
	case <-ctx.Done():
		return zero, ctx.Err()
	}
}

func inspectDevice(ctx context.Context, info deviceInfo) Device {
	device := Device{Path: info.path, Product: info.product}
	dev, err := openDevice(info.path)
	if err != nil {
		device.Err = err
		return device
	}
	defer dev.close()

	ch, err := openChannel(ctx, dev)
	if err != nil {
		device.Err = err
		return device
	}
	if !ch.cbor {
		device.Err = errors.New("the device does not speak CTAP2")
		return device
	}
	got, err := ch.getInfo(ctx)
	if err != nil {
		device.Err = err
		return device
	}
	device.Versions = got.Versions
	device.AAGUID = got.AAGUID
	device.Options = got.Options
	device.MaxCredentialCountInList = got.MaxCredentialCountInList
	return device
}

func collectDevice(ctx context.Context, path string, nonce, peerKey []byte, creds []Credential) ([]keyproof.Proof, error) {
	dev, err := openDevice(path)
	if err != nil {
		return nil, err
	}
	defer dev.close()
	return prove(ctx, dev, nonce, peerKey, creds)
}

// prove asks one device for an assertion per relying party of creds. A device that does
// not speak FIDO2 holds none of them.
func prove(ctx context.Context, dev hidDevice, nonce, peerKey []byte, creds []Credential) ([]keyproof.Proof, error) {
	ch, err := openChannel(ctx, dev)
	if err != nil || !ch.cbor {
		return nil, err
	}
	info, err := ch.getInfo(ctx)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(info.Versions, func(v string) bool { return strings.HasPrefix(v, "FIDO_2_") }) {
		return nil, nil
	}

	hash := keyproof.Digest(nonce, peerKey)
	var proofs []keyproof.Proof
	for _, party := range groupByRPID(creds, info.MaxCredentialIDLength) {
		for ids := range slices.Chunk(party.ids, max(info.MaxCredentialCountInList, 1)) {
			assertion, err := ch.getAssertion(ctx, party.rpID, hash, ids)
			if errors.Is(err, errNoCredentials) {
				continue
			}
			if err != nil {
				return proofs, err
			}
			proofs = append(proofs, keyproof.Proof{
				Nonce:             nonce,
				CredentialID:      assertion.credentialID,
				AuthenticatorData: assertion.authData,
				Signature:         assertion.signature,
			})
			break
		}
	}
	return proofs, nil
}

type relyingParty struct {
	rpID string
	ids  [][]byte
}

// groupByRPID groups the credential IDs by relying party, keeping their order. IDs longer
// than maxIDLength, when set, cannot be the device's and are left out.
func groupByRPID(creds []Credential, maxIDLength int) []relyingParty {
	var parties []relyingParty
	for _, cred := range creds {
		if maxIDLength > 0 && len(cred.ID) > maxIDLength {
			continue
		}
		i := slices.IndexFunc(parties, func(p relyingParty) bool { return p.rpID == cred.RPID })
		if i < 0 {
			i = len(parties)
			parties = append(parties, relyingParty{rpID: cred.RPID})
		}
		parties[i].ids = append(parties[i].ids, cred.ID)
	}
	return parties
}
