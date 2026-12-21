package dns01

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/go-acme/lego/v4/registration"
)

// accountKeyFile holds the ACME account key in the certificate directory.
// It is distinct from autocert's "acme_account+key", so switching challenge
// types never makes the two clients share or overwrite a key.
const accountKeyFile = "acme_dns01_account+key"

const ecPrivateKeyType = "EC PRIVATE KEY"

// A key file that exists but does not parse may still be being written by a
// replica on a filesystem without hard links, so it is read again a few
// times, for about a second in total, before the error is returned.
var (
	accountKeyReadRetries = 10
	accountKeyRetryDelay  = 100 * time.Millisecond
	accountKeyRetryWait   = time.Sleep
)

// These let tests make the steps of the fallback write fail.
var (
	writeAccountKeyFile = (*os.File).Write
	syncAccountKeyFile  = (*os.File).Sync
	closeAccountKeyFile = (*os.File).Close
)

// acmeUser implements lego's registration.User.
type acmeUser struct {
	key          crypto.PrivateKey
	registration atomic.Pointer[registration.Resource]
}

// GetEmail returns no contact address; autocert registers without one too.
func (u *acmeUser) GetEmail() string {
	return ""
}

// GetRegistration returns the account resource once registered.
func (u *acmeUser) GetRegistration() *registration.Resource {
	return u.registration.Load()
}

// GetPrivateKey returns the account key.
func (u *acmeUser) GetPrivateKey() crypto.PrivateKey {
	return u.key
}

// loadOrCreateAccountKey returns the account key stored in dir, creating it
// when missing. Creation publishes the key with a hard link, which fails if
// the file exists, so replicas sharing dir converge on one key.
func loadOrCreateAccountKey(dir string) (*ecdsa.PrivateKey, error) {
	path := filepath.Join(dir, accountKeyFile)
	key, err := readAccountKey(path)
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create certificate directory: %w", err)
	}
	key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate account key: %w", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal account key: %w", err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: ecPrivateKeyType, Bytes: der})

	created, err := publishExclusive(dir, path, data)
	if err != nil {
		return nil, err
	}
	if !created {
		return readAccountKey(path)
	}
	return key, nil
}

// publishExclusive writes data to path unless path exists. It reports
// whether this call created the file.
func publishExclusive(dir, path string, data []byte) (bool, error) {
	tmp, err := os.CreateTemp(dir, accountKeyFile+".tmp-*")
	if err != nil {
		return false, fmt.Errorf("create temporary account key file: %w", err)
	}
	tmpPath := tmp.Name()
	// A failed removal only leaves a stray temporary file behind.
	defer func() { _ = os.Remove(tmpPath) }()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("write temporary account key file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("sync temporary account key file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return false, fmt.Errorf("close temporary account key file: %w", err)
	}

	err = os.Link(tmpPath, path)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrExist):
		return false, nil
	default:
		return createExclusive(path, data)
	}
}

// createExclusive is the fallback for filesystems without hard links. A
// concurrent reader may briefly see a partly written file, which
// readAccountKey tolerates by reading it again. A key whose sync succeeded is
// kept even if the close fails, since a replica may already use it.
func createExclusive(path string, data []byte) (bool, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("create account key file: %w", err)
	}
	if _, err := writeAccountKeyFile(f, data); err != nil {
		_ = f.Close()
		removeCreatedKeyFile(path)
		return false, fmt.Errorf("write account key file: %w", err)
	}
	if err := syncAccountKeyFile(f); err != nil {
		_ = f.Close()
		removeCreatedKeyFile(path)
		return false, fmt.Errorf("sync account key file: %w", err)
	}
	if err := closeAccountKeyFile(f); err != nil {
		return false, fmt.Errorf("close account key file: %w", err)
	}
	return true, nil
}

// removeCreatedKeyFile removes a key file createExclusive created but could
// not write and sync, since a partial key would fail every later start. The
// file was created exclusively, so it was not written by another replica.
func removeCreatedKeyFile(path string) {
	// A failed removal leaves the partial file, which readAccountKey reports.
	_ = os.Remove(path)
}

// readAccountKey reads the key at path. Read errors, including a missing
// file, are returned at once; a file that does not parse is retried briefly.
func readAccountKey(path string) (*ecdsa.PrivateKey, error) {
	for attempt := 0; ; attempt++ {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		key, err := parseAccountKey(path, data)
		if err == nil || attempt >= accountKeyReadRetries {
			return key, err
		}
		accountKeyRetryWait(accountKeyRetryDelay)
	}
}

func parseAccountKey(path string, data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != ecPrivateKeyType {
		return nil, fmt.Errorf("account key file %s holds no %s block", path, ecPrivateKeyType)
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse account key file %s: %w", path, err)
	}
	return key, nil
}
