package dns01

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fastAccountKeyRetries replaces the retry wait for the test and restores the
// package defaults afterwards.
func fastAccountKeyRetries(t *testing.T, wait func(time.Duration)) {
	t.Helper()
	retries, delay, prevWait := accountKeyReadRetries, accountKeyRetryDelay, accountKeyRetryWait
	t.Cleanup(func() {
		accountKeyReadRetries, accountKeyRetryDelay, accountKeyRetryWait = retries, delay, prevWait
	})
	accountKeyReadRetries = 3
	accountKeyRetryDelay = time.Millisecond
	accountKeyRetryWait = wait
}

func TestAccountKey_PartiallyWrittenFileIsAwaited(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, accountKeyFile)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	data := pem.EncodeToMemory(&pem.Block{Type: ecPrivateKeyType, Bytes: der})

	// A replica on a filesystem without hard links has created the file but
	// not finished writing it. The write completes during the first wait.
	require.NoError(t, os.WriteFile(path, data[:len(data)/2], 0o600))
	var waits int
	fastAccountKeyRetries(t, func(time.Duration) {
		waits++
		if waits == 1 {
			require.NoError(t, os.WriteFile(path, data, 0o600))
		}
	})

	got, err := loadOrCreateAccountKey(dir)
	require.NoError(t, err, "a key that is still being written must be read once complete")
	assert.True(t, key.Equal(got), "the replica's key must be loaded, not replaced")
	assert.Equal(t, 1, waits, "one retry must be enough once the file is complete")
}

func TestAccountKey_PermanentlyCorruptFileFailsAfterRetries(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, accountKeyFile)
	data := pem.EncodeToMemory(&pem.Block{Type: ecPrivateKeyType, Bytes: []byte("not a key")})
	require.NoError(t, os.WriteFile(path, data, 0o600))

	var waits int
	fastAccountKeyRetries(t, func(time.Duration) { waits++ })

	_, err := loadOrCreateAccountKey(dir)
	require.Error(t, err, "a corrupt key must not be silently replaced")
	assert.Contains(t, err.Error(), "parse account key file", "the parse error must be returned")
	assert.Equal(t, accountKeyReadRetries, waits, "the read must be retried a bounded number of times")

	stored, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, data, stored, "the corrupt file must be left in place")
}

func TestAccountKey_MissingDirectoryIsNotRetried(t *testing.T) {
	var waits int
	fastAccountKeyRetries(t, func(time.Duration) { waits++ })

	_, err := readAccountKey(filepath.Join(t.TempDir(), "missing", accountKeyFile))
	assert.ErrorIs(t, err, os.ErrNotExist, "a missing file must be reported as such")
	assert.Zero(t, waits, "a missing file must not be retried")
}
