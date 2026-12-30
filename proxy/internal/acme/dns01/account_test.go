package dns01

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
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

func TestAccountKey_FailedFallbackWriteLeavesNoFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, accountKeyFile)
	fastAccountKeyRetries(t, func(time.Duration) {})

	// The disk fills up halfway through the write on a filesystem without
	// hard links, so a partial key would otherwise stay at the final path.
	prevWrite := writeAccountKeyFile
	t.Cleanup(func() { writeAccountKeyFile = prevWrite })
	errDiskFull := errors.New("no space left on device")
	writeAccountKeyFile = func(f *os.File, data []byte) (int, error) {
		n, err := f.Write(data[:len(data)/2])
		if err != nil {
			return n, err
		}
		return n, errDiskFull
	}

	created, err := createExclusive(path, []byte("-----BEGIN EC PRIVATE KEY-----\nAAAA\n"))
	assert.ErrorIs(t, err, errDiskFull, "the write error must be returned")
	assert.False(t, created, "a failed write must not report the file as created")
	assert.NoFileExists(t, path, "a partly written key file must not be left behind")

	writeAccountKeyFile = prevWrite
	key, err := loadOrCreateAccountKey(dir)
	require.NoError(t, err, "a later start must create a key instead of failing on the partial file")
	assert.NotNil(t, key, "a later start must return a usable key")
	assert.FileExists(t, path, "a later start must store the key it created")
}

func TestAccountKey_FailedFallbackSyncLeavesNoFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, accountKeyFile)
	fastAccountKeyRetries(t, func(time.Duration) {})

	// The write lands in the page cache but the disk rejects it, so nothing
	// is known about what a restart would find at the final path.
	prevSync := syncAccountKeyFile
	t.Cleanup(func() { syncAccountKeyFile = prevSync })
	errSync := errors.New("input/output error")
	syncAccountKeyFile = func(*os.File) error { return errSync }

	created, err := createExclusive(path, []byte("-----BEGIN EC PRIVATE KEY-----\nAAAA\n"))
	assert.ErrorIs(t, err, errSync, "the sync error must be returned")
	assert.False(t, created, "a failed sync must not report the file as created")
	assert.NoFileExists(t, path, "a key file that may not be on disk must not be left behind")

	syncAccountKeyFile = prevSync
	key, err := loadOrCreateAccountKey(dir)
	require.NoError(t, err, "a later start must create a key")
	assert.NotNil(t, key, "a later start must return a usable key")
	assert.FileExists(t, path, "a later start must store the key it created")
}

func TestAccountKey_FailedFallbackCloseKeepsSyncedKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, accountKeyFile)
	fastAccountKeyRetries(t, func(time.Duration) {})

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	data := pem.EncodeToMemory(&pem.Block{Type: ecPrivateKeyType, Bytes: der})

	// The descriptor is released, but the close still reports an error after
	// the complete key was synced and a replica may have loaded it.
	prevSync, prevClose := syncAccountKeyFile, closeAccountKeyFile
	t.Cleanup(func() { syncAccountKeyFile, closeAccountKeyFile = prevSync, prevClose })
	var synced bool
	syncAccountKeyFile = func(f *os.File) error {
		synced = true
		return f.Sync()
	}
	errClose := errors.New("input/output error")
	closeAccountKeyFile = func(f *os.File) error {
		if err := f.Close(); err != nil {
			return err
		}
		return errClose
	}

	created, err := createExclusive(path, data)
	assert.ErrorIs(t, err, errClose, "the close error must be returned")
	assert.False(t, created, "a failed close must not report the file as created")
	assert.True(t, synced, "the key must be synced before the file is closed")
	stored, err := os.ReadFile(path)
	require.NoError(t, err, "a synced key must be kept, since a replica may already use it")
	assert.Equal(t, data, stored, "the kept file must hold the complete key")

	got, err := loadOrCreateAccountKey(dir)
	require.NoError(t, err, "a later start must load the kept key")
	assert.True(t, key.Equal(got), "a later start must return the same key, not a new one")
}

func TestAccountKey_MissingDirectoryIsNotRetried(t *testing.T) {
	var waits int
	fastAccountKeyRetries(t, func(time.Duration) { waits++ })

	_, err := readAccountKey(filepath.Join(t.TempDir(), "missing", accountKeyFile))
	assert.ErrorIs(t, err, os.ErrNotExist, "a missing file must be reported as such")
	assert.Zero(t, waits, "a missing file must not be retried")
}
