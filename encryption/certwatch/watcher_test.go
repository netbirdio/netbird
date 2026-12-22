package certwatch

import (
	"context"
	"crypto/tls"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/encryption/certwatch/certwatchtest"
)

// noPoll keeps the safety-net poll out of tests that must prove fsnotify saw the change.
const noPoll = time.Hour

func notAfter(days int) time.Time {
	return time.Now().Add(time.Duration(days) * 24 * time.Hour)
}

func newFileWatcher(t *testing.T, pair certwatchtest.Pair) (*Watcher, string) {
	t.Helper()

	dir := t.TempDir()
	certwatchtest.WriteFiles(t, dir, pair)
	w, err := NewWatcher(filepath.Join(dir, certwatchtest.CertFile), filepath.Join(dir, certwatchtest.KeyFile), nil)
	require.NoError(t, err)
	return w, dir
}

func servedSerial(t *testing.T, w *Watcher) int64 {
	t.Helper()

	serial, err := currentSerial(w)
	require.NoError(t, err)
	return serial
}

// currentSerial reports the served serial without failing the test, so it is safe
// to call from a require.Eventually condition, which runs in its own goroutine.
func currentSerial(w *Watcher) (int64, error) {
	cert, err := w.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		return 0, err
	}
	if cert == nil || cert.Leaf == nil {
		return 0, errors.New("no certificate served")
	}
	return cert.Leaf.SerialNumber.Int64(), nil
}

func servesSerial(w *Watcher, want int64) bool {
	serial, err := currentSerial(w)
	return err == nil && serial == want
}

// startWatch runs Watch and returns once fsnotify watches the directory, so a change
// made right after it cannot slip in before the watch exists. The returned hook
// records what the watcher logs.
func startWatch(t *testing.T, w *Watcher, poll time.Duration) *logtest.Hook {
	t.Helper()

	logger, hook := logtest.NewNullLogger()
	w.logger = logger
	w.pollInterval = poll
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Watch(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	certwatchtest.WaitArmed(t, w)
	require.True(t, logged(hook, "watching certificate files"), "fsnotify should watch the certificate directory")
	return hook
}

func logged(hook *logtest.Hook, prefix string) bool {
	for _, entry := range hook.AllEntries() {
		if strings.HasPrefix(entry.Message, prefix) {
			return true
		}
	}
	return false
}

func TestNewWatcher(t *testing.T) {
	ca := certwatchtest.NewCA(t)
	w, _ := newFileWatcher(t, ca.Issue(t, 1, notAfter(1)))

	assert.Equal(t, int64(1), servedSerial(t, w), "the initial certificate should be served")
	assert.Equal(t, int64(1), w.Leaf().SerialNumber.Int64(), "Leaf should describe the served certificate")
}

func TestNewWatcherMissingFiles(t *testing.T) {
	dir := t.TempDir()

	_, err := NewWatcher(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), nil)
	assert.Error(t, err)
}

func TestNewWatcherMismatchedPair(t *testing.T) {
	ca := certwatchtest.NewCA(t)
	a := ca.Issue(t, 1, notAfter(1))
	b := ca.Issue(t, 2, notAfter(1))
	dir := t.TempDir()
	certwatchtest.WriteFiles(t, dir, certwatchtest.Pair{Cert: a.Cert, Key: b.Key})

	_, err := NewWatcher(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), nil)
	assert.Error(t, err, "startup must fail on a key that does not match the certificate")
}

func TestReload(t *testing.T) {
	ca := certwatchtest.NewCA(t)
	w, dir := newFileWatcher(t, ca.Issue(t, 100, notAfter(1)))

	certwatchtest.WriteFiles(t, dir, ca.Issue(t, 200, notAfter(2)))
	w.tryReload()

	assert.Equal(t, int64(200), servedSerial(t, w), "the reloaded certificate should be served")
}

func TestTryReloadSkipsUnchanged(t *testing.T) {
	ca := certwatchtest.NewCA(t)
	w, _ := newFileWatcher(t, ca.Issue(t, 42, notAfter(1)))

	cert1, err := w.GetCertificate(nil)
	require.NoError(t, err)

	w.tryReload()

	cert2, err := w.GetCertificate(nil)
	require.NoError(t, err)
	assert.Same(t, cert1, cert2, "cert pointer should not change when content is the same")
}

func TestTryReloadKeepsCertificateOnFailure(t *testing.T) {
	ca := certwatchtest.NewCA(t)
	a := ca.Issue(t, 1, notAfter(1))
	b := ca.Issue(t, 2, notAfter(2))
	w, dir := newFileWatcher(t, a)

	// The new certificate has landed but its key has not.
	require.NoError(t, os.WriteFile(filepath.Join(dir, certwatchtest.CertFile), b.Cert, 0o600))
	w.tryReload()
	assert.Equal(t, int64(1), servedSerial(t, w), "a mismatched pair must keep the old certificate")

	require.NoError(t, os.Remove(filepath.Join(dir, certwatchtest.KeyFile)))
	w.tryReload()
	assert.Equal(t, int64(1), servedSerial(t, w), "a missing key must keep the old certificate")

	require.NoError(t, os.WriteFile(filepath.Join(dir, certwatchtest.KeyFile), b.Key, 0o600))
	w.tryReload()
	assert.Equal(t, int64(2), servedSerial(t, w), "the next reload should pick up the completed pair")
}

func TestWatchDetectsChanges(t *testing.T) {
	ca := certwatchtest.NewCA(t)
	w, dir := newFileWatcher(t, ca.Issue(t, 1, notAfter(1)))
	startWatch(t, w, noPoll)

	certwatchtest.WriteFiles(t, dir, ca.Issue(t, 999, notAfter(2)))

	require.Eventually(t, func() bool {
		return servesSerial(w, 999)
	}, 5*time.Second, 50*time.Millisecond, "watcher should detect cert change")
}

// TestWatchKubernetesSecretSwap reproduces a Kubernetes secret volume update: the
// mounted tls.crt and tls.key are symlinks through ..data, and the kubelet renames a
// new ..data link over the old one. Neither visible file sees an event of its own.
func TestWatchKubernetesSecretSwap(t *testing.T) {
	ca := certwatchtest.NewCA(t)
	vol := certwatchtest.NewSecretVolume(t, ca.Issue(t, 1, notAfter(1)))

	w, err := NewWatcher(vol.CertPath(), vol.KeyPath(), nil)
	require.NoError(t, err)
	require.Equal(t, int64(1), servedSerial(t, w))
	startWatch(t, w, noPoll)

	vol.Update(t, ca.Issue(t, 777, notAfter(2)))

	require.Eventually(t, func() bool {
		return servesSerial(w, 777)
	}, 5*time.Second, 50*time.Millisecond, "watcher should detect the ..data swap without polling")

	vol.Update(t, ca.Issue(t, 778, notAfter(3)))

	require.Eventually(t, func() bool {
		return servesSerial(w, 778)
	}, 5*time.Second, 50*time.Millisecond, "watcher should keep detecting later swaps")
}

func TestWatchRecoversFromMismatchedPair(t *testing.T) {
	ca := certwatchtest.NewCA(t)
	b := ca.Issue(t, 2, notAfter(2))
	w, dir := newFileWatcher(t, ca.Issue(t, 1, notAfter(1)))
	hook := startWatch(t, w, noPoll)

	require.NoError(t, os.WriteFile(filepath.Join(dir, certwatchtest.CertFile), b.Cert, 0o600))
	require.Eventually(t, func() bool {
		return logged(hook, "reload certificate, keeping the current one")
	}, 5*time.Second, 10*time.Millisecond, "the certificate write should trigger a reload that fails")
	assert.Equal(t, int64(1), servedSerial(t, w), "a mismatched pair must keep the old certificate")

	require.NoError(t, os.WriteFile(filepath.Join(dir, certwatchtest.KeyFile), b.Key, 0o600))
	require.Eventually(t, func() bool {
		return servesSerial(w, 2)
	}, 5*time.Second, 50*time.Millisecond, "the key write should retry the reload")
}

func TestPollLoopDetectsChanges(t *testing.T) {
	ca := certwatchtest.NewCA(t)
	w, dir := newFileWatcher(t, ca.Issue(t, 1, notAfter(1)))
	w.pollInterval = 100 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.pollLoop(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	certwatchtest.WaitArmed(t, w)

	certwatchtest.WriteFiles(t, dir, ca.Issue(t, 555, notAfter(2)))

	require.Eventually(t, func() bool {
		return servesSerial(w, 555)
	}, 5*time.Second, 50*time.Millisecond, "poll loop should detect cert change")
}

func TestWatchReturnsOnCancel(t *testing.T) {
	ca := certwatchtest.NewCA(t)
	w, _ := newFileWatcher(t, ca.Issue(t, 1, notAfter(1)))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Watch(ctx)
	}()
	cancel()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Watch should return once its context is cancelled")
	}
}

func TestIsRelevantFile(t *testing.T) {
	assert.True(t, isRelevantFile("tls.crt", "tls.crt", "tls.key"))
	assert.True(t, isRelevantFile("tls.key", "tls.crt", "tls.key"))
	assert.True(t, isRelevantFile("..data", "tls.crt", "tls.key"))
	assert.False(t, isRelevantFile("..data_tmp", "tls.crt", "tls.key"))
	assert.False(t, isRelevantFile("other.txt", "tls.crt", "tls.key"))
}

func TestGetCertificateConcurrency(t *testing.T) {
	ca := certwatchtest.NewCA(t)
	pairs := []certwatchtest.Pair{ca.Issue(t, 1, notAfter(1)), ca.Issue(t, 2, notAfter(2))}
	w, dir := newFileWatcher(t, pairs[0])

	// Rotate the files and reload while handshakes read the certificate.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 50; i++ {
			pair := pairs[i%2]
			assert.NoError(t, os.WriteFile(filepath.Join(dir, certwatchtest.CertFile), pair.Cert, 0o600))
			assert.NoError(t, os.WriteFile(filepath.Join(dir, certwatchtest.KeyFile), pair.Key, 0o600))
			w.tryReload()
		}
	}()

	for i := 0; i < 1000; i++ {
		cert, err := w.GetCertificate(&tls.ClientHelloInfo{})
		assert.NoError(t, err)
		assert.NotNil(t, cert, "a certificate must always be served")
		assert.NotNil(t, w.Leaf(), "Leaf must always describe a certificate")
	}

	<-done
}
