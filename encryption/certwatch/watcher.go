// Package certwatch watches TLS certificate files on disk and provides
// a hot-reloading GetCertificate callback for tls.Config.
package certwatch

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
	log "github.com/sirupsen/logrus"
)

const (
	defaultPollInterval = 30 * time.Second
	debounceDelay       = 500 * time.Millisecond

	// k8sDataLink is the symlink Kubernetes secret and configmap volumes swap
	// atomically on update. The visible files are symlinks through it, so their
	// own names never see an event.
	k8sDataLink = "..data"
)

// Watcher monitors TLS certificate files on disk and caches the loaded
// certificate in memory. It detects changes via fsnotify (with a polling
// fallback for filesystems like NFS that lack inotify support) and
// reloads the certificate pair automatically.
type Watcher struct {
	certPath string
	keyPath  string

	// cert is read on every TLS handshake, so the read path is a single
	// atomic load. reloadMu only serializes writers.
	cert     atomic.Pointer[tls.Certificate]
	reloadMu sync.Mutex

	armed     chan struct{}
	armedOnce sync.Once

	pollInterval time.Duration
	logger       *log.Logger
}

// NewWatcher creates a Watcher that monitors the given cert and key files.
// It performs an initial load of the certificate and returns an error
// if the initial load fails.
func NewWatcher(certPath, keyPath string, logger *log.Logger) (*Watcher, error) {
	if logger == nil {
		logger = log.StandardLogger()
	}

	w := &Watcher{
		certPath:     certPath,
		keyPath:      keyPath,
		pollInterval: defaultPollInterval,
		logger:       logger,
		armed:        make(chan struct{}),
	}

	cert, err := w.load()
	if err != nil {
		return nil, fmt.Errorf("initial certificate load: %w", err)
	}
	w.cert.Store(cert)
	w.logCertDetails("loaded certificate", cert.Leaf)

	return w, nil
}

// GetCertificate returns the current in-memory certificate.
// It is safe for concurrent use and compatible with tls.Config.GetCertificate.
func (w *Watcher) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return w.cert.Load(), nil
}

// Leaf returns the parsed leaf certificate currently served.
func (w *Watcher) Leaf() *x509.Certificate {
	return w.cert.Load().Leaf
}

// Armed returns a channel that is closed once Watch observes the files, through
// fsnotify or polling. A change made before that may only be seen by a later poll.
func (w *Watcher) Armed() <-chan struct{} {
	return w.armed
}

func (w *Watcher) markArmed() {
	w.armedOnce.Do(func() { close(w.armed) })
}

// Watch starts watching for certificate file changes. It blocks until
// ctx is cancelled. It uses fsnotify for immediate detection and falls
// back to polling if fsnotify is unavailable (e.g. on NFS).
// Even with fsnotify active, a periodic poll runs as a safety net.
func (w *Watcher) Watch(ctx context.Context) {
	// Watch the parent directory rather than individual files: atomic writers
	// replace the file, and Kubernetes volumes swap the ..data symlink, both of
	// which a watch on the file itself would miss.
	certDir := filepath.Dir(w.certPath)
	keyDir := filepath.Dir(w.keyPath)

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		w.logger.Warnf("fsnotify unavailable, using polling only: %v", err)
		w.pollLoop(ctx)
		return
	}
	defer func() {
		if err := watcher.Close(); err != nil {
			w.logger.Debugf("close fsnotify watcher: %v", err)
		}
	}()

	if err := watcher.Add(certDir); err != nil {
		w.logger.Warnf("fsnotify watch on %s failed, using polling only: %v", certDir, err)
		w.pollLoop(ctx)
		return
	}

	if keyDir != certDir {
		if err := watcher.Add(keyDir); err != nil {
			w.logger.Warnf("fsnotify watch on %s failed: %v", keyDir, err)
		}
	}

	w.logger.Infof("watching certificate files in %s", certDir)
	w.markArmed()
	w.fsnotifyLoop(ctx, watcher)
}

func (w *Watcher) fsnotifyLoop(ctx context.Context, watcher *fsnotify.Watcher) {
	certBase := filepath.Base(w.certPath)
	keyBase := filepath.Base(w.keyPath)

	// The debounce fires in this loop rather than on a timer goroutine, so a
	// reload never runs after Watch returns.
	var debounce <-chan time.Time

	// Periodic poll as a safety net for missed fsnotify events.
	pollTicker := time.NewTicker(w.pollInterval)
	defer pollTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return

		case event, ok := <-watcher.Events:
			if !ok {
				return
			}
			if !w.isReloadEvent(event, certBase, keyBase) {
				continue
			}

			w.logger.Debugf("fsnotify: detected %s on %s, scheduling reload", event.Op, event.Name)
			// cert-manager and similar writers may update the certificate and
			// key as separate operations. Wait briefly to load both at once.
			debounce = time.After(debounceDelay)

		case <-debounce:
			debounce = nil
			w.tryReload()

		case err, ok := <-watcher.Errors:
			if !ok {
				return
			}
			w.logger.Warnf("fsnotify error: %v", err)

		case <-pollTicker.C:
			w.tryReload()
		}
	}
}

func (w *Watcher) isReloadEvent(event fsnotify.Event, certBase, keyBase string) bool {
	base := filepath.Base(event.Name)
	if !isRelevantFile(base, certBase, keyBase) {
		w.logger.Tracef("fsnotify: ignoring event %s on %s", event.Op, event.Name)
		return false
	}
	if !event.Has(fsnotify.Create) && !event.Has(fsnotify.Write) && !event.Has(fsnotify.Rename) {
		w.logger.Debugf("fsnotify: ignoring op %s on %s", event.Op, base)
		return false
	}
	return true
}

func (w *Watcher) pollLoop(ctx context.Context) {
	ticker := time.NewTicker(w.pollInterval)
	defer ticker.Stop()
	w.markArmed()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.tryReload()
		}
	}
}

// load reads the certificate pair from disk. tls.LoadX509KeyPair rejects a
// key that does not match the certificate, so a half-written rotation fails
// here instead of replacing a working pair.
func (w *Watcher) load() (*tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(w.certPath, w.keyPath)
	if err != nil {
		return nil, err
	}

	if cert.Leaf == nil {
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("parse leaf certificate: %w", err)
		}
		cert.Leaf = leaf
	}

	return &cert, nil
}

// tryReload loads the certificate pair from disk and swaps it in when it
// differs from the one served. On failure the current certificate stays in
// place and the next event or poll retries.
func (w *Watcher) tryReload() {
	w.reloadMu.Lock()
	defer w.reloadMu.Unlock()

	next, err := w.load()
	if err != nil {
		w.logger.Warnf("reload certificate, keeping the current one: %v", err)
		return
	}

	prev := w.cert.Load()
	if sameChain(prev, next) {
		return
	}

	w.cert.Store(next)
	w.logCertChange(prev.Leaf, next.Leaf)
}

func sameChain(a, b *tls.Certificate) bool {
	if len(a.Certificate) != len(b.Certificate) {
		return false
	}
	for i := range a.Certificate {
		if !bytes.Equal(a.Certificate[i], b.Certificate[i]) {
			return false
		}
	}
	return true
}

func (w *Watcher) logCertDetails(msg string, leaf *x509.Certificate) {
	w.logger.Infof("%s: subject=%q serial=%s SANs=%v notAfter=%s",
		msg,
		leaf.Subject.CommonName,
		leaf.SerialNumber.Text(16),
		leaf.DNSNames,
		leaf.NotAfter.UTC().Format(time.RFC3339),
	)
}

func (w *Watcher) logCertChange(prev, next *x509.Certificate) {
	w.logger.Infof("certificate reloaded from disk: subject=%q -> %q serial=%s -> %s notAfter=%s -> %s",
		prev.Subject.CommonName, next.Subject.CommonName,
		prev.SerialNumber.Text(16), next.SerialNumber.Text(16),
		prev.NotAfter.UTC().Format(time.RFC3339), next.NotAfter.UTC().Format(time.RFC3339),
	)
}

// isRelevantFile returns true if the changed file name is one we care about:
// the cert and key files themselves, or the ..data symlink that atomic
// volume mounts swap.
func isRelevantFile(changed, certBase, keyBase string) bool {
	return changed == certBase || changed == keyBase || changed == k8sDataLink
}
