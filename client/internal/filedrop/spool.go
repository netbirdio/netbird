package filedrop

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	log "github.com/sirupsen/logrus"
)

// Spool stages incoming payloads in an app-private directory.
type Spool struct {
	offerLocks
	root string
}

// NewSpool prepares the spool directory tree under root.
func NewSpool(root string) (*Spool, error) {
	if root == "" {
		return nil, fmt.Errorf("empty spool root")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("create spool root: %w", err)
	}
	return &Spool{root: root}, nil
}

// Root returns the spool base directory.
func (s *Spool) Root() string {
	return s.root
}

// OfferDir returns the directory holding one offer's payloads.
func (s *Spool) OfferDir(id OfferID) string {
	return filepath.Join(s.root, string(id))
}

func (s *Spool) filePath(id OfferID, index int, path string) string {
	return filepath.Join(s.OfferDir(id), sanitizeRelPath(path, index))
}

// Prepare creates the directory for an offer.
func (s *Spool) Prepare(id OfferID) error {
	if err := os.MkdirAll(s.OfferDir(id), 0o700); err != nil {
		return fmt.Errorf("create offer dir: %w", err)
	}
	return nil
}

// Received returns how many bytes of one file are already staged.
func (s *Spool) Received(id OfferID, index int, path string) (int64, error) {
	info, err := os.Lstat(s.filePath(id, index, path))
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("stat spool file: %w", err)
	}
	return info.Size(), nil
}

// Write appends the file at offset under its relative path, truncating any bytes past it first.
func (s *Spool) Write(id OfferID, index int, rel string, offset int64, r io.Reader, limit int64) (int64, error) {
	if offset < 0 {
		return 0, fmt.Errorf("negative offset %d", offset)
	}

	path := s.filePath(id, index, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return 0, fmt.Errorf("create spool dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, fmt.Errorf("open spool file: %w", err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			log.Debugf("close spool file: %v", err)
		}
	}()

	if err := f.Truncate(offset); err != nil {
		return 0, fmt.Errorf("truncate spool file: %w", err)
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return 0, fmt.Errorf("seek spool file: %w", err)
	}

	written, err := io.Copy(f, io.LimitReader(r, limit-offset))
	if err != nil {
		return offset + written, fmt.Errorf("write spool file: %w", err)
	}
	return offset + written, nil
}

// Deliver moves an offer's staged entries into destDir and returns where each one landed.
func (s *Spool) Deliver(offer Offer, destDir string) ([]string, error) {
	defer s.lock(offer.ID)()

	return deliver(s, offer, destDir)
}

// Path returns where one file of an offer is staged.
func (s *Spool) Path(id OfferID, index int, rel string) string {
	return s.filePath(id, index, rel)
}

// Remove deletes an offer's staged payloads.
func (s *Spool) Remove(id OfferID) {
	defer s.lock(id)()

	s.removeLocked(id)
}

// removeLocked discards one offer's payloads without taking its lock, for a
// caller that already holds it. Deliver removes the spool as its last step and
// would otherwise block on itself.
func (s *Spool) removeLocked(id OfferID) {
	if err := os.RemoveAll(s.OfferDir(id)); err != nil {
		log.Debugf("remove spool dir: %v", err)
	}
}

// Purge removes every staged payload.
func (s *Spool) Purge() {
	entries, err := os.ReadDir(s.root)
	if err != nil {
		log.Debugf("read spool root: %v", err)
		return
	}
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(s.root, entry.Name())); err != nil {
			log.Debugf("remove spool entry: %v", err)
		}
	}
}

// Cleanup removes offer directories older than maxAge.
func (s *Spool) Cleanup(maxAge time.Duration, now time.Time) {
	entries, err := os.ReadDir(s.root)
	if err != nil {
		log.Debugf("read spool root: %v", err)
		return
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			log.Debugf("stat spool entry: %v", err)
			continue
		}
		if now.Sub(info.ModTime()) < maxAge {
			continue
		}
		if err := os.RemoveAll(filepath.Join(s.root, entry.Name())); err != nil {
			log.Debugf("remove stale spool dir: %v", err)
		}
	}
}
