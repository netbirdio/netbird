package filedrop

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	partialSuffix     = ".netbird-partial"
	partialTagLen     = 8
	maxEntryNameBytes = 255
)

type destinationSource interface {
	Destination() (dir, owner string)
}

type staging struct {
	mu        sync.Mutex
	tag       string
	dir       string
	root      *os.Root
	owner     fileOwner
	top       string
	final     string
	partial   string
	folder    bool
	writing   bool
	removed   bool
	active    time.Time
	delivered []string
}

type destinationSink struct {
	source      destinationSource
	onDelivered func(OfferID, string)

	mu     sync.Mutex
	offers map[OfferID]*staging
}

// FinishedEntries lists what a destination folder holds that is not still
// being received, for a platform that moves received entries on from there.
func FinishedEntries(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read destination: %w", err)
	}

	paths := make([]string, 0, len(entries))
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), partialSuffix) {
			continue
		}
		paths = append(paths, filepath.Join(dir, entry.Name()))
	}
	return paths, nil
}

func newDestinationSink(source destinationSource, onDelivered func(OfferID, string)) *destinationSink {
	return &destinationSink{
		source:      source,
		onDelivered: onDelivered,
		offers:      make(map[OfferID]*staging),
	}
}

func (s *destinationSink) Prepare(id OfferID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.offers[id]; !ok {
		s.offers[id] = &staging{tag: s.freeTag(id), active: time.Now()}
	}
	return nil
}

func (s *destinationSink) Received(id OfferID, index int, path string) (int64, error) {
	st := s.get(id)
	if st == nil {
		return 0, nil
	}

	st.mu.Lock()
	defer st.mu.Unlock()

	if st.root == nil || st.partial == "" || st.top != topEntry(path) {
		return 0, nil
	}

	info, err := st.root.Lstat(st.partialPath(path, index))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("stat partial file: %w", err)
	}
	return info.Size(), nil
}

func (s *destinationSink) Write(id OfferID, index int, path string, offset int64, r io.Reader, limit int64) (int64, error) {
	if offset < 0 {
		return 0, fmt.Errorf("negative offset %d", offset)
	}

	st := s.get(id)
	if st == nil {
		return offset, ErrOfferNotFound
	}

	f, err := s.openPartial(id, st, index, path, offset)
	if err != nil {
		return offset, err
	}

	written, copyErr := io.Copy(f, io.LimitReader(r, limit-offset))
	closeErr := f.Close()
	total := offset + written

	return total, s.finishWrite(id, st, total == limit, copyErr, closeErr)
}

func (s *destinationSink) Deliver(offer Offer) ([]string, error) {
	st := s.get(offer.ID)
	if st == nil {
		return nil, ErrOfferNotFound
	}

	st.mu.Lock()
	defer st.mu.Unlock()

	if st.removed {
		return st.delivered, ErrOfferNotFound
	}
	if st.partial != "" {
		if err := s.commit(offer.ID, st); err != nil {
			return st.delivered, err
		}
	}

	st.release()
	s.forget(offer.ID)
	return st.delivered, nil
}

func (s *destinationSink) Remove(id OfferID) {
	st := s.get(id)
	if st == nil {
		return
	}

	st.mu.Lock()
	defer st.mu.Unlock()

	st.removed = true
	if st.writing {
		return
	}
	st.discard()
	s.forget(id)
}

func (s *destinationSink) Cleanup(maxAge time.Duration, now time.Time) {
	for _, id := range s.abandoned(maxAge, now) {
		s.Remove(id)
	}
	s.sweep(func(info fs.FileInfo) bool {
		return now.Sub(info.ModTime()) >= maxAge
	})
}

func (s *destinationSink) Purge() {
	s.sweep(func(fs.FileInfo) bool { return true })
}

func (s *destinationSink) Close() error {
	s.mu.Lock()
	ids := make([]OfferID, 0, len(s.offers))
	for id := range s.offers {
		ids = append(ids, id)
	}
	s.mu.Unlock()

	for _, id := range ids {
		s.Remove(id)
	}
	return nil
}

func (s *destinationSink) abandoned(maxAge time.Duration, now time.Time) []OfferID {
	s.mu.Lock()
	stagings := make(map[OfferID]*staging, len(s.offers))
	for id, st := range s.offers {
		stagings[id] = st
	}
	s.mu.Unlock()

	var ids []OfferID
	for id, st := range stagings {
		st.mu.Lock()
		if st.partial != "" && !st.writing && now.Sub(st.active) >= maxAge {
			ids = append(ids, id)
		}
		st.mu.Unlock()
	}
	return ids
}

func (s *destinationSink) get(id OfferID) *staging {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.offers[id]
}

func (s *destinationSink) forget(id OfferID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.offers, id)
}

func (s *destinationSink) freeTag(id OfferID) string {
	compact := strings.Map(func(r rune) rune {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			return r
		}
		return -1
	}, string(id))

	for n := min(partialTagLen, len(compact)); n < len(compact); n++ {
		if !s.tagInUse(compact[:n]) {
			return compact[:n]
		}
	}
	return compact
}

func (s *destinationSink) tagInUse(tag string) bool {
	for _, st := range s.offers {
		if st.tag == tag {
			return true
		}
	}
	return false
}

func (s *destinationSink) openPartial(id OfferID, st *staging, index int, path string, offset int64) (*os.File, error) {
	st.mu.Lock()
	defer st.mu.Unlock()

	if st.removed {
		return nil, ErrNotAccepted
	}
	if st.writing {
		return nil, ErrUploadBusy
	}
	if err := s.pin(st); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDelivery, err)
	}

	top := topEntry(path)
	if st.partial != "" && st.top != top {
		if err := s.commit(id, st); err != nil {
			return nil, err
		}
	}
	if st.partial == "" {
		if err := st.startEntry(top, strings.Contains(path, "/"), index); err != nil {
			return nil, err
		}
	}

	f, err := st.openFile(st.partialPath(path, index), offset)
	if err != nil {
		return nil, err
	}
	st.writing = true
	st.active = time.Now()
	return f, nil
}

func (s *destinationSink) pin(st *staging) error {
	if st.root != nil {
		return nil
	}

	dir, owner := s.source.Destination()
	if dir == "" {
		return ErrNoDestination
	}

	root, fileOwner, err := openDestination(dir, owner, true)
	if err != nil {
		return fmt.Errorf("open destination: %w", err)
	}
	st.dir, st.root, st.owner = dir, root, fileOwner
	return nil
}

func (s *destinationSink) finishWrite(id OfferID, st *staging, complete bool, copyErr, closeErr error) error {
	st.mu.Lock()
	defer st.mu.Unlock()

	st.writing = false
	st.active = time.Now()

	if st.removed {
		st.discard()
		s.forget(id)
		if copyErr != nil {
			return fmt.Errorf("write partial file: %w", copyErr)
		}
		return ErrNotAccepted
	}

	if copyErr != nil {
		return fmt.Errorf("write partial file: %w", copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close partial file: %w", closeErr)
	}
	if complete && !st.folder {
		return s.commit(id, st)
	}
	return nil
}

func (s *destinationSink) commit(id OfferID, st *staging) error {
	name, err := st.publish()
	if err != nil {
		return fmt.Errorf("%w: publish %s: %w", ErrDelivery, st.final, err)
	}

	path := filepath.Join(st.dir, name)
	st.partial = ""
	st.delivered = append(st.delivered, path)
	if s.onDelivered != nil {
		s.onDelivered(id, path)
	}
	return nil
}

func (s *destinationSink) sweep(stale func(fs.FileInfo) bool) {
	dir, owner := s.source.Destination()
	if dir == "" {
		return
	}

	root, _, err := openDestination(dir, owner, false)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Debugf("open destination for cleanup: %v", err)
		}
		return
	}
	defer closeRoot(root)

	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		log.Debugf("read destination for cleanup: %v", err)
		return
	}

	live := s.livePartials()
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, partialSuffix) {
			continue
		}
		if _, ok := live[name]; ok {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			log.Debugf("stat partial entry: %v", err)
			continue
		}
		if !stale(info) {
			continue
		}
		if err := root.RemoveAll(name); err != nil {
			log.Debugf("remove stale partial entry: %v", err)
		}
	}
}

func (s *destinationSink) livePartials() map[string]struct{} {
	s.mu.Lock()
	stagings := make([]*staging, 0, len(s.offers))
	for _, st := range s.offers {
		stagings = append(stagings, st)
	}
	s.mu.Unlock()

	live := make(map[string]struct{}, len(stagings))
	for _, st := range stagings {
		st.mu.Lock()
		if st.partial != "" {
			live[st.partial] = struct{}{}
		}
		st.mu.Unlock()
	}
	return live
}

func (st *staging) startEntry(top string, folder bool, index int) error {
	final := sanitizeFileName(top, index)
	partial := partialName(final, st.tag)

	if err := st.root.RemoveAll(partial); err != nil {
		return fmt.Errorf("clear stale partial entry: %w", err)
	}
	if folder {
		if err := st.root.Mkdir(partial, 0o700); err != nil {
			return fmt.Errorf("create partial folder: %w", err)
		}
		st.owner.apply(st.root, partial)
	}

	st.top, st.final, st.partial, st.folder = top, final, partial, folder
	return nil
}

func (st *staging) partialPath(path string, index int) string {
	_, rest, nested := strings.Cut(path, "/")
	if !nested {
		return st.partial
	}
	return filepath.Join(st.partial, sanitizeRelPath(rest, index))
}

func (st *staging) openFile(target string, offset int64) (*os.File, error) {
	mode := os.FileMode(0o600)
	if st.folder {
		mode = 0o644
		if err := st.makeParents(filepath.Dir(target)); err != nil {
			return nil, err
		}
	}

	f, err := st.root.OpenFile(target, os.O_CREATE|os.O_WRONLY, mode)
	if err != nil {
		return nil, fmt.Errorf("open partial file: %w", err)
	}
	st.owner.apply(st.root, target)

	if err := f.Truncate(offset); err != nil {
		closeFile(f)
		return nil, fmt.Errorf("truncate partial file: %w", err)
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		closeFile(f)
		return nil, fmt.Errorf("seek partial file: %w", err)
	}
	return f, nil
}

func (st *staging) makeParents(dir string) error {
	var missing []string
	for ; dir != st.partial && dir != "."; dir = filepath.Dir(dir) {
		if _, err := st.root.Lstat(dir); err == nil {
			break
		}
		missing = append(missing, dir)
	}

	for i := len(missing) - 1; i >= 0; i-- {
		if err := st.root.Mkdir(missing[i], 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("create partial folder: %w", err)
		}
		st.owner.apply(st.root, missing[i])
	}
	return nil
}

func (st *staging) publish() (string, error) {
	if st.folder {
		return st.publishFolder()
	}
	return st.publishFile()
}

func (st *staging) publishFile() (string, error) {
	for attempt := range maxNameAttempts {
		candidate := uniqueName(st.final, attempt, true)

		taken, err := st.claim(candidate)
		if err != nil {
			return "", err
		}
		if taken {
			continue
		}

		if err := st.root.Chmod(candidate, 0o644); err != nil {
			log.Debugf("open up delivered file: %v", err)
		}
		return candidate, nil
	}
	return "", fmt.Errorf("no free name")
}

// claim gives the partial file the candidate name unless that name is taken.
// A hard link does it in one step, so the name never shows up without the
// content behind it. Filesystems without hard links get the name reserved and
// the file renamed over the reservation.
func (st *staging) claim(candidate string) (bool, error) {
	err := st.root.Link(st.partial, candidate)
	if errors.Is(err, fs.ErrExist) {
		return true, nil
	}
	if err != nil {
		return st.claimByRename(candidate)
	}

	if err := st.root.Remove(st.partial); err != nil {
		log.Debugf("remove partial name: %v", err)
	}
	return false, nil
}

func (st *staging) claimByRename(candidate string) (bool, error) {
	placeholder, err := st.root.OpenFile(candidate, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("reserve name: %w", err)
	}
	closeFile(placeholder)

	if err := st.root.Rename(st.partial, candidate); err != nil {
		if rerr := st.root.Remove(candidate); rerr != nil {
			log.Debugf("remove reserved name: %v", rerr)
		}
		return false, fmt.Errorf("rename: %w", err)
	}
	return false, nil
}

func (st *staging) publishFolder() (string, error) {
	for attempt := range maxNameAttempts {
		candidate := uniqueName(st.final, attempt, false)

		if _, err := st.root.Lstat(candidate); err == nil {
			continue
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("check name: %w", err)
		}

		err := st.root.Rename(st.partial, candidate)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("rename: %w", err)
		}
		if err := st.root.Chmod(candidate, 0o755); err != nil {
			log.Debugf("open up delivered folder: %v", err)
		}
		return candidate, nil
	}
	return "", fmt.Errorf("no free name")
}

func (st *staging) discard() {
	if st.root != nil && st.partial != "" {
		if err := st.root.RemoveAll(st.partial); err != nil {
			log.Debugf("remove partial entry: %v", err)
		}
	}
	st.partial = ""
	st.release()
}

func (st *staging) release() {
	if st.root == nil {
		return
	}
	closeRoot(st.root)
	st.root = nil
}

func partialName(final, tag string) string {
	suffix := "." + tag + partialSuffix
	return truncateNameBytes(final, maxEntryNameBytes-len(suffix)) + suffix
}

func closeRoot(root *os.Root) {
	if err := root.Close(); err != nil {
		log.Debugf("close destination: %v", err)
	}
}

func closeFile(f *os.File) {
	if err := f.Close(); err != nil {
		log.Debugf("close file: %v", err)
	}
}
