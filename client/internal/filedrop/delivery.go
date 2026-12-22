package filedrop

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	log "github.com/sirupsen/logrus"
)

// maxDeliveredNameBytes bounds a delivered filename. Common filesystems stop at
// 255 bytes per entry, and the room left over takes the " (N)" a name collision
// appends without pushing the result back over the limit.
const maxDeliveredNameBytes = 240

const maxNameAttempts = 1000

const maxListedNames = 5

func deliver(spool *Spool, offer Offer, destDir string) ([]string, error) {
	if offer.Manifest.FileCount() == 0 {
		spool.removeLocked(offer.ID)
		return nil, nil
	}

	if destDir == "" {
		return nil, fmt.Errorf("no destination directory configured")
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return nil, fmt.Errorf("create destination dir: %w", err)
	}

	root, err := os.OpenRoot(destDir)
	if err != nil {
		return nil, fmt.Errorf("open destination dir: %w", err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			log.Debugf("close destination dir: %v", err)
		}
	}()

	staged := spool.OfferDir(offer.ID)
	entries, err := os.ReadDir(staged)
	if err != nil {
		return nil, fmt.Errorf("read staged entries: %w", err)
	}

	owner := destinationOwner(root)

	// Every entry is attempted, and the ones that landed are reported alongside
	// the failure: stopping at the first error left earlier files sitting in the
	// destination while the caller was told the whole delivery had failed, with
	// no path recorded for them.
	var delivered []string
	var failed []string
	for _, entry := range entries {
		name, err := deliverEntry(root, owner, filepath.Join(staged, entry.Name()), entry)
		if name != "" {
			delivered = append(delivered, filepath.Join(destDir, name))
		}
		if err != nil {
			log.Warnf("failed to deliver %s of offer %s: %v", entry.Name(), offer.ID, err)
			failed = append(failed, entry.Name())
		}
	}

	spool.removeLocked(offer.ID)

	if len(failed) > 0 {
		return delivered, fmt.Errorf("deliver %s", namesSummary(failed))
	}
	return delivered, nil
}

func deliverEntry(root *os.Root, owner fileOwner, src string, entry os.DirEntry) (string, error) {
	switch {
	case entry.IsDir():
		return copyTreeToUniqueName(root, owner, src, entry.Name())
	case entry.Type().IsRegular():
		return copyFileToUniqueName(root, owner, src, entry.Name())
	default:
		return "", fmt.Errorf("staged entry is not a regular file")
	}
}

func copyFileToUniqueName(root *os.Root, owner fileOwner, src, name string) (string, error) {
	for attempt := range maxNameAttempts {
		candidate := uniqueName(name, attempt, true)
		err := copyFileInto(root, src, candidate)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		owner.apply(root, candidate)
		return candidate, nil
	}
	return "", fmt.Errorf("no free name for %s", name)
}

func copyTreeToUniqueName(root *os.Root, owner fileOwner, src, name string) (string, error) {
	for attempt := range maxNameAttempts {
		candidate := uniqueName(name, attempt, false)
		err := root.Mkdir(candidate, 0o755)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("create destination dir: %w", err)
		}
		owner.apply(root, candidate)
		return candidate, copyTree(root, owner, src, candidate)
	}
	return "", fmt.Errorf("no free name for %s", name)
}

func copyTree(root *os.Root, owner fileOwner, src, dest string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}

		target := filepath.Join(dest, rel)
		switch {
		case d.IsDir():
			if err := root.Mkdir(target, 0o755); err != nil {
				return fmt.Errorf("create %s: %w", rel, err)
			}
		case d.Type().IsRegular():
			if err := copyFileInto(root, path, target); err != nil {
				return fmt.Errorf("%s: %w", rel, err)
			}
		default:
			return fmt.Errorf("staged %s is not a regular file", rel)
		}
		owner.apply(root, target)
		return nil
	})
}

func copyFileInto(root *os.Root, src, target string) error {
	f, err := root.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return err
		}
		return fmt.Errorf("create destination: %w", err)
	}

	ready := false
	defer func() {
		if ready {
			return
		}
		if err := f.Close(); err != nil {
			log.Debugf("close destination: %v", err)
		}
		if err := root.Remove(target); err != nil {
			log.Debugf("remove partial destination: %v", err)
		}
	}()

	if err := copyFrom(f, src); err != nil {
		return err
	}
	ready = true
	if err := f.Close(); err != nil {
		return fmt.Errorf("close destination: %w", err)
	}
	return nil
}

func sanitizeFileName(name string, index int) string {
	name = stripNameControls(name)
	name = filepath.Base(filepath.Clean(strings.ReplaceAll(name, "\\", "/")))
	if name == "" || name == "." || name == ".." || name == string(filepath.Separator) {
		return fmt.Sprintf("file-%d", index)
	}
	return truncateNameBytes(name, maxDeliveredNameBytes)
}

// stripNameControls drops the characters that change how the rest of the name
// renders rather than what it addresses. A name ending in "gpj.exe" preceded by
// U+202E displays in a file manager as though it ended in ".jpg", and the C0
// controls have no business in a filename either.
func stripNameControls(name string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r < 0x20, r == 0x7f:
			return -1
		case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
			return -1
		case r == 0x200e, r == 0x200f, r == 0x061c:
			return -1
		default:
			return r
		}
	}, name)
}

// truncateNameBytes keeps a name within one filesystem entry, preserving the
// extension so the delivered file still opens with the right application. A
// name over the limit is refused by the OS outright, which used to fail the
// whole delivery.
func truncateNameBytes(name string, limit int) string {
	if len(name) <= limit {
		return name
	}

	ext := filepath.Ext(name)
	if len(ext) > limit/2 {
		ext = ""
	}
	stem := name[:len(name)-len(ext)]

	room := limit - len(ext)
	for len(stem) > room {
		_, size := utf8.DecodeLastRuneInString(stem)
		stem = stem[:len(stem)-size]
	}
	return stem + ext
}

func sanitizeRelPath(path string, index int) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		parts[i] = sanitizeFileName(part, index)
	}
	return filepath.Join(parts...)
}

func uniqueName(name string, attempt int, keepExt bool) string {
	if attempt == 0 {
		return name
	}
	ext := ""
	if keepExt {
		ext = filepath.Ext(name)
	}
	return fmt.Sprintf("%s (%d)%s", strings.TrimSuffix(name, ext), attempt, ext)
}

func copyFrom(dst *os.File, src string) error {
	s, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open staged file: %w", err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			log.Debugf("close staged file: %v", err)
		}
	}()

	if _, err := io.Copy(dst, s); err != nil {
		return fmt.Errorf("copy payload: %w", err)
	}
	return nil
}

func namesSummary(names []string) string {
	if len(names) <= maxListedNames {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:maxListedNames], ", "), len(names)-maxListedNames)
}
