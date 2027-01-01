package filedrop

import (
	"fmt"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// maxDeliveredNameBytes bounds a delivered filename. Common filesystems stop at
// 255 bytes per entry, and the room left over takes the " (N)" a name collision
// appends without pushing the result back over the limit.
const maxDeliveredNameBytes = 240

const maxNameAttempts = 1000

const maxListedNames = 5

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
