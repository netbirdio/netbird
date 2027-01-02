//go:build linux && !android

package portal

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// maxTokenLen bounds a restore token read from disk. Portals issue short ASCII
// strings.
const maxTokenLen = 256

// TokenPath returns where a user's restore token is kept: under
// $XDG_STATE_HOME, or ~/.local/state when that is unset.
func TokenPath() (string, error) {
	dir := os.Getenv("XDG_STATE_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("find home directory: %w", err)
		}
		dir = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(dir, "netbird", "vnc-portal-token"), nil
}

// loadToken returns the saved token, or "" when there is none or it is
// unusable. A bad token only costs a new consent dialog, so it is not an error.
func loadToken(path string) string {
	if path == "" {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	// One byte past the longest file saveToken writes, the token and its
	// newline, tells an oversized file apart without reading all of it.
	b, err := io.ReadAll(io.LimitReader(f, maxTokenLen+2))
	if err != nil || len(b) > maxTokenLen+1 {
		return ""
	}
	tok := strings.TrimSpace(string(b))
	if len(tok) > maxTokenLen || strings.ContainsAny(tok, "\r\n\x00") {
		return ""
	}
	return tok
}

// saveToken replaces the saved token. Tokens are single-use, so every start
// must store the one it just received, and an empty token removes the one it
// consumed.
func saveToken(path, token string) error {
	if path == "" {
		return nil
	}
	if token == "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove used token: %w", err)
		}
		return nil
	}
	if len(token) > maxTokenLen {
		return errors.New("restore token is too long")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create token directory: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(token+"\n"), 0o600); err != nil {
		return fmt.Errorf("write token: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace token: %w", err)
	}
	return nil
}
