//go:build (linux && !android) || freebsd

package server

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A user that only NSS knows has no line in /etc/passwd; getent reports its shell.
func TestGetUserShellFallsBackToGetent(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\necho 'nss:x:4000000001:100::/home/nss:/bin/zsh'\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "getent"), []byte(script), 0o700))
	t.Setenv("PATH", dir)

	assert.Equal(t, "/bin/zsh", getUserShell("4000000001"))
}
