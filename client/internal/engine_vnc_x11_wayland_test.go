//go:build (linux && !android) || freebsd

package internal

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWaylandSessionsInstalled(t *testing.T) {
	empty, withEntry := t.TempDir(), t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(empty, "README"), nil, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(withEntry, "plasma.desktop"), nil, 0o644))

	orig := waylandSessionDirs
	t.Cleanup(func() { waylandSessionDirs = orig })

	waylandSessionDirs = []string{filepath.Join(empty, "missing"), empty}
	assert.False(t, waylandSessionsInstalled(), "a host without session entries has no Wayland desktop")

	waylandSessionDirs = []string{empty, withEntry}
	assert.True(t, waylandSessionsInstalled(), "a session entry means a Wayland desktop is installed")
}
