//go:build linux && (!cgo || osusergo)

package server

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A GID that no group file describes.
const absentGID = "4294967000"

// stubGetent puts a getent that exits with code first and only on PATH.
func stubGetent(t *testing.T, code string) {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "getent"), []byte("#!/bin/sh\nexit "+code+"\n"), 0o700))
	t.Setenv("PATH", dir)
}

func TestResolveGroupNames_GetentFailureIsNotAnAbsentGroup(t *testing.T) {
	stubGetent(t, "1")
	_, _, err := resolveGroupNames([]string{absentGID})
	assert.Error(t, err, "a failing getent must not leave the group unnamed")

	t.Setenv("PATH", t.TempDir())
	_, _, err = resolveGroupNames([]string{absentGID})
	assert.Error(t, err, "a missing getent must not leave the group unnamed")
}

func TestResolveGroupNames_KeyNotFoundIsUnnamed(t *testing.T) {
	stubGetent(t, "2")
	names, unnamed, err := resolveGroupNames([]string{absentGID})
	require.NoError(t, err)
	assert.Empty(t, names)
	assert.Equal(t, []string{absentGID}, unnamed)
}
