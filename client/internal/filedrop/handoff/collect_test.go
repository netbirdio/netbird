package handoff

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCollectWalksFoldersInOrder(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "b.txt"), "bb")
	writeFile(t, filepath.Join(dir, "photos", "z.jpg"), "zzz")
	writeFile(t, filepath.Join(dir, "photos", "a.jpg"), "a")
	writeFile(t, filepath.Join(dir, "photos", "sub", "c.jpg"), "")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "photos", "empty"), 0o755))

	sel, err := Collect([]string{filepath.Join(dir, "photos"), filepath.Join(dir, "b.txt")}, true)
	require.NoError(t, err)

	assert.Equal(t, []string{"b.txt", "photos/a.jpg", "photos/sub/c.jpg", "photos/z.jpg"}, entryPaths(sel), "files should be listed by name, folders walked in order")
	assert.Equal(t, []int64{2, 1, 0, 3}, entrySizes(sel), "sizes should match the files")
	assert.Equal(t, []string{filepath.Join(dir, "b.txt"), filepath.Join(dir, "photos")}, sel.Sources, "sources should be the given paths, sorted")
	assert.Empty(t, sel.Skipped, "nothing should be skipped")
}

func TestCollectSkipsLinksInsideFolders(t *testing.T) {
	// Collect reports the resolved path, and on macOS the temp dir is itself
	// reached through a link.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	writeFile(t, filepath.Join(dir, "photos", "a.jpg"), "a")
	link := filepath.Join(dir, "photos", "link.jpg")
	if err := os.Symlink(filepath.Join(dir, "photos", "a.jpg"), link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	sel, err := Collect([]string{filepath.Join(dir, "photos")}, true)
	require.NoError(t, err)

	assert.Equal(t, []string{"photos/a.jpg"}, entryPaths(sel), "a link inside a folder should not be sent")
	assert.Equal(t, []string{link}, sel.Skipped, "the link should be reported as skipped")
}

func TestCollectFollowsNamedLink(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "real.txt"), "data")
	link := filepath.Join(dir, "named.txt")
	if err := os.Symlink(filepath.Join(dir, "real.txt"), link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	sel, err := Collect([]string{link}, false)
	require.NoError(t, err)

	require.Len(t, sel.Files, 1)
	assert.Equal(t, "named.txt", sel.Files[0].Path, "a named link should be sent under its own name")
	assert.Equal(t, int64(4), sel.Files[0].Size, "a named link should be sent with its target's size")
}

func TestCollectRefuses(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "one", "a.txt"), "1")
	writeFile(t, filepath.Join(dir, "two", "a.txt"), "2")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "empty"), 0o755))

	tests := []struct {
		name      string
		paths     []string
		recursive bool
	}{
		{name: "folder without recursive", paths: []string{filepath.Join(dir, "one")}},
		{name: "same name twice", paths: []string{filepath.Join(dir, "one", "a.txt"), filepath.Join(dir, "two", "a.txt")}},
		{name: "empty folder", paths: []string{filepath.Join(dir, "empty")}, recursive: true},
		{name: "missing file", paths: []string{filepath.Join(dir, "missing")}},
		{name: "no paths"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Collect(tc.paths, tc.recursive)
			assert.Error(t, err)
		})
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

func entryPaths(sel Selection) []string {
	paths := make([]string, 0, len(sel.Files))
	for _, f := range sel.Files {
		paths = append(paths, f.Path)
	}
	return paths
}

func entrySizes(sel Selection) []int64 {
	sizes := make([]int64, 0, len(sel.Files))
	for _, f := range sel.Files {
		sizes = append(sizes, f.Size)
	}
	return sizes
}
