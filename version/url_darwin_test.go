package version

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInstalledWithBrew(t *testing.T) {
	cask := t.TempDir()
	formulaOnly := t.TempDir()
	empty := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(cask, "Caskroom", "netbird-ui", "0.85.0"), 0o755))
	// A package install over Homebrew leaves the formula but removes the cask.
	require.NoError(t, os.MkdirAll(filepath.Join(formulaOnly, "Cellar", "netbird", "0.85.0"), 0o755))

	assert.True(t, installedWithBrew([]string{empty, cask}), "cask in the second prefix must be found")
	assert.False(t, installedWithBrew([]string{empty, formulaOnly}), "a formula without the cask is a package install")
	assert.False(t, installedWithBrew(nil), "no prefixes")
}
