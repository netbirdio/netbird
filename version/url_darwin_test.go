package version

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInstalledWithBrew(t *testing.T) {
	intel := t.TempDir()
	arm := t.TempDir()
	empty := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(arm, "Cellar", "netbird", "0.85.0"), 0o755))

	assert.True(t, installedWithBrew([]string{empty, arm}), "formula in the second prefix must be found")
	assert.False(t, installedWithBrew([]string{empty, intel}), "no formula in any prefix")
	assert.False(t, installedWithBrew(nil), "no prefixes")
}
