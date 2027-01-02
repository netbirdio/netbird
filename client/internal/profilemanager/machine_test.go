package profilemanager

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/mdm"
)

func machineTestDir(t *testing.T) string {
	t.Helper()
	previous := DefaultConfigPathDir
	DefaultConfigPathDir = t.TempDir()
	t.Cleanup(func() { DefaultConfigPathDir = previous })
	return filepath.Join(DefaultConfigPathDir, machineIdentityFile)
}

func TestMachineConfigKeepsItsIdentity(t *testing.T) {
	machineTestDir(t)
	policy := mdm.NewPolicy(map[string]any{
		mdm.KeyManagementURL:      "https://vpn.example.com:443",
		mdm.KeyDisableAutoConnect: true,
	})

	first, err := LoadMachineConfig(policy)
	require.NoError(t, err)
	assert.NotEmpty(t, first.PrivateKey)
	assert.Equal(t, "vpn.example.com:443", first.ManagementURL.Host)
	assert.False(t, first.DisableAutoConnect, "the machine tunnel connects whatever the users' profiles do")

	second, err := LoadMachineConfig(policy)
	require.NoError(t, err)
	assert.Equal(t, first.PrivateKey, second.PrivateKey, "a new key would be a new peer")
	assert.Equal(t, first.AuthKey, second.AuthKey)
	assert.Equal(t, first.SSHKey, second.SSHKey)
}

// Settings come from the policy alone, so planting some in the file does
// nothing.
func TestMachineConfigIgnoresStoredSettings(t *testing.T) {
	path := machineTestDir(t)
	planted, err := json.Marshal(map[string]any{
		"ServerSSHAllowed": true, "EnableSSHRoot": true, "WgIface": "planted0",
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, planted, 0o600))

	config, err := LoadMachineConfig(mdm.NewPolicy(nil))
	require.NoError(t, err)
	assert.NotEqual(t, "planted0", config.WgIface)
	assert.False(t, config.EnableSSHRoot != nil && *config.EnableSSHRoot)
	assert.False(t, config.ServerSSHAllowed != nil && *config.ServerSSHAllowed)
}

func TestMachineConfigReplacesACorruptIdentity(t *testing.T) {
	path := machineTestDir(t)
	require.NoError(t, os.WriteFile(path, []byte("{truncated"), 0o600))

	config, err := LoadMachineConfig(mdm.NewPolicy(nil))
	require.NoError(t, err)
	stored, err := readMachineIdentity(path)
	require.NoError(t, err)
	assert.Equal(t, config.PrivateKey, stored.PrivateKey)
}

// Every user can put something else in place of the file before NetBird is
// installed.
func TestMachineConfigReplacesWhatIsNotAFile(t *testing.T) {
	t.Run("directory", func(t *testing.T) {
		path := machineTestDir(t)
		require.NoError(t, os.MkdirAll(filepath.Join(path, "content"), 0o700))
		_, err := LoadMachineConfig(mdm.NewPolicy(nil))
		require.NoError(t, err)
		assertRegularFile(t, path)
	})
	t.Run("link", func(t *testing.T) {
		path := machineTestDir(t)
		target := filepath.Join(t.TempDir(), "target.json")
		require.NoError(t, os.WriteFile(target, []byte(`{"PrivateKey":"planted"}`), 0o600))
		if err := os.Symlink(target, path); err != nil {
			t.Skipf("create a link: %v", err)
		}
		config, err := LoadMachineConfig(mdm.NewPolicy(nil))
		require.NoError(t, err)
		assert.NotEqual(t, "planted", config.PrivateKey)
		assertRegularFile(t, path)
		assert.FileExists(t, target, "the link is removed, not what it points to")
	})
}

func assertRegularFile(t *testing.T, path string) {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular(), "%s", info.Mode())
}
