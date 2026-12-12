//go:build linux && !android

package server

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAgentUnitNameFollowsTheAppNamingConvention(t *testing.T) {
	a, b := agentUnitName(), agentUnitName()
	assert.Regexp(t, `^app-io\.netbird\.vncagent@\d+-\d+\.service$`, a,
		"the portal derives the application id from app-<id>@<instance>.service")
	assert.NotEqual(t, a, b, "two agents must never share a unit name")
}

func TestAgentUnitArgs(t *testing.T) {
	got := agentUnitArgs("app-x@1.service",
		[]string{"XDG_RUNTIME_DIR=/run/user/1000", "WAYLAND_DISPLAY=wayland-0"},
		"/usr/bin/netbird", []string{"vnc-agent", "--socket", "/s"})

	assert.Equal(t, []string{
		"--user", "--quiet", "--collect", "--pipe", "--unit=app-x@1.service",
		"--setenv=XDG_RUNTIME_DIR=/run/user/1000",
		"--setenv=WAYLAND_DISPLAY=wayland-0",
		"--", "/usr/bin/netbird", "vnc-agent", "--socket", "/s",
	}, got)
}

func TestEnsureAgentDesktopEntry(t *testing.T) {
	data := t.TempDir()
	t.Setenv("XDG_DATA_HOME", data)

	require.NoError(t, EnsureAgentDesktopEntry("/opt/netbird/netbird"))
	path := filepath.Join(data, "applications", AgentAppID+".desktop")
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(got), "Name=NetBird VNC Agent")
	assert.Contains(t, string(got), "Exec=/opt/netbird/netbird vnc-agent")
	assert.Contains(t, string(got), "NoDisplay=true")

	info, err := os.Stat(path)
	require.NoError(t, err)
	before := info.ModTime()
	require.NoError(t, EnsureAgentDesktopEntry("/opt/netbird/netbird"))
	info, err = os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, before, info.ModTime(), "an up to date entry is not rewritten")

	require.NoError(t, EnsureAgentDesktopEntry("/usr/bin/netbird"))
	got, err = os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(got), "Exec=/usr/bin/netbird vnc-agent", "a moved binary updates the entry")
}

func TestRemoveAgentDesktopEntry(t *testing.T) {
	data := t.TempDir()
	t.Setenv("XDG_DATA_HOME", data)
	require.NoError(t, EnsureAgentDesktopEntry("/opt/netbird/netbird"))

	require.NoError(t, RemoveAgentDesktopEntry())
	_, err := os.Stat(filepath.Join(data, "applications", AgentAppID+".desktop"))
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.NoError(t, RemoveAgentDesktopEntry(), "removing an absent entry is not an error")
}
