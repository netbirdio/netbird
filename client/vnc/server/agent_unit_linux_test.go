//go:build linux && !android

package server

import (
	"errors"
	"os/exec"
	"path"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAgentUnitNameFollowsTheAppNamingConvention(t *testing.T) {
	a, b := agentUnitName(), agentUnitName()
	assert.Regexp(t, `^app-io\.netbird\.vncagent@\d+-\d+\.service$`, a,
		"the portal derives the application id from app-<id>@<instance>.service")
	assert.NotEqual(t, a, b, "two agents must never share a unit name")

	matched, err := path.Match(staleAgentUnits, a)
	require.NoError(t, err)
	assert.True(t, matched, "the stale unit pattern %q must match agent unit %q", staleAgentUnits, a)
	matched, _ = path.Match(staleAgentUnits, "app-org.kde.dolphin@1.service")
	assert.False(t, matched, "the stale unit pattern must not match other applications")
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

// A unit started with --collect is gone once its agent exits, and systemctl
// reports stopping it with exit status 5. That is the stopped state the caller
// asked for, not a failure.
func TestUnitNotLoaded(t *testing.T) {
	notLoaded := exec.Command("sh", "-c", "exit 5").Run()
	require.Error(t, notLoaded)
	assert.True(t, unitNotLoaded(notLoaded), "exit status 5 means the unit is not loaded")

	other := exec.Command("sh", "-c", "exit 1").Run()
	require.Error(t, other)
	assert.False(t, unitNotLoaded(other), "any other exit status is a real failure")

	assert.False(t, unitNotLoaded(errors.New("plain")), "an error without an exit status is a real failure")
	assert.False(t, unitNotLoaded(nil))
}
