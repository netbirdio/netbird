//go:build linux && !android

package server

import (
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
