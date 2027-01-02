//go:build linux && !android

package cmd

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDropAgentPrivilegesRefusesRootTarget(t *testing.T) {
	err := dropAgentPrivileges(0)
	require.Error(t, err, "the agent must never keep running as root")
	assert.Contains(t, err.Error(), "root")
}

func TestDropAgentPrivilegesRefusesOtherUser(t *testing.T) {
	err := dropAgentPrivileges(uint32(os.Getuid()) + 1)
	require.Error(t, err, "an agent started as another user than the target must refuse to run")
	assert.Contains(t, err.Error(), "want")
}

func TestDropAgentPrivilegesAcceptsTargetUser(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("uid 0 is refused as a target by design")
	}
	assert.NoError(t, dropAgentPrivileges(uint32(os.Getuid())))
}
