//go:build linux && !android

package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A VNC agent record left by a crashed run is cleaned up by residual state
// restore, which runs whether or not VNC is enabled. The uid has no user
// manager on the test host, so cleanup has nothing to stop and the record is
// dropped.
func TestRestoreResidualStateCleansVNCAgents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	residual := `{"vnc_agents_state":{"units":{"app-io.netbird.vncagent@1-1.service":4242424}}}`
	require.NoError(t, os.WriteFile(path, []byte(residual), 0o600))

	require.NoError(t, RestoreResidualState(context.Background(), path))

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var states map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &states))
	assert.Equal(t, "null", string(states["vnc_agents_state"]), "the cleaned agent record must be dropped from the state file")
}
