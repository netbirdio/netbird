//go:build !js && !ios && !android

package internal

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/statemanager"
	vncserver "github.com/netbirdio/netbird/client/vnc/server"
)

func savedAgentUnits(t *testing.T, path string) map[string]uint32 {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var states map[string]*vncserver.AgentState
	require.NoError(t, json.Unmarshal(data, &states))
	record := states["vnc_agents_state"]
	if record == nil {
		return nil
	}
	return record.Units
}

// A record an earlier run could not clean up stays in the state file across
// saves and agent changes of this run.
func TestVNCAgentRecordOfEarlierRunIsKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"vnc_agents_state":{"units":{"old.service":1000}}}`), 0o600))
	mgr := statemanager.New(path)
	registerVNCStates(mgr)
	e := &Engine{stateManager: mgr}

	e.persistVNCProcesses(&vncserver.ShutdownState{})
	require.NoError(t, mgr.PersistState(context.Background()))
	assert.Equal(t, map[string]uint32{"old.service": 1000}, savedAgentUnits(t, path), "an unrelated save must keep the record")

	persist := e.vncAgentPersister()
	persist(&vncserver.AgentState{Units: map[string]uint32{"new.service": 1001}})
	assert.Equal(t, map[string]uint32{"old.service": 1000, "new.service": 1001}, savedAgentUnits(t, path), "a new agent must not replace the record")

	persist(&vncserver.AgentState{})
	assert.Equal(t, map[string]uint32{"old.service": 1000}, savedAgentUnits(t, path), "stopping the new agent must keep the record")
}

// The record reaches the state file without waiting for the periodic save.
func TestPersistVNCAgentsWritesImmediately(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	mgr := statemanager.New(path)
	registerVNCStates(mgr)
	e := &Engine{stateManager: mgr}

	e.persistVNCAgents(&vncserver.AgentState{Units: map[string]uint32{"a.service": 1000}})
	assert.Equal(t, map[string]uint32{"a.service": 1000}, savedAgentUnits(t, path))
}
