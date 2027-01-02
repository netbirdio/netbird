//go:build linux && !android

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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

// Cleaning the VNC agent state by name while the daemon that recorded it still
// runs keeps the record and tells the caller why, instead of reporting it
// cleaned. This test process stands in for that daemon.
func TestCleanStateByNameKeepsAgentsOfARunningOwner(t *testing.T) {
	raw, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Skip("no procfs")
	}
	// Field 22, the start time, counted from the last ')' as field 3 onward.
	fields := strings.Fields(string(raw[bytes.LastIndexByte(raw, ')')+1:]))
	require.Greater(t, len(fields), 19)
	pid := os.Getpid()

	path := filepath.Join(t.TempDir(), "state.json")
	residual := fmt.Sprintf(`{"vnc_agents_state":{"owner":{"pid":%d,"startTime":%s},"units":{"app-io.netbird.vncagent@1-1.service":4242424}},"other":{"x":1}}`,
		pid, fields[19])
	require.NoError(t, os.WriteFile(path, []byte(residual), 0o600))

	resp, err := cleanStateByName(context.Background(), path, "vnc_agents_state")
	assert.Nil(t, resp, "a kept state must not be counted as cleaned")
	st := status.Convert(err)
	assert.Equal(t, codes.Aborted, st.Code(), "a kept state is reported apart from failures")
	assert.Equal(t, fmt.Sprintf("kept because its owner, process %d, is still running", pid), st.Message())

	saved, err := os.ReadFile(path)
	require.NoError(t, err)
	var states map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(saved, &states))
	assert.Contains(t, string(states["vnc_agents_state"]), "app-io.netbird.vncagent@1-1.service", "the record must be kept")
	assert.JSONEq(t, `{"x":1}`, string(states["other"]), "other states must be untouched")
}

// Cleaning every state does not count one that its cleanup kept. This test
// process stands in for the daemon that recorded the VNC agents, so their
// record is kept.
func TestCleanAllStatesDoesNotCountKeptStates(t *testing.T) {
	raw, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Skip("no procfs")
	}
	fields := strings.Fields(string(raw[bytes.LastIndexByte(raw, ')')+1:]))
	require.Greater(t, len(fields), 19)

	path := filepath.Join(t.TempDir(), "state.json")
	residual := fmt.Sprintf(`{"vnc_agents_state":{"owner":{"pid":%d,"startTime":%s},"units":{"app-io.netbird.vncagent@1-1.service":4242424}}}`,
		os.Getpid(), fields[19])
	require.NoError(t, os.WriteFile(path, []byte(residual), 0o600))

	resp, err := cleanAllStates(context.Background(), path)
	require.NoError(t, err)
	assert.Equal(t, int32(0), resp.CleanedStates, "a kept state must not be counted as cleaned")
}

// A state file that cannot be read still goes through the cleanup on clean
// --all: the error reported is the cleanup's, not the count's, so the steps
// the cleanup runs regardless of the file, such as flushing marked routes, ran.
func TestCleanAllStatesRunsTheCleanupForAnUnreadableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	require.NoError(t, os.WriteFile(path, []byte(`{not json`), 0o600))

	_, err := cleanAllStates(context.Background(), path)
	require.Error(t, err, "an unreadable file fails the cleanup")
	assert.Contains(t, status.Convert(err).Message(), "failed to clean all states",
		"the failed count must not stop the cleanup from running")
}
