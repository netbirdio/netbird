//go:build darwin && !ios

package server

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeDarwinAgents replaces the agent scan and kill for one test and reports
// how many times the kill ran.
func fakeDarwinAgents(t *testing.T, pids []int) *int {
	t.Helper()
	prevList, prevStop := listVNCAgents, stopVNCAgents
	stops := 0
	listVNCAgents = func() ([]int, error) { return pids, nil }
	stopVNCAgents = func() { stops++ }
	t.Cleanup(func() { listVNCAgents, stopVNCAgents = prevList, prevStop })
	return &stops
}

func TestAgentTrackerRecordsSpawn(t *testing.T) {
	var last *AgentState
	tr := newAgentTracker(func(s *AgentState) { last = s })

	tr.setSpawned(true)
	require.NotNil(t, last)
	assert.True(t, last.Spawned, "a spawned agent must be recorded")

	tr.setSpawned(false)
	assert.True(t, last.Empty(), "a stopped agent must leave no record")
}

func TestAgentStateCleanupStopsResidualAgents(t *testing.T) {
	stops := fakeDarwinAgents(t, []int{4242})
	state := &AgentState{Spawned: true}
	require.NoError(t, state.Cleanup())
	assert.Equal(t, 1, *stops, "a leftover agent must be stopped")
	assert.True(t, state.Empty())
}

func TestAgentStateCleanupWithNothingLeft(t *testing.T) {
	stops := fakeDarwinAgents(t, nil)
	state := &AgentState{Spawned: true}
	require.NoError(t, state.Cleanup())
	assert.Zero(t, *stops, "nothing must be killed when no agent is left")
	assert.True(t, state.Empty())
}
