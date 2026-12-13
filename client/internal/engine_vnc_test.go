//go:build !js && !ios && !android

package internal

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/approval"
	"github.com/netbirdio/netbird/client/internal/statemanager"
	vncserver "github.com/netbirdio/netbird/client/vnc/server"
)

// TestApprovalCause checks that each way the broker can refuse arrives at
// the VNC server as the matching cause. Without this the server sees one
// opaque error and tells every caller it was denied, which reads as "the
// user said no" even when no prompt was ever answered or shown.
func TestApprovalCause(t *testing.T) {
	cases := []struct {
		name string
		in   error
		want error
	}{
		{"denied", approval.ErrDenied, vncserver.ErrApprovalDenied},
		{"timeout", approval.ErrTimeout, vncserver.ErrApprovalTimeout},
		{"no_subscriber", approval.ErrNoSubscriber, vncserver.ErrApprovalUnavailable},
		{"prompt_not_shown", approval.ErrPromptNotShown, vncserver.ErrApprovalUnavailable},
		// Wrapped on the way in: the broker may add context, and the
		// classification must survive it.
		{"wrapped_timeout", fmt.Errorf("request: %w", approval.ErrTimeout), vncserver.ErrApprovalTimeout},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := approvalCause(tc.in)
			assert.ErrorIs(t, got, tc.want, "broker error %v must classify as %v", tc.in, tc.want)
		})
	}
}

// TestApprovalCausePreservesUnavailableDetail: the two unavailable causes
// mean different things to whoever reads the daemon log ("nobody was
// listening" versus "somebody was, and never got it"), so collapsing them
// onto one sentinel must not discard which one occurred.
func TestApprovalCausePreservesUnavailableDetail(t *testing.T) {
	got := approvalCause(approval.ErrPromptNotShown)
	assert.ErrorIs(t, got, vncserver.ErrApprovalUnavailable)
	assert.ErrorIs(t, got, approval.ErrPromptNotShown, "the specific cause must stay readable in the log")
}

// TestApprovalCausePassesThroughUnknown keeps an error the mapping does not
// recognise intact, so the daemon log still shows what actually happened.
// The server rejects it as a denial either way.
func TestApprovalCausePassesThroughUnknown(t *testing.T) {
	for _, err := range []error{context.Canceled, errors.New("something else")} {
		assert.ErrorIs(t, approvalCause(err), err, "unknown cause must pass through unchanged")
	}
}

// The engine's state manager must accept the VNC crash-recovery records, or
// UpdateState refuses them and nothing reaches the state file for the next
// start to clean up.
func TestPersistVNCProcessesReachesStateManager(t *testing.T) {
	mgr := statemanager.NewInMemory()
	registerVNCStates(mgr)
	e := &Engine{stateManager: mgr}

	state := &vncserver.ShutdownState{}
	e.persistVNCProcesses(state)

	got := mgr.GetState(&vncserver.ShutdownState{})
	require.NotNil(t, got, "the virtual-session state must be held by the state manager")
	assert.Same(t, state, got, "the persisted state must be the one the server reported")
}

// The agent record is held while an agent runs and dropped once none is left,
// so a clean run leaves nothing for the next start to clean up.
func TestPersistVNCAgentsTracksLiveAgents(t *testing.T) {
	mgr := statemanager.NewInMemory()
	registerVNCStates(mgr)
	e := &Engine{stateManager: mgr}

	e.persistVNCAgents(&vncserver.AgentState{Units: map[string]uint32{"app-io.netbird.vncagent@1-1.service": 1000}})
	got, ok := mgr.GetState(&vncserver.AgentState{}).(*vncserver.AgentState)
	require.True(t, ok, "a live agent must be held by the state manager")
	assert.Len(t, got.Units, 1, "the recorded unit must be persisted")

	e.persistVNCAgents(&vncserver.AgentState{})
	assert.Nil(t, mgr.GetState(&vncserver.AgentState{}), "no agent left must drop the record")
}
