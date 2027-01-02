//go:build (linux && !android) || (darwin && !ios)

package server

import (
	"maps"
	"os"
	"sync"

	log "github.com/sirupsen/logrus"
)

var (
	// thisOwner identifies this process in the records it writes.
	thisOwner = sync.OnceValue(func() agentOwner {
		owner, err := processOwner(os.Getpid())
		if err != nil {
			log.Debugf("identify this process for VNC agent records: %v", err)
		}
		return owner
	})

	// ownAgents holds the latest state of every tracker of this process that
	// records an agent, so residual state cleanup never stops an agent this
	// process runs.
	ownAgents = struct {
		mu     sync.Mutex
		states map[*agentTracker]*AgentState
	}{states: make(map[*agentTracker]*AgentState)}
)

// agentTracker keeps the AgentState of one agent manager and hands a copy to
// notify after every change, so the daemon can persist it. A nil tracker and a
// nil notify record nothing.
type agentTracker struct {
	mu     sync.Mutex
	state  AgentState
	notify func(*AgentState)
}

func newAgentTracker(notify func(*AgentState)) *agentTracker {
	return &agentTracker{notify: notify}
}

// update applies change and reports the result. notify runs under the
// tracker's lock so the daemon never receives two snapshots out of order.
func (t *agentTracker) update(change func(*AgentState)) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	change(&t.state)
	t.state.Owner = thisOwner()
	publishOwnAgents(t, t.state.clone())
	if t.notify != nil {
		t.notify(t.state.clone())
	}
}

// publishOwnAgents records state as the latest of tracker t.
func publishOwnAgents(t *agentTracker, state *AgentState) {
	ownAgents.mu.Lock()
	defer ownAgents.mu.Unlock()
	if state.Empty() {
		delete(ownAgents.states, t)
		return
	}
	ownAgents.states[t] = state
}

// ownsAgent reports whether any tracker of this process holds a record that
// match accepts.
func ownsAgent(match func(*AgentState) bool) bool {
	ownAgents.mu.Lock()
	defer ownAgents.mu.Unlock()
	for _, state := range ownAgents.states {
		if match(state) {
			return true
		}
	}
	return false
}

func (s *AgentState) clone() *AgentState {
	return &AgentState{
		Owner:     s.Owner,
		Units:     maps.Clone(s.Units),
		Processes: maps.Clone(s.Processes),
		Spawned:   s.Spawned,
	}
}

// ownerRunning reports whether the process o identifies is still running. An
// owner that was not identified is not running.
func ownerRunning(o agentOwner) bool {
	if o.PID <= 0 || o.StartTime == 0 {
		return false
	}
	current, err := processOwner(o.PID)
	return err == nil && current == o
}
