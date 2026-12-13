//go:build (linux && !android) || (darwin && !ios)

package server

import (
	"maps"
	"sync"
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
	if t.notify != nil {
		t.notify(t.state.clone())
	}
}

func (s *AgentState) clone() *AgentState {
	return &AgentState{
		Units:     maps.Clone(s.Units),
		Processes: maps.Clone(s.Processes),
		Spawned:   s.Spawned,
	}
}
