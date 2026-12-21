package server

// AgentState records the per-session VNC agents the daemon has started and not
// yet stopped, so a daemon that dies without stopping them can stop them on its
// next start. An orphaned agent can no longer be reached, since its socket and
// token are gone, but it keeps its desktop portal session, and with it screen
// and input access, until the user logs out.
//
// The state is registered whether or not VNC is enabled, so a daemon restarted
// with VNC turned off still cleans up what the previous run left behind.
// Residual state cleanup also runs while a daemon is up, so Cleanup leaves
// alone the agents of a process that is still running, this one included.
type AgentState struct {
	// Owner is the daemon process that recorded the agents.
	Owner agentOwner `json:"owner"`
	// Units maps the name of a transient systemd user unit running an agent to
	// the uid whose user manager runs it. Linux only.
	Units map[string]uint32 `json:"units,omitempty"`
	// Processes maps a description to an agent started as a direct child of
	// the daemon. Linux only.
	Processes map[string]sessionProcess `json:"processes,omitempty"`
	// Spawned is set while an agent started by the daemon may be running.
	// macOS only.
	Spawned bool `json:"spawned,omitempty"`
}

// agentOwner identifies a daemon process. The start time tells it apart from a
// later process that reuses its PID.
type agentOwner struct {
	PID       int    `json:"pid,omitempty"`
	StartTime uint64 `json:"startTime,omitempty"`
}

// Name returns the state name for the state manager.
func (s *AgentState) Name() string {
	return "vnc_agents_state"
}

// Empty reports whether the state records no agent.
func (s *AgentState) Empty() bool {
	return len(s.Units) == 0 && len(s.Processes) == 0 && !s.Spawned
}

// Merge adds the agents other records to s. The owner stays that of s, as does
// any entry both record.
func (s *AgentState) Merge(other *AgentState) {
	if other == nil {
		return
	}
	if len(other.Units) > 0 {
		if s.Units == nil {
			s.Units = make(map[string]uint32, len(other.Units))
		}
		copyMissing(s.Units, other.Units)
	}
	if len(other.Processes) > 0 {
		if s.Processes == nil {
			s.Processes = make(map[string]sessionProcess, len(other.Processes))
		}
		copyMissing(s.Processes, other.Processes)
	}
	s.Spawned = s.Spawned || other.Spawned
}

// copyMissing adds to dst the entries of src whose key dst does not hold.
func copyMissing[V any](dst, src map[string]V) {
	for key, value := range src {
		if _, ok := dst[key]; !ok {
			dst[key] = value
		}
	}
}
