//go:build darwin && !ios

package server

import (
	log "github.com/sirupsen/logrus"
)

var (
	// listVNCAgents and stopVNCAgents find and stop the agents on the machine.
	// Tests replace them.
	listVNCAgents = vncAgentPIDs
	stopVNCAgents = killAllVNCAgents
)

// Cleanup stops the agents a previous daemon run left behind. They are found
// by command line, since an agent started through launchctl asuser keeps no
// link to the daemon that started it.
func (s *AgentState) Cleanup() error {
	if !s.Spawned {
		return nil
	}
	pids, err := listVNCAgents()
	if err != nil {
		return err
	}
	if len(pids) == 0 {
		log.Debug("VNC agent cleanup: no agent left by a previous run")
		s.Spawned = false
		return nil
	}
	log.Infof("VNC agent cleanup: stopping agents %v left by a previous run", pids)
	if err := stopVNCAgents(); err != nil {
		return err
	}
	s.Spawned = false
	return nil
}

func (t *agentTracker) setSpawned(spawned bool) {
	t.update(func(s *AgentState) { s.Spawned = spawned })
}
