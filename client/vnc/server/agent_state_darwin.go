//go:build darwin && !ios

package server

import (
	"fmt"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/netbirdio/netbird/client/internal/statemanager"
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
	if ownerRunning(s.Owner) {
		log.Debugf("VNC agent cleanup: agent belongs to running process %d, keeping it", s.Owner.PID)
		return statemanager.ErrStateRetained
	}
	if ownsAgent(func(own *AgentState) bool { return own.Spawned }) {
		// Spawning stops every stray agent first, so whatever this record
		// named is already gone, and the agent running now is this process's.
		log.Debug("VNC agent cleanup: this process runs the agent, nothing left to stop")
		s.Spawned = false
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

// processOwner identifies the process pid by its start time.
func processOwner(pid int) (agentOwner, error) {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return agentOwner{}, fmt.Errorf("sysctl kern.proc.pid %d: %w", pid, err)
	}
	start := info.Proc.P_starttime
	return agentOwner{PID: pid, StartTime: uint64(start.Sec)*1_000_000 + uint64(start.Usec)}, nil
}
