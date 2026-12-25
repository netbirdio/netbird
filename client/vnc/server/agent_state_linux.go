//go:build linux && !android

package server

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/hashicorp/go-multierror"
	log "github.com/sirupsen/logrus"

	nberrors "github.com/netbirdio/netbird/client/errors"
	"github.com/netbirdio/netbird/client/internal/statemanager"
)

// Cleanup stops the agents a previous daemon run left behind: every agent unit
// in the user manager of each recorded uid, and each recorded direct child that
// is still the process it was recorded as. A user whose manager is gone has no
// unit left to stop; a manager that runs but cannot be reached is an error,
// since its units may still be running. Each record is dropped once its
// agent is known to be gone, so on error s keeps only the ones that may still
// run.
func (s *AgentState) Cleanup() error {
	if ownerRunning(s.Owner) {
		return statemanager.Retained(fmt.Sprintf("its owner, process %d, is still running", s.Owner.PID))
	}
	var merr *multierror.Error
	failedUIDs := make(map[uint32]bool)
	for _, uid := range recordedUIDs(s.Units) {
		if err := stopLeftoverUnits(uid); err != nil {
			merr = multierror.Append(merr, fmt.Errorf("uid %d: %w", uid, err))
			failedUIDs[uid] = true
		}
	}
	maps.DeleteFunc(s.Units, func(_ string, uid uint32) bool { return !failedUIDs[uid] })
	maps.DeleteFunc(s.Processes, func(desc string, proc sessionProcess) bool {
		if err := killLeftoverAgent(desc, proc); err != nil {
			merr = multierror.Append(merr, fmt.Errorf("%s: %w", desc, err))
			return false
		}
		return true
	})
	return nberrors.FormatErrorOrNil(merr)
}

// recordedUIDs returns the distinct uids of units, sorted.
func recordedUIDs(units map[string]uint32) []uint32 {
	var uids []uint32
	for _, uid := range units {
		if !slices.Contains(uids, uid) {
			uids = append(uids, uid)
		}
	}
	slices.Sort(uids)
	return uids
}

// stopLeftoverUnits stops every agent unit loaded in uid's user manager.
func stopLeftoverUnits(uid uint32) error {
	if !userManagerRunning(uid) {
		log.Debugf("VNC agent cleanup: no systemd user manager for uid %d, nothing to stop", uid)
		return nil
	}
	listed, err := listAgentUnits(uid)
	if err != nil {
		return err
	}
	units := slices.DeleteFunc(listed, func(unit string) bool {
		if !ownsAgent(func(s *AgentState) bool { _, ok := s.Units[unit]; return ok }) {
			return false
		}
		log.Debugf("VNC agent cleanup: unit %s belongs to this process, keeping it", unit)
		return true
	})
	if len(units) == 0 {
		log.Debugf("VNC agent cleanup: no agent unit left for uid %d", uid)
		return nil
	}
	if err := stopAgentUnits(uid, units...); err != nil {
		return err
	}
	log.Infof("VNC agent cleanup: stopped agent units %v left by a previous run for uid %d", units, uid)
	return nil
}

// killLeftoverAgent terminates a recorded direct-child agent and its process
// group, escalating to SIGKILL when it does not exit in time. A PID that no
// longer names the recorded agent is left alone. It reports an error when the
// agent may still be running.
func killLeftoverAgent(desc string, proc sessionProcess) error {
	ours, err := isLeftoverAgent(proc)
	if err != nil {
		// Keep the record for a later retry rather than taking an unreadable
		// process for a stopped one.
		return err
	}
	if !ours {
		if orphanedGroupIsAgents(proc) {
			return killOrphanedGroup(desc, proc)
		}
		log.Debugf("VNC agent cleanup: %s is not running anymore", desc)
		return nil
	}
	log.Infof("VNC agent cleanup: stopping %s left by a previous run (uid %d)", desc, proc.UID)
	if err := signalAgent(proc.PID, syscall.SIGTERM); err != nil {
		return fmt.Errorf("SIGTERM: %w", err)
	}
	if agentGone(proc, cleanupGracePeriod) {
		return nil
	}
	// Re-check before escalating: a process that can no longer be inspected may
	// be gone and its pid reused, so keep the record for a later retry.
	if ours, err := isLeftoverAgent(proc); err != nil {
		return err
	} else if !ours {
		if orphanedGroupIsAgents(proc) {
			return killOrphanedGroup(desc, proc)
		}
		return nil
	}
	if err := signalAgent(proc.PID, syscall.SIGKILL); err != nil {
		return fmt.Errorf("SIGKILL: %w", err)
	}
	if agentGone(proc, cleanupGracePeriod) {
		return nil
	}
	return errors.New("still running after SIGKILL")
}

// orphanedGroupIsAgents reports whether the process group the recorded agent
// led still has members although the agent itself is gone, and they can only
// be what the agent left behind.
//
// The kernel keeps a pid allocated while any process still uses it as its
// process group or session id, and a process can only create a group whose id
// is its own pid. So a group with the agent's pid as its id was made either by
// the agent, or by a later process that was given the pid after the agent's
// group had emptied and led a group of its own. Requiring that no process
// holds the pid now, and that every member is owned by the agent's user and in
// the session the agent was started in, leaves the second case only for a
// process of that same user and session, started after the agent and its
// whole group were gone, that got the agent's pid and made its own group. A
// record without a session id is never matched.
func orphanedGroupIsAgents(proc sessionProcess) bool {
	if proc.PID <= 0 || proc.SID <= 0 {
		return false
	}
	if err := syscall.Kill(proc.PID, 0); !errors.Is(err, syscall.ESRCH) {
		// The pid still names a process, which isLeftoverAgent did not
		// recognise as the agent.
		return false
	}
	members, err := groupMembers(proc.PID)
	if err != nil {
		log.Debugf("VNC agent cleanup: list process group %d: %v", proc.PID, err)
		return false
	}
	if len(members) == 0 {
		return false
	}
	for _, pid := range members {
		_, sid, err := processGroupAndSession(pid)
		if err != nil || sid != proc.SID {
			return false
		}
		if uid, err := processUID(pid); err != nil || uid != proc.UID {
			return false
		}
	}
	return true
}

// groupMembers returns the processes whose process group is pgid.
func groupMembers(pgid int) ([]int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var members []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if pgrp, _, err := processGroupAndSession(pid); err == nil && pgrp == pgid {
			members = append(members, pid)
		}
	}
	return members, nil
}

// killOrphanedGroup terminates the members left in the process group of a
// recorded agent that is itself gone, escalating to SIGKILL, and reports an
// error when some may still be running.
func killOrphanedGroup(desc string, proc sessionProcess) error {
	log.Infof("VNC agent cleanup: %s is gone, stopping what is left of its process group (uid %d)", desc, proc.UID)
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		if err := syscall.Kill(-proc.PID, sig); err != nil {
			if errors.Is(err, syscall.ESRCH) {
				return nil
			}
			return fmt.Errorf("signal process group %d: %w", proc.PID, err)
		}
		if groupGone(proc.PID, cleanupGracePeriod) {
			return nil
		}
	}
	return errors.New("process group still running after SIGKILL")
}

// signalAgent signals the agent's process group, which it leads, and the agent
// alone when the group cannot be signalled. An agent that is already gone is
// not an error.
func signalAgent(pid int, sig syscall.Signal) error {
	groupErr := syscall.Kill(-pid, sig)
	if groupErr == nil {
		return nil
	}
	err := syscall.Kill(pid, sig)
	if err == nil || errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return fmt.Errorf("group: %w, process: %w", groupErr, err)
}

// agentGone polls until proc no longer names a running agent and its process
// group, which the agent leads, has no member left, or grace expires. It
// reports whether both are gone.
func agentGone(proc sessionProcess, grace time.Duration) bool {
	deadline := time.Now().Add(grace)
	for agentMayRun(proc) || syscall.Kill(-proc.PID, 0) == nil {
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
	return true
}

// agentMayRun reports whether proc may still be running: it is the agent, or
// it could not be inspected.
func agentMayRun(proc sessionProcess) bool {
	ours, err := isLeftoverAgent(proc)
	return ours || err != nil
}

// isLeftoverAgent reports whether proc's PID still names the agent it was
// recorded for: same start time, same owner, and an agent command line. A
// process that is gone, or is someone else, is reported as not ours. An error
// means the process could not be inspected, so it may still be the agent.
func isLeftoverAgent(proc sessionProcess) (bool, error) {
	if proc.PID <= 0 || proc.StartTime == 0 {
		return false, nil
	}
	start, err := processStartTime(proc.PID)
	if err != nil {
		return false, inspectError(proc.PID, "start time", err)
	}
	if start != proc.StartTime {
		return false, nil
	}
	uid, err := processUID(proc.PID)
	if err != nil {
		return false, inspectError(proc.PID, "owner", err)
	}
	if uid != proc.UID {
		return false, nil
	}
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", proc.PID))
	if err != nil {
		return false, inspectError(proc.PID, "command line", err)
	}
	return slices.ContainsFunc(bytes.Split(cmdline, []byte{0}), func(arg []byte) bool {
		return string(arg) == vncAgentSubcommand
	}), nil
}

// inspectError returns nil when err says the process is gone, and err with
// what was being read otherwise.
func inspectError(pid int, what string, err error) error {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return fmt.Errorf("read %s of process %d: %w", what, pid, err)
}

func (t *agentTracker) addUnit(unit string, uid uint32) {
	t.update(func(s *AgentState) {
		if s.Units == nil {
			s.Units = make(map[string]uint32)
		}
		s.Units[unit] = uid
	})
}

func (t *agentTracker) removeUnit(unit string) {
	t.update(func(s *AgentState) { delete(s.Units, unit) })
}

// removeUnitsOf drops the records of every unit run by uid's user manager.
func (t *agentTracker) removeUnitsOf(uid uint32) {
	t.update(func(s *AgentState) {
		maps.DeleteFunc(s.Units, func(_ string, u uint32) bool { return u == uid })
	})
}

func (t *agentTracker) addProcess(desc string, proc sessionProcess) {
	t.update(func(s *AgentState) {
		if s.Processes == nil {
			s.Processes = make(map[string]sessionProcess)
		}
		s.Processes[desc] = proc
	})
}

func (t *agentTracker) removeProcess(desc string) {
	t.update(func(s *AgentState) { delete(s.Processes, desc) })
}

// processOwner identifies the process pid by its start time.
func processOwner(pid int) (agentOwner, error) {
	start, err := processStartTime(pid)
	if err != nil {
		return agentOwner{}, err
	}
	return agentOwner{PID: pid, StartTime: start}, nil
}
