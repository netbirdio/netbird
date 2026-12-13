//go:build linux && !android

package server

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/user"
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
// unit left to stop; a manager that runs while systemctl is missing is an
// error, since its units may still be running. Each record is dropped once its
// agent is known to be gone, so on error s keeps only the ones that may still
// run.
func (s *AgentState) Cleanup() error {
	if ownerRunning(s.Owner) {
		log.Debugf("VNC agent cleanup: agents belong to running process %d, keeping them", s.Owner.PID)
		return statemanager.ErrStateRetained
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
	if !systemctlInstalled() {
		return fmt.Errorf("user manager runs but %s is missing", systemctlPath)
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return fmt.Errorf("look up user: %w", err)
	}
	cred, err := credentialFor(u)
	if err != nil {
		return err
	}
	env := userManagerEnvironment(u, uid)

	listed, err := listAgentUnits(cred, env)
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
	if err := stopAgentUnits(cred, env, units...); err != nil {
		return err
	}
	log.Infof("VNC agent cleanup: stopped agent units %v left by a previous run for uid %d", units, uid)
	return nil
}

// userManagerEnvironment is the environment systemctl needs to reach uid's
// user manager.
func userManagerEnvironment(u *user.User, uid uint32) []string {
	runtimeDir := runtimeDirFor(uid)
	return []string{
		"PATH=" + agentDefaultPath,
		"HOME=" + u.HomeDir,
		"USER=" + u.Username,
		"XDG_RUNTIME_DIR=" + runtimeDir,
		"DBUS_SESSION_BUS_ADDRESS=unix:path=" + runtimeDir + "/bus",
	}
}

// killLeftoverAgent terminates a recorded direct-child agent and its process
// group, escalating to SIGKILL when it does not exit in time. A PID that no
// longer names the recorded agent is left alone. It reports an error when the
// agent may still be running.
func killLeftoverAgent(desc string, proc sessionProcess) error {
	if !isLeftoverAgent(proc) {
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
	if err := signalAgent(proc.PID, syscall.SIGKILL); err != nil {
		return fmt.Errorf("SIGKILL: %w", err)
	}
	if agentGone(proc, cleanupGracePeriod) {
		return nil
	}
	return errors.New("still running after SIGKILL")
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
	for isLeftoverAgent(proc) || syscall.Kill(-proc.PID, 0) == nil {
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
	return true
}

// isLeftoverAgent reports whether proc's PID still names the agent it was
// recorded for: same start time, same owner, and an agent command line.
// Anything unreadable is reported as not ours.
func isLeftoverAgent(proc sessionProcess) bool {
	if proc.PID <= 0 || proc.StartTime == 0 {
		return false
	}
	if start, err := processStartTime(proc.PID); err != nil || start != proc.StartTime {
		return false
	}
	if uid, err := processUID(proc.PID); err != nil || uid != proc.UID {
		return false
	}
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", proc.PID))
	if err != nil {
		return false
	}
	return slices.ContainsFunc(bytes.Split(cmdline, []byte{0}), func(arg []byte) bool {
		return string(arg) == vncAgentSubcommand
	})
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
