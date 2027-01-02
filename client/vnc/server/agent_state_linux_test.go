//go:build linux && !android

package server

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/statemanager"
)

// recordingTracker returns a tracker and the last state it reported.
func recordingTracker() (*agentTracker, func() *AgentState) {
	var mu sync.Mutex
	var last *AgentState
	tr := newAgentTracker(func(s *AgentState) {
		mu.Lock()
		defer mu.Unlock()
		last = s
	})
	return tr, func() *AgentState {
		mu.Lock()
		defer mu.Unlock()
		return last
	}
}

// A successful stop of every agent unit of a user, as done before each spawn,
// clears the records of units whose own stop had failed.
func TestAgentTrackerRemoveUnitsOf(t *testing.T) {
	tr, last := recordingTracker()
	tr.addUnit("a", 1000)
	tr.addUnit("b", 1000)
	tr.addUnit("c", 1001)
	tr.removeUnitsOf(1000)
	assert.Equal(t, map[string]uint32{"c": 1001}, last().Units, "only the other user's unit must stay recorded")
}

// The tracker hands out copies: a snapshot the daemon holds must not change
// when the manager records the next agent.
func TestAgentTrackerReportsCopies(t *testing.T) {
	tr, last := recordingTracker()
	tr.addUnit("a", 1)
	first := last()
	tr.addUnit("b", 2)
	assert.Len(t, first.Units, 1, "an earlier snapshot must not see later changes")
	assert.Len(t, last().Units, 2)
}

// A residual unit record makes the next start stop every agent unit in that
// user's manager and drop the record.
func TestAgentStateCleanupStopsResidualUnits(t *testing.T) {
	f := newFakeUserManager(true, "app-io.netbird.vncagent@12-1.service", "app-io.netbird.vncagent@12-2.service")
	f.install(t)

	state := &AgentState{Units: map[string]uint32{"app-io.netbird.vncagent@12-1.service": uint32(os.Getuid())}}
	require.NoError(t, state.Cleanup())

	assert.Equal(t, []string{
		"list " + staleAgentUnits,
		"stop app-io.netbird.vncagent@12-1.service",
		"stop app-io.netbird.vncagent@12-2.service",
	}, f.changes(), "every leftover agent unit of the user must be stopped")
	assert.Empty(t, f.loaded(), "the units must be gone")
	assert.True(t, state.Empty(), "a cleaned state must hold no record")
}

// Nothing to stop is not an error, and no stop is issued.
func TestAgentStateCleanupWithNoUnitLeft(t *testing.T) {
	f := newFakeUserManager(true)
	f.install(t)

	state := &AgentState{Units: map[string]uint32{"app-io.netbird.vncagent@12-1.service": uint32(os.Getuid())}}
	require.NoError(t, state.Cleanup())
	assert.Equal(t, []string{"list " + staleAgentUnits}, f.changes(), "only the listing must run when no unit is left")
	assert.True(t, state.Empty())
}

// A user whose manager is gone, because they logged out, has no unit left to
// stop. That must count as done rather than block startup.
func TestAgentStateCleanupWithoutUserManager(t *testing.T) {
	f := newFakeUserManager(false)
	f.install(t)

	state := &AgentState{Units: map[string]uint32{"app-io.netbird.vncagent@12-1.service": 4242}}
	require.NoError(t, state.Cleanup())
	assert.Empty(t, f.changes(), "no call can reach a manager that is gone")
	assert.True(t, state.Empty())
}

// A manager that runs but cannot be reached may still hold agent units, so the
// record must survive for a later attempt rather than count as cleaned.
func TestAgentStateCleanupWithUnreachableManager(t *testing.T) {
	f := newFakeUserManager(true, "app-io.netbird.vncagent@12-1.service")
	f.dialErr = errors.New("authenticate to user manager: rejected")
	f.install(t)

	state := &AgentState{Units: map[string]uint32{"app-io.netbird.vncagent@12-1.service": uint32(os.Getuid())}}
	assert.Error(t, state.Cleanup(), "a running manager that cannot be reached must be reported")
	assert.NotEmpty(t, state.Units, "a unit that may still run must stay recorded")
}

// A failed stop is reported and the record kept, so the state manager keeps it
// for the next attempt.
func TestAgentStateCleanupReportsFailedStop(t *testing.T) {
	f := newFakeUserManager(true, "app-io.netbird.vncagent@12-1.service")
	f.stopErr = errors.New("access denied")
	f.install(t)

	state := &AgentState{Units: map[string]uint32{"app-io.netbird.vncagent@12-1.service": uint32(os.Getuid())}}
	assert.Error(t, state.Cleanup())
	assert.NotEmpty(t, state.Units, "a unit that may still run must stay recorded")
}

// startFakeAgent starts a process whose command line carries the agent
// subcommand, in its own process group like a real direct-child agent.
// The returned channel closes once it has exited and been reaped.
func startFakeAgent(t *testing.T) (*exec.Cmd, <-chan struct{}) {
	t.Helper()
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("no procfs")
	}
	cmd := exec.Command("sh", "-c", "sleep 30; :", vncAgentSubcommand)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	require.NoError(t, cmd.Start())
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-done
	})
	return cmd, done
}

// A direct-child agent that is still the recorded process is stopped, and
// the tracker's release drops its record.
func TestAgentStateCleanupKillsResidualChild(t *testing.T) {
	cmd, exited := startFakeAgent(t)
	tr, last := recordingTracker()
	release := trackAgentProcess(tr, cmd.Process.Pid, exited)
	require.Len(t, last().Processes, 1, "a direct-child agent must be recorded when it starts")

	// The record as a previous daemon process would have left it.
	state := last()
	state.Owner.StartTime++
	require.NoError(t, state.Cleanup())
	select {
	case <-exited:
	case <-time.After(3 * time.Second):
		t.Fatal("the recorded agent must be stopped")
	}
	assert.True(t, state.Empty())

	release()
	assert.True(t, last().Empty(), "release must drop the record")
}

// A recorded PID that now belongs to another process, seen as a different
// start time, must be left alone.
func TestAgentStateCleanupSparesReusedPID(t *testing.T) {
	cmd, exited := startFakeAgent(t)
	proc := describeProcess(cmd.Process.Pid)
	proc.StartTime++

	state := &AgentState{Processes: map[string]sessionProcess{"vnc-agent:x": proc}}
	require.NoError(t, state.Cleanup())
	select {
	case <-exited:
		t.Fatal("a process that is not the recorded agent must survive")
	default:
	}
}

// The release of a direct-child agent keeps its record while the process is
// still running, and drops it once the process has exited.
func TestTrackAgentProcessKeepsRecordUntilExit(t *testing.T) {
	tr, last := recordingTracker()
	exited := make(chan struct{})
	release := trackAgentProcess(tr, os.Getpid(), exited)

	release()
	assert.Len(t, last().Processes, 1, "an agent that has not exited must stay recorded")

	close(exited)
	release()
	assert.True(t, last().Empty(), "an exited agent must leave no record")
}

// A recorded agent that ignores SIGTERM is killed, and only then is its record
// dropped.
func TestKillLeftoverAgentEscalates(t *testing.T) {
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("no procfs")
	}
	cmd := exec.Command("sh", "-c", "trap '' TERM; sleep 30; :", vncAgentSubcommand)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	require.NoError(t, cmd.Start())
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-exited
	})
	// The shell installs the trap before it starts sleep, so a second group
	// member means the trap is in place.
	require.Eventually(t, func() bool {
		members, err := groupMembers(cmd.Process.Pid)
		return err == nil && len(members) == 2
	}, 5*time.Second, 20*time.Millisecond, "the shell must have started sleep")

	state := &AgentState{Processes: map[string]sessionProcess{"vnc-agent:x": describeProcess(cmd.Process.Pid)}}
	require.NoError(t, state.Cleanup(), "an agent that ignores SIGTERM must still be stopped")
	assert.True(t, state.Empty(), "a stopped agent leaves no record")
}

// isLeftoverAgent requires the agent subcommand on the command line, not just
// a matching start time and owner.
func TestIsLeftoverAgentRequiresAgentCommand(t *testing.T) {
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("no procfs")
	}
	ours, err := isLeftoverAgent(describeProcess(os.Getpid()))
	require.NoError(t, err)
	assert.False(t, ours, "the test binary is not an agent")
	ours, err = isLeftoverAgent(sessionProcess{PID: os.Getpid()})
	require.NoError(t, err)
	assert.False(t, ours, "a record with no start time is refused")
}

// Residual state cleanup also runs while the daemon is up. A record written by
// this process names agents it is serving with, so cleanup must keep the
// record and touch nothing, and the state manager must keep it in the file.
func TestAgentStateCleanupKeepsRecordsOfARunningOwner(t *testing.T) {
	f := newFakeUserManager(true, "app-io.netbird.vncagent@12-1.service")
	f.install(t)
	require.NotZero(t, thisOwner().StartTime, "this process must be identifiable")

	path := filepath.Join(t.TempDir(), "state.json")
	writer := statemanager.New(path)
	writer.RegisterState(&AgentState{})
	require.NoError(t, writer.UpdateState(&AgentState{
		Owner: thisOwner(),
		Units: map[string]uint32{"app-io.netbird.vncagent@12-1.service": uint32(os.Getuid())},
	}))
	require.NoError(t, writer.PersistState(context.Background()))

	cleaner := statemanager.New(path)
	cleaner.RegisterState(&AgentState{})
	require.NoError(t, cleaner.PerformCleanup(), "records of a running owner are not a cleanup failure")
	require.NoError(t, cleaner.PersistState(context.Background()))
	assert.Empty(t, f.changes(), "no agent of a running owner may be stopped")

	reader := statemanager.New(path)
	reader.RegisterState(&AgentState{})
	require.NoError(t, reader.LoadState(&AgentState{}))
	got, ok := reader.GetState(&AgentState{}).(*AgentState)
	require.True(t, ok, "the record must still be in the state file")
	assert.Contains(t, got.Units, "app-io.netbird.vncagent@12-1.service", "the live unit must stay recorded")
}

// A record whose owner is gone is cleaned up, but a unit of the same user that
// this process runs now is not stopped with it.
func TestAgentStateCleanupSparesUnitsOfThisProcess(t *testing.T) {
	f := newFakeUserManager(true, "app-io.netbird.vncagent@12-1.service", "app-io.netbird.vncagent@99-1.service")
	f.install(t)

	live := newAgentTracker(nil)
	live.addUnit("app-io.netbird.vncagent@99-1.service", uint32(os.Getuid()))
	t.Cleanup(func() { live.removeUnit("app-io.netbird.vncagent@99-1.service") })

	state := &AgentState{
		Owner: agentOwner{PID: thisOwner().PID, StartTime: thisOwner().StartTime + 1},
		Units: map[string]uint32{"app-io.netbird.vncagent@12-1.service": uint32(os.Getuid())},
	}
	require.NoError(t, state.Cleanup())
	assert.Equal(t, []string{"list " + staleAgentUnits, "stop app-io.netbird.vncagent@12-1.service"}, f.changes(),
		"only the leftover unit may be stopped")
	assert.Equal(t, []string{"app-io.netbird.vncagent@99-1.service"}, f.loaded(), "this process's unit must keep running")
	assert.True(t, state.Empty(), "the leftover record must be dropped")
}

// Cleanup waits for the agent's whole process group, not only the agent: a
// child that outlives the agent is still part of what the record named.
func TestAgentGoneWaitsForTheGroup(t *testing.T) {
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("no procfs")
	}
	cmd := exec.Command("sh", "-c", "sleep 30 & wait", vncAgentSubcommand)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	require.NoError(t, cmd.Start())
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-exited
	})
	proc := describeProcess(cmd.Process.Pid)

	// Wait for the shell's child before the leader goes; the sleeping child
	// then keeps the group alive.
	require.Eventually(t, func() bool {
		members, err := groupMembers(cmd.Process.Pid)
		return err == nil && len(members) == 2
	}, 5*time.Second, 20*time.Millisecond, "the shell must have started its child")
	require.NoError(t, syscall.Kill(cmd.Process.Pid, syscall.SIGKILL))
	<-exited
	assert.False(t, agentGone(proc, 200*time.Millisecond), "a group with a member left is not gone")

	require.NoError(t, syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL))
	assert.True(t, agentGone(proc, 3*time.Second), "the group is gone once its last member is")
}

// startOrphanedGroup starts a fake agent with a child in its process group and
// kills the agent alone, leaving the child running in the group. It returns
// the agent's record, taken while it ran.
func startOrphanedGroup(t *testing.T) sessionProcess {
	t.Helper()
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("no procfs")
	}
	cmd := exec.Command("sh", "-c", "sleep 30 & wait", vncAgentSubcommand)
	// Its own session as well as its own group: a session led from outside the
	// test's pid namespace, as in a sandbox, reads as 0 and is never matched.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	require.NoError(t, cmd.Start())
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	pgid := cmd.Process.Pid
	t.Cleanup(func() { _ = syscall.Kill(-pgid, syscall.SIGKILL) })
	proc := describeProcess(pgid)
	require.NotZero(t, proc.SID, "the session must be recorded")

	require.Eventually(t, func() bool {
		members, err := groupMembers(pgid)
		return err == nil && len(members) == 2
	}, 5*time.Second, 20*time.Millisecond, "the agent must have started its child")
	require.NoError(t, syscall.Kill(pgid, syscall.SIGKILL))
	<-exited
	require.NoError(t, syscall.Kill(-pgid, 0), "the child must keep the group alive")
	return proc
}

// When the recorded agent is gone but its process group still has members of
// the agent's session and user, cleanup stops them.
func TestAgentStateCleanupStopsAnOrphanedGroup(t *testing.T) {
	proc := startOrphanedGroup(t)

	state := &AgentState{Processes: map[string]sessionProcess{"vnc-agent:x": proc}}
	require.NoError(t, state.Cleanup())
	assert.Error(t, syscall.Kill(-proc.PID, 0), "the orphaned group must be gone")
	assert.True(t, state.Empty(), "a stopped group leaves no record")
}

// A group whose members are not in the session the agent was started in is
// not the agent's, and is left alone.
func TestAgentStateCleanupSparesAForeignGroup(t *testing.T) {
	proc := startOrphanedGroup(t)
	proc.SID++

	state := &AgentState{Processes: map[string]sessionProcess{"vnc-agent:x": proc}}
	require.NoError(t, state.Cleanup())
	assert.NoError(t, syscall.Kill(-proc.PID, 0), "a group that cannot be shown to be the agent's must survive")

	proc.SID = 0
	assert.False(t, orphanedGroupIsAgents(proc), "a record without a session is never matched")
}

// A process that is gone is not ours and is no error: its record can be
// dropped. Only an unreadable live process keeps the record.
func TestIsLeftoverAgentTreatsAGoneProcessAsNotOurs(t *testing.T) {
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("no procfs")
	}
	cmd := exec.Command("true")
	require.NoError(t, cmd.Run())

	ours, err := isLeftoverAgent(sessionProcess{PID: cmd.Process.Pid, StartTime: 1})
	assert.NoError(t, err, "a process that is gone is not an inspection failure")
	assert.False(t, ours, "a process that is gone is not the agent")
}

// A reused PID gives an earlier record the key of a live agent, whose start time
// is the one cleanup has to match.
func TestAgentStateMergeKeepsTheCurrentRecord(t *testing.T) {
	current := &AgentState{
		Units:     map[string]uint32{"a.service": 1001},
		Processes: map[string]sessionProcess{"vnc-agent:42": {PID: 42, StartTime: 200}},
	}
	current.Merge(&AgentState{
		Units:     map[string]uint32{"a.service": 1000, "b.service": 1000},
		Processes: map[string]sessionProcess{"vnc-agent:42": {PID: 42, StartTime: 100}, "vnc-agent:7": {PID: 7}},
	})

	assert.Equal(t, map[string]uint32{"a.service": 1001, "b.service": 1000}, current.Units)
	assert.Equal(t, map[string]sessionProcess{"vnc-agent:42": {PID: 42, StartTime: 200}, "vnc-agent:7": {PID: 7}}, current.Processes)
}
