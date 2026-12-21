//go:build darwin && !ios

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

// darwinAgentManager spawns a per-user VNC agent on demand and keeps it alive
// only while connections are using it. Concurrent connections share one agent;
// the last one to finish takes it down again.
//
// The agent is deliberately not reused across connections. A TCC prompt appears
// at most once in the lifetime of a process, so an agent whose permission the
// user takes away afterwards can never ask for it again: it just keeps serving a
// desktop picture with no windows in it, and only a service restart gets the
// question back on screen. A fresh process per connection can always ask.
//
// Lifecycle is lazy by design: a daemon that never receives a VNC connection
// never spawns anything. The cost is that every connection pays the launchctl
// asuser + listen-readiness wait, ~hundreds of milliseconds in practice.
type darwinAgentManager struct {
	mu         sync.Mutex
	authToken  string
	socketPath string
	uid        uint32
	running    bool
	// users counts the connections that resolved this agent and have not
	// released it yet.
	users int
	// tracker records whether an agent may be running, for crash recovery.
	tracker *agentTracker
}

// newDarwinAgentManager starts a manager that reports to onAgents, which may
// be nil, whenever an agent starts or stops.
func newDarwinAgentManager(ctx context.Context, onAgents func(*AgentState)) *darwinAgentManager {
	m := &darwinAgentManager{tracker: newAgentTracker(onAgents)}
	go m.watchConsoleUser(ctx)
	return m
}

// watchConsoleUser kills the cached agent whenever the console user
// changes (logout, fast user switch, login window). Without it the daemon
// keeps proxying to an agent whose TCC grant and WindowServer access
// belong to a user who is no longer at the screen, so the new user only
// ever sees the locked-screen wallpaper. Killing the agent breaks the
// loopback TCP that the daemon proxies into, the client disconnects, and
// the next reconnect runs ensure() against the new console uid.
func (m *darwinAgentManager) watchConsoleUser(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			uid, err := consoleUserID()
			m.mu.Lock()
			if !m.running {
				m.mu.Unlock()
				continue
			}
			if err != nil || uid != m.uid {
				prev := m.uid
				outcome := "agent stopped"
				if m.killLocked() != nil {
					outcome = "agent may still be running"
				}
				m.mu.Unlock()
				if err != nil {
					log.Infof("console user gone (was uid=%d): %v; %s", prev, err, outcome)
				} else {
					log.Infof("console user changed %d -> %d; %s", prev, uid, outcome)
				}
				continue
			}
			m.mu.Unlock()
		}
	}
}

// Resolve spawns or respawns the per-user agent process as needed and
// returns its Unix-socket path, shared token, and the uid the agent was
// spawned under (so the daemon can validate peer credentials before
// dispatching the token). Each call is serialized so concurrent VNC
// clients share the same agent.
func (m *darwinAgentManager) Resolve(ctx context.Context) (string, string, uint32, error) {
	consoleUID, err := consoleUserID()
	if err != nil {
		return "", "", 0, fmt.Errorf("no console user: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// A handler that outlived the server's shutdown must not start an agent:
	// the manager it holds has been stopped and nothing would reap the child.
	if err := ctx.Err(); err != nil {
		return "", "", 0, fmt.Errorf("resolve agent: %w", err)
	}
	if m.running && m.uid == consoleUID && vncAgentRunning() {
		m.users++
		return m.socketPath, m.authToken, m.uid, nil
	}
	// Connections already holding this agent still owe a Release, so their claims
	// carry over to the replacement rather than being dropped.
	claims := m.users
	// Reap every agent so the new token is the only accepted one. When one
	// cannot be stopped, no new agent is started: the next connection retries.
	wasRunning := m.running
	if err := m.killLocked(); err != nil {
		return "", "", 0, fmt.Errorf("stop VNC agents: %w", err)
	}
	if !wasRunning {
		if err := killAllVNCAgents(); err != nil {
			return "", "", 0, fmt.Errorf("stop stray VNC agents: %w", err)
		}
	}

	socketDir, err := prepareAgentSocketDir(consoleUID)
	if err != nil {
		return "", "", 0, fmt.Errorf("prepare agent socket dir: %w", err)
	}
	socketPath := socketDir + "/" + agentSocketName
	if err := os.Remove(socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Debugf("clear stale agent socket %s: %v", socketPath, err)
	}

	token, err := generateAuthToken()
	if err != nil {
		return "", "", 0, fmt.Errorf("generate agent auth token: %w", err)
	}
	if err := spawnAgentForUser(consoleUID, socketPath, token); err != nil {
		return "", "", 0, err
	}
	m.tracker.setSpawned(true)
	if err := waitForAgent(ctx, socketPath, 5*time.Second); err != nil {
		_ = m.stopAgentsLocked()
		return "", "", 0, fmt.Errorf("agent did not start listening: %w", err)
	}
	m.authToken = token
	m.socketPath = socketPath
	m.uid = consoleUID
	m.running = true
	m.users = claims + 1
	log.Infof("spawned VNC agent for console uid=%d on %s", consoleUID, socketPath)
	return socketPath, token, consoleUID, nil
}

// Release drops one connection's claim on the agent and stops it once none are
// left, so the next connection starts a process that sees the permissions as
// they are then rather than as they were when the first one connected.
func (m *darwinAgentManager) Release() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.users > 0 {
		m.users--
	}
	if m.users > 0 || !m.running {
		return
	}
	if m.killLocked() != nil {
		// The failure is already logged.
		return
	}
	log.Info("last VNC connection closed; agent stopped, a fresh one starts on the next connection")
}

// stop terminates the spawned agent, if any. Intended for daemon shutdown.
func (m *darwinAgentManager) stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	_ = m.killLocked()
}

// killLocked stops the spawned agent and forgets it. The returned error says
// the agents could not be confirmed stopped; the manager is reset regardless.
func (m *darwinAgentManager) killLocked() error {
	if !m.running {
		return nil
	}
	err := m.stopAgentsLocked()
	if m.socketPath != "" {
		if err := os.Remove(m.socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Debugf("remove agent socket %s: %v", m.socketPath, err)
		}
	}
	m.running = false
	m.authToken = ""
	m.socketPath = ""
	m.uid = 0
	return err
}

// stopAgentsLocked stops every agent and clears the crash-recovery record once
// they are known to be gone. A stop that cannot be confirmed keeps the record,
// so the next daemon start retries it.
func (m *darwinAgentManager) stopAgentsLocked() error {
	if err := killAllVNCAgents(); err != nil {
		log.Warnf("failed to stop VNC agent, keeping its record: %v", err)
		return err
	}
	m.tracker.setSpawned(false)
	return nil
}

// consoleUserID returns the uid of the user currently sitting at the
// console (the one whose Aqua session is active). Returns
// errNoConsoleUser when nobody is logged in: at the login window
// /dev/console is owned by root.
func consoleUserID() (uint32, error) {
	info, err := os.Stat("/dev/console")
	if err != nil {
		return 0, fmt.Errorf("stat /dev/console: %w", err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("/dev/console stat has unexpected type")
	}
	if st.Uid == 0 {
		return 0, errNoConsoleUser
	}
	return st.Uid, nil
}

// spawnAgentForUser uses launchctl asuser to start a netbird vnc-agent
// process inside the target user's launchd bootstrap namespace. That is
// the only spawn mode on macOS that gives the child access to the user's
// WindowServer. The agent's stderr is relogged into the daemon log so
// startup failures are not silently lost when the readiness check times
// out.
func spawnAgentForUser(uid uint32, socketPath, token string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve own executable: %w", err)
	}
	cmd := exec.Command(
		"/bin/launchctl", "asuser", strconv.FormatUint(uint64(uid), 10),
		exe, vncAgentSubcommand,
		"--socket", socketPath,
		// Drop privs inside the agent: launchctl asuser preserves the
		// daemon's uid (root), so without this the capture/input/
		// encoder paths would run as root for the lifetime of the
		// session. validateAgentPeer on the daemon side also relies on
		// the agent's effective uid matching consoleUID.
		"--target-uid", strconv.FormatUint(uint64(uid), 10),
		agentTokenStdinFlag,
	)
	// The token goes over stdin, not the environment: the agent drops to the
	// console user, and a user-owned process's startup environment is
	// readable by every other process of that user. launchctl asuser execs the
	// command, so the pipe is inherited as the agent's fd 0.
	cmd.Stdin = strings.NewReader(token + "\n")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return fmt.Errorf("agent stderr pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("launchctl asuser: %w", err)
	}
	go func() {
		defer stderr.Close()
		relogAgentStream(stderr)
	}()
	go func() { _ = cmd.Wait() }()
	return nil
}

// vncAgentRunning reports whether any vnc-agent process exists on the
// system. There is at most one agent per machine, so any match is "the"
// agent.
func vncAgentRunning() bool {
	pids, err := vncAgentPIDs()
	if err != nil {
		log.Debugf("scan for vnc-agent: %v", err)
		return false
	}
	return len(pids) > 0
}

// killAllVNCAgents sends SIGTERM to every process whose argv contains
// "vnc-agent", waits briefly for them to exit, and escalates to SIGKILL
// for any that remain. We enumerate kern.proc.all rather than
// kern.proc.uid because launchctl asuser preserves the caller's uid
// (root) on the spawned child, so a uid-scoped filter would never match.
// It reports an error unless no agent is left afterwards.
func killAllVNCAgents() error {
	pids, err := vncAgentPIDs()
	if err != nil {
		return err
	}
	if len(pids) == 0 {
		return nil
	}
	for _, pid := range pids {
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}
	if agentsGone(2 * time.Second) {
		return nil
	}
	leftover, err := vncAgentPIDs()
	if err != nil {
		return err
	}
	for _, pid := range leftover {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	if agentsGone(2 * time.Second) {
		return nil
	}
	return errors.New("vnc-agent still running after SIGKILL")
}

// agentsGone polls until no vnc-agent process is left or wait expires, and
// reports whether none is left. A failed scan counts as not gone.
func agentsGone(wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for {
		if remaining, err := vncAgentPIDs(); err == nil && len(remaining) == 0 {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// vncAgentPIDs returns the pids of vnc-agent subprocesses spawned from
// this binary. Matches exactly on argv[0] == our own executable path
// AND argv[1] == "vnc-agent" so unrelated processes that happen to have
// the same name elsewhere in argv are not targeted. Skips pid 0 and 1
// defensively.
func vncAgentPIDs() ([]int, error) {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, fmt.Errorf("sysctl kern.proc.all: %w", err)
	}
	ownExe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve own executable: %w", err)
	}
	var out []int
	for i := range procs {
		pid := int(procs[i].Proc.P_pid)
		if pid <= 1 {
			continue
		}
		argv, err := procArgv(pid)
		if err != nil || !argvIsVNCAgent(argv, ownExe) {
			continue
		}
		out = append(out, pid)
	}
	return out, nil
}

// procArgv reads the kernel's stored argv for pid via the kern.procargs2
// sysctl. Format: 4-byte argc, then argv[0..argc) each NUL-terminated,
// then envp, then padding. We only need argv so we stop after argc.
func procArgv(pid int) ([]string, error) {
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return nil, err
	}
	if len(raw) < 4 {
		return nil, fmt.Errorf("procargs2 truncated")
	}
	argc := int(raw[0]) | int(raw[1])<<8 | int(raw[2])<<16 | int(raw[3])<<24
	body := raw[4:]
	// Skip the executable path (NUL-terminated) and any zero padding that
	// follows before argv[0].
	end := bytes.IndexByte(body, 0)
	if end < 0 {
		return nil, fmt.Errorf("procargs2 path unterminated")
	}
	body = body[end+1:]
	for len(body) > 0 && body[0] == 0 {
		body = body[1:]
	}
	args := make([]string, 0, argc)
	for i := 0; i < argc; i++ {
		end := bytes.IndexByte(body, 0)
		if end < 0 {
			break
		}
		args = append(args, string(body[:end]))
		body = body[end+1:]
	}
	return args, nil
}

// argvIsVNCAgent reports whether argv belongs to a vnc-agent subprocess
// spawned from our binary. Requires argv[0] to match ownExe exactly and
// argv[1] to be the vnc-agent subcommand. Matches the spawn shape in
// spawnAgentForUser and rejects anything else.
func argvIsVNCAgent(argv []string, ownExe string) bool {
	if len(argv) < 2 || ownExe == "" {
		return false
	}
	return argv[0] == ownExe && argv[1] == vncAgentSubcommand
}

// waitForAgent dials the agent's Unix socket until it answers. Used to
// gate proxy attempts until the spawned process has finished its Start.
func waitForAgent(ctx context.Context, socketPath string, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		dialCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		c, err := dialAgent(dialCtx, socketPath)
		cancel()
		if err == nil {
			_ = c.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timeout dialing %s", socketPath)
}
