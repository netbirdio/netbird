//go:build linux && !android

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal/getent"
)

const (
	// agentReadyWait covers a desktop portal consent dialog the user has to answer.
	agentReadyWait      = 90 * time.Second
	agentStopGrace      = 2 * time.Second
	sessionPollInterval = 2 * time.Second
	agentDefaultPath    = "/usr/local/bin:/usr/bin:/bin"
)

// agentExecutable returns the binary the agent runs from. Tests replace it.
var agentExecutable = os.Executable

// linuxAgentManager spawns a VNC agent inside the graphical session at the
// local console and keeps it alive only while connections are using it.
// Concurrent connections share one agent; the last one to finish takes it down.
//
// The agent runs as the session's user, not as root, so it can reach that
// user's runtime directory and session bus. Nothing is spawned until the first
// connection arrives.
type linuxAgentManager struct {
	mu         sync.Mutex
	authToken  string
	socketPath string
	session    logindSession
	agent      *spawnedAgent
	// tracker records the spawned agents for crash recovery.
	tracker *agentTracker
	// users counts the connections that resolved this agent and have not
	// released it yet.
	users int
}

// newLinuxAgentManager starts a manager that reports its live agents to
// onAgents, which may be nil, whenever one starts or stops.
func newLinuxAgentManager(ctx context.Context, onAgents func(*AgentState)) *linuxAgentManager {
	m := &linuxAgentManager{tracker: newAgentTracker(onAgents)}
	go m.watchSession(ctx)
	return m
}

// watchSession stops the agent when the console moves to another session
// (logout, fast user switch, a session of another type), so a connection never
// lands on the screen of a user who is no longer at the machine. The next
// connection spawns a fresh agent for whoever is there then.
func (m *linuxAgentManager) watchSession(ctx context.Context) {
	t := time.NewTicker(sessionPollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.checkSession(ctx)
		}
	}
}

func (m *linuxAgentManager) checkSession(ctx context.Context) {
	m.mu.Lock()
	if !m.aliveLocked() {
		m.mu.Unlock()
		return
	}
	prev, prevAgent := m.session, m.agent
	m.mu.Unlock()

	current, err := activeGraphicalSession(ctx)
	if err != nil && !errors.Is(err, errNoConsoleUser) {
		// logind unreachable is not evidence that the session changed.
		log.Debugf("VNC agent session check: %v", err)
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	// The session may have been read while the agent was replaced; such a
	// reading says nothing about the new agent.
	if !m.aliveLocked() || m.agent != prevAgent || !m.session.sameSession(prev) {
		return
	}
	if err == nil && current.sameSession(prev) {
		return
	}
	m.killLocked()
	if err != nil {
		log.Infof("VNC agent stopped: no graphical session at the console anymore (was session %s, uid %d)", prev.ID, prev.UID)
		return
	}
	log.Infof("VNC agent stopped: console session changed from %s (uid %d, %s) to %s (uid %d, %s)",
		prev.ID, prev.UID, prev.Type, current.ID, current.UID, current.Type)
}

// Resolve spawns or respawns the agent as needed and returns its socket path,
// the per-spawn token, and the uid the agent runs under, which the daemon
// verifies against the kernel's record of the socket peer before it sends
// anything. Calls are serialized so concurrent clients share one agent.
func (m *linuxAgentManager) Resolve(ctx context.Context) (string, string, uint32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// A handler that outlived the server's shutdown must not start an agent:
	// the manager it holds has been stopped and nothing would reap the child.
	if err := ctx.Err(); err != nil {
		return "", "", 0, fmt.Errorf("resolve agent: %w", err)
	}
	// The console is read under the lock: a reading taken before another
	// handler replaced the agent would stop that newer agent for a session
	// that is no longer at the console.
	sess, err := consoleSession(ctx)
	if err != nil {
		return "", "", 0, err
	}
	if m.aliveLocked() && m.session.sameSession(sess) {
		m.users++
		return m.socketPath, m.authToken, sess.UID, nil
	}
	// Connections already holding the old agent still owe a Release, so their
	// claims carry over to the replacement rather than being dropped.
	claims := m.users
	m.killLocked()

	socketDir, err := prepareAgentSocketDir(sess.UID)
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
	agent, err := spawnAgentForSession(sess, socketPath, token, m.tracker)
	if err != nil {
		return "", "", 0, err
	}
	if err := waitForAgentOrExit(ctx, socketPath, agentReadyWait, agent.exited); err != nil {
		agent.end()
		return "", "", 0, fmt.Errorf("agent did not start listening: %w", err)
	}
	// Startup can wait on a consent dialog for a long time, and the console
	// may have moved to another session meanwhile. The agent is only handed
	// out for the session that is still there.
	if err := sessionStillActive(ctx, sess); err != nil {
		agent.end()
		return "", "", 0, err
	}

	m.authToken = token
	m.socketPath = socketPath
	m.session = sess
	m.agent = agent
	m.users = claims + 1
	go m.releaseOnExit(agent)
	log.Infof("spawned VNC agent for session %s (uid %d, %s) on %s", sess.ID, sess.UID, sess.Type, socketPath)
	return socketPath, token, sess.UID, nil
}

// releaseOnExit waits for agent to exit and, if it is still the manager's
// agent, tears it down: an agent that exits on its own, by crashing or because
// its portal session ended, otherwise keeps its unit and its crash-recovery
// record until the next spawn or daemon stop.
func (m *linuxAgentManager) releaseOnExit(agent *spawnedAgent) {
	<-agent.exited
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.agent != agent {
		return
	}
	log.Infof("VNC agent for session %s (uid %d) exited on its own, releasing it", m.session.ID, m.session.UID)
	m.killLocked()
}

// consoleSession returns the graphical session at the console.
func consoleSession(ctx context.Context) (logindSession, error) {
	sess, err := activeGraphicalSession(ctx)
	if err == nil {
		return sess, nil
	}
	if errors.Is(err, errNoConsoleUser) {
		return logindSession{}, fmt.Errorf("no console user: %w", err)
	}
	return logindSession{}, fmt.Errorf("find console session: %w", err)
}

// sessionStillActive reports an error unless sess is still the graphical
// session at the console. A failed lookup is an error too: the agent must not
// be handed out when it cannot be shown to belong to the console.
func sessionStillActive(ctx context.Context, sess logindSession) error {
	current, err := consoleSession(ctx)
	if err != nil {
		return fmt.Errorf("recheck console after agent start: %w", err)
	}
	if !current.sameSession(sess) {
		return fmt.Errorf("console moved from session %s to %s while the agent started", sess.ID, current.ID)
	}
	return nil
}

// Release drops one connection's claim on the agent and stops it once none are
// left, so the next connection starts a process that sees the session as it is
// then rather than as it was when the first one connected.
func (m *linuxAgentManager) Release() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.users > 0 {
		m.users--
	}
	if m.users > 0 || !m.aliveLocked() {
		return
	}
	m.killLocked()
	log.Info("last VNC connection closed; agent stopped, a fresh one starts on the next connection")
}

// stop terminates the agent, if any. Intended for daemon shutdown.
func (m *linuxAgentManager) stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.killLocked()
}

func (m *linuxAgentManager) aliveLocked() bool {
	if m.agent == nil {
		return false
	}
	select {
	case <-m.agent.exited:
		return false
	default:
		return true
	}
}

func (m *linuxAgentManager) killLocked() {
	if m.agent == nil {
		return
	}
	m.agent.end()
	if m.socketPath != "" {
		if err := os.Remove(m.socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Debugf("remove agent socket %s: %v", m.socketPath, err)
		}
	}
	m.agent = nil
	m.authToken = ""
	m.socketPath = ""
	m.session = logindSession{}
}

// stopAgentProcess asks the agent to exit and kills it when it does not.
func stopAgentProcess(cmd *exec.Cmd, exited <-chan struct{}) {
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		log.Debugf("signal VNC agent: %v", err)
	}
	select {
	case <-exited:
		return
	case <-time.After(agentStopGrace):
	}
	if err := cmd.Process.Kill(); err != nil {
		log.Debugf("kill VNC agent: %v", err)
	}
	select {
	case <-exited:
	case <-time.After(agentStopGrace):
		log.Warnf("VNC agent pid %d did not exit after SIGKILL", cmd.Process.Pid)
	}
}

// spawnedAgent is a running agent and how to end it.
type spawnedAgent struct {
	// exited closes once the agent has exited.
	exited <-chan struct{}
	// stop asks the agent to exit and waits for it, killing it when it does
	// not.
	stop func()
	// release ends the transient unit the agent runs in, if there is one, and
	// drops the agent's crash-recovery record once it is gone. It runs after
	// stop.
	release func()
}

// end stops the agent and releases what is left of it.
func (a *spawnedAgent) end() {
	a.stop()
	a.release()
}

// spawnAgentForSession starts the agent as the session's user and records it
// in tracker.
//
// When the user's systemd manager runs, the agent runs in a transient
// app-<id>@<n>.service unit of it, so the desktop portal can name the
// application in its consent dialog from the matching .desktop entry instead
// of showing an unidentifiable one. Otherwise it is a plain child process.
//
// The token goes over stdin, not the environment or the command line: both stay
// readable by the user's other processes for the agent's whole life, and
// holding the token would let one of them drive the agent directly, past the
// daemon's gates.
func spawnAgentForSession(sess logindSession, socketPath, token string, tracker *agentTracker) (*spawnedAgent, error) {
	exe, err := agentExecutable()
	if err != nil {
		return nil, fmt.Errorf("resolve own executable: %w", err)
	}
	u, err := getent.LookupUserID(strconv.FormatUint(uint64(sess.UID), 10))
	if err != nil {
		return nil, fmt.Errorf("look up uid %d: %w", sess.UID, err)
	}

	env := agentEnvironment(sess, u, findWaylandSocket(runtimeDirFor(sess.UID)))
	argv := []string{exe, vncAgentSubcommand,
		"--socket", socketPath,
		"--target-uid", strconv.FormatUint(uint64(sess.UID), 10),
		agentTokenStdinFlag,
		"--log-level", log.GetLevel().String(),
	}
	if userManagerRunning(sess.UID) {
		return spawnAgentUnit(sess.UID, argv, env, token, tracker)
	}
	return spawnAgentProcess(u, argv, env, token, tracker)
}

// spawnAgentUnit runs the agent in a transient unit of uid's user manager,
// which runs it as that user.
func spawnAgentUnit(uid uint32, argv, env []string, token string, tracker *agentTracker) (*spawnedAgent, error) {
	// An agent unit left by a daemon that crashed would keep its portal
	// session, and with it screen and input access, open until logout.
	// Wait for it, so its session is gone before the new agent opens one.
	// When they cannot be stopped, no new agent is started: the next
	// connection retries.
	if err := stopStaleAgentUnits(uid); err != nil {
		return nil, fmt.Errorf("stop stale agent units of uid %d: %w", uid, err)
	}
	tracker.removeUnitsOf(uid)

	unit := agentUnitName()
	tracker.addUnit(unit, uid)
	release := trackAgentUnit(tracker, unit, func() error { return stopAgentUnit(uid, unit) })
	exited, err := startAgentUnit(uid, unit, argv, env, token)
	if err != nil {
		// The unit may have been created before the start failed.
		release()
		return nil, fmt.Errorf("start agent unit for uid %d: %w", uid, err)
	}
	log.Debugf("VNC agent runs in user unit %s", unit)
	// Stopping the unit is what stops the agent: systemd signals it, and kills
	// it after unitKillTimeout.
	return &spawnedAgent{exited: exited, stop: func() {}, release: release}, nil
}

// spawnAgentProcess runs the agent as a direct child running as u.
func spawnAgentProcess(u *user.User, argv, env []string, token string, tracker *agentTracker) (*spawnedAgent, error) {
	cred, err := credentialFor(u)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred, Setpgid: true}
	cmd.Dir = "/"
	cmd.Env = env
	cmd.Stdin = strings.NewReader(token + "\n")
	exited, err := startRelogged(cmd)
	if err != nil {
		return nil, fmt.Errorf("start agent as uid %s: %w", u.Uid, err)
	}
	return &spawnedAgent{
		exited:  exited,
		stop:    func() { stopAgentProcess(cmd, exited) },
		release: trackAgentProcess(tracker, cmd.Process.Pid, exited),
	}, nil
}

// trackAgentUnit returns the release of an agent running in the transient
// user unit unit, which tracker records: it stops the unit with stop and drops
// the record. A stop that fails keeps the record, so the next daemon start
// retries it, and leaves the unit for the stale unit cleanup that runs before
// the next agent starts.
func trackAgentUnit(tracker *agentTracker, unit string, stop func() error) func() {
	return func() {
		if err := stop(); err != nil {
			log.Warnf("failed to stop VNC agent unit: %v", err)
			return
		}
		tracker.removeUnit(unit)
	}
}

// trackAgentProcess records an agent started as a direct child and returns the
// release that drops the record once exited has closed. An agent that is still
// running keeps its record, so the next daemon start retries it. Under a
// service manager that kills the daemon's whole cgroup the agent dies with the
// daemon anyway; the record covers a daemon started some other way.
func trackAgentProcess(tracker *agentTracker, pid int, exited <-chan struct{}) func() {
	desc := fmt.Sprintf("%s:%d", vncAgentSubcommand, pid)
	tracker.addProcess(desc, describeProcess(pid))
	return func() {
		select {
		case <-exited:
			tracker.removeProcess(desc)
		default:
			log.Warnf("VNC agent %s still running after it was stopped, keeping its record", desc)
		}
	}
}

// startRelogged starts cmd with its stderr re-logged through this process.
// The returned channel closes once the process has been reaped and its stderr
// read to the end, or agentStopGrace after exit when a descendant still holds
// the stream open.
func startRelogged(cmd *exec.Cmd) (chan struct{}, error) {
	pr, pw := io.Pipe()
	cmd.Stderr = pw
	cmd.WaitDelay = agentStopGrace
	relogged := make(chan struct{})
	go func() {
		defer close(relogged)
		relogAgentStream(pr)
		// A stream the relogger gave up on must not block the writer.
		_ = pr.Close()
	}()
	if err := cmd.Start(); err != nil {
		_ = pw.Close()
		return nil, err
	}
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		if err := cmd.Wait(); err != nil {
			log.Debugf("VNC agent exited: %v", err)
		}
		_ = pw.Close()
		<-relogged
	}()
	return exited, nil
}

func credentialFor(u *user.User) (*syscall.Credential, error) {
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("parse uid %q: %w", u.Uid, err)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("parse gid %q: %w", u.Gid, err)
	}
	groupIDs, err := getent.GroupIDs(u)
	if err != nil {
		return nil, fmt.Errorf("list groups of %s: %w", u.Username, err)
	}
	groups := make([]uint32, 0, len(groupIDs))
	for _, g := range groupIDs {
		id, err := strconv.ParseUint(g, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("parse group id %q: %w", g, err)
		}
		groups = append(groups, uint32(id))
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: groups}, nil
}

func runtimeDirFor(uid uint32) string {
	return "/run/user/" + strconv.FormatUint(uint64(uid), 10)
}

// agentEnvironment is the whole environment the agent starts with: the
// daemon's own is not passed on. waylandDisplay is the compositor socket name,
// empty when there is none.
func agentEnvironment(sess logindSession, u *user.User, waylandDisplay string) []string {
	runtimeDir := runtimeDirFor(sess.UID)
	env := []string{
		"PATH=" + agentDefaultPath,
		"HOME=" + u.HomeDir,
		"USER=" + u.Username,
		"LOGNAME=" + u.Username,
		"XDG_RUNTIME_DIR=" + runtimeDir,
		"XDG_SESSION_ID=" + sess.ID,
		"XDG_SESSION_TYPE=" + sess.Type,
		"DBUS_SESSION_BUS_ADDRESS=unix:path=" + runtimeDir + "/bus",
	}
	if waylandDisplay != "" {
		env = append(env, "WAYLAND_DISPLAY="+waylandDisplay)
	}
	for _, name := range []string{EnvVNCRequirePortalDialog, envDisableUnicodeEntry} {
		if v, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+v)
		}
	}
	return env
}

// findWaylandSocket returns the name of the compositor socket in runtimeDir,
// or "" when there is none. Compositors name theirs wayland-0, wayland-1 and
// so on, next to a wayland-N.lock file that is not the socket.
func findWaylandSocket(runtimeDir string) string {
	matches, err := filepath.Glob(filepath.Join(runtimeDir, "wayland-*"))
	if err != nil {
		return ""
	}
	sortWaylandSockets(matches)
	for _, m := range matches {
		if strings.HasSuffix(m, ".lock") {
			continue
		}
		info, err := os.Stat(m)
		if err != nil || info.Mode()&os.ModeSocket == 0 {
			continue
		}
		return filepath.Base(m)
	}
	return ""
}

// sortWaylandSockets orders wayland-N paths by N, so wayland-2 comes before
// wayland-10. Names without a number sort after the numbered ones.
func sortWaylandSockets(paths []string) {
	num := func(p string) (int, bool) {
		n, err := strconv.Atoi(strings.TrimPrefix(filepath.Base(p), "wayland-"))
		return n, err == nil && n >= 0
	}
	sort.SliceStable(paths, func(i, j int) bool {
		a, aok := num(paths[i])
		b, bok := num(paths[j])
		switch {
		case aok && bok && a != b:
			return a < b
		case aok != bok:
			return aok
		default:
			return paths[i] < paths[j]
		}
	})
}

// waitForAgentOrExit waits for the agent's socket to answer, and gives up as
// soon as the agent process exits instead of running out the clock.
func waitForAgentOrExit(ctx context.Context, socketPath string, wait time.Duration, exited <-chan struct{}) error {
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			return errors.New("agent exited before it was ready")
		default:
		}
		dialCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		c, err := dialAgent(dialCtx, socketPath)
		cancel()
		if err == nil {
			_ = c.Close()
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		select {
		case <-exited:
			return errors.New("agent exited before it was ready")
		case <-time.After(100 * time.Millisecond):
		}
	}
	return fmt.Errorf("agent not ready after %s (waiting for the screen sharing dialog?)", wait)
}
