//go:build linux && !android

package server

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAgentEnvironmentIsExplicit(t *testing.T) {
	t.Setenv("NB_SECRET_FROM_DAEMON", "leak")
	t.Setenv(EnvVNCRequirePortalDialog, "")
	require.NoError(t, os.Unsetenv(EnvVNCRequirePortalDialog))
	sess := logindSession{ID: "c2", UID: 1000, Type: "wayland"}
	u := &user.User{Uid: "1000", Username: "alice", HomeDir: "/home/alice"}

	env := agentEnvironment(sess, u, "wayland-0")

	assert.ElementsMatch(t, []string{
		"PATH=" + agentDefaultPath,
		"HOME=/home/alice",
		"USER=alice",
		"LOGNAME=alice",
		"XDG_RUNTIME_DIR=/run/user/1000",
		"XDG_SESSION_ID=c2",
		"XDG_SESSION_TYPE=wayland",
		"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
		"WAYLAND_DISPLAY=wayland-0",
	}, env, "the agent gets exactly the session's variables and nothing from the daemon")
}

func TestAgentEnvironmentPassesPortalDialogSetting(t *testing.T) {
	t.Setenv(EnvVNCRequirePortalDialog, "true")
	sess := logindSession{ID: "c2", UID: 1000, Type: "wayland"}
	u := &user.User{Uid: "1000", Username: "alice", HomeDir: "/home/alice"}

	assert.Contains(t, agentEnvironment(sess, u, "wayland-0"), EnvVNCRequirePortalDialog+"=true",
		"the agent decides about the consent dialog, so it needs the daemon's setting")
}

func TestAgentEnvironmentPassesUnicodeEntrySetting(t *testing.T) {
	t.Setenv(envDisableUnicodeEntry, "true")
	sess := logindSession{ID: "c2", UID: 1000, Type: "wayland"}
	u := &user.User{Uid: "1000", Username: "alice", HomeDir: "/home/alice"}

	assert.Contains(t, agentEnvironment(sess, u, "wayland-0"), envDisableUnicodeEntry+"=true",
		"the agent types the characters, so it needs the daemon's setting")
}

func TestAgentEnvironmentOmitsWaylandDisplayWhenAbsent(t *testing.T) {
	sess := logindSession{ID: "c2", UID: 1000, Type: "x11"}
	u := &user.User{Uid: "1000", Username: "alice", HomeDir: "/home/alice"}

	for _, kv := range agentEnvironment(sess, u, "") {
		assert.NotContains(t, kv, "WAYLAND_DISPLAY")
	}
}

func TestFindWaylandSocket(t *testing.T) {
	dir := t.TempDir()
	assert.Equal(t, "", findWaylandSocket(dir), "an empty runtime dir has no compositor")

	// A lock file and a plain file named like a socket are not compositors.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "wayland-0.lock"), nil, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "wayland-9"), nil, 0o600))
	assert.Equal(t, "", findWaylandSocket(dir))

	// Unix socket paths are short-limited, so bind in a short directory.
	sockDir, err := os.MkdirTemp("", "wl")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	for _, name := range []string{"wayland-10", "wayland-2"} {
		ln, err := net.Listen("unix", filepath.Join(sockDir, name))
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })
	}
	assert.Equal(t, "wayland-2", findWaylandSocket(sockDir), "the lowest-numbered socket wins")
}

func TestSortWaylandSocketsNumerically(t *testing.T) {
	names := []string{"/r/wayland-10", "/r/wayland-custom", "/r/wayland-2", "/r/wayland-0"}
	sortWaylandSockets(names)
	assert.Equal(t, []string{"/r/wayland-0", "/r/wayland-2", "/r/wayland-10", "/r/wayland-custom"}, names,
		"numbered sockets in numeric order, others after them")
}

func TestCredentialForParsesIDs(t *testing.T) {
	cur, err := user.Current()
	require.NoError(t, err)

	cred, err := credentialFor(cur)
	require.NoError(t, err)
	assert.Equal(t, uint32(os.Getuid()), cred.Uid)
	assert.Equal(t, uint32(os.Getgid()), cred.Gid)

	_, err = credentialFor(&user.User{Uid: "not-a-number", Gid: "1"})
	assert.Error(t, err)
}

// TestAgentManagerSpawnsAndStopsAgent runs the manager against the real logind
// and a real netbird binary. It needs root, a graphical session at the console
// and NB_TEST_NETBIRD_BIN pointing at a netbird built from this tree, so it is
// skipped everywhere else.
func TestAgentManagerSpawnsAndStopsAgent(t *testing.T) {
	bin := os.Getenv("NB_TEST_NETBIRD_BIN")
	if bin == "" || os.Getuid() != 0 {
		t.Skip("needs root and NB_TEST_NETBIRD_BIN")
	}
	sess, err := activeGraphicalSession(context.Background())
	if err != nil {
		t.Skipf("no graphical session at the console: %v", err)
	}
	prev := agentExecutable
	agentExecutable = func() (string, error) { return bin, nil }
	t.Cleanup(func() { agentExecutable = prev })

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	mgr := newLinuxAgentManager(ctx, nil)
	t.Cleanup(mgr.stop)

	socketPath, token, peerUID, err := mgr.Resolve(ctx)
	require.NoError(t, err)
	assert.Equal(t, sess.UID, peerUID)

	conn, err := dialAgent(ctx, socketPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, validateAgentPeer(conn, peerUID), "the socket must belong to the session user")

	tokenBytes, err := hex.DecodeString(token)
	require.NoError(t, err)
	require.NoError(t, agentClientHandshake(conn, tokenBytes, agentGrant{peerAddr: "test"}), "the agent must accept the token it was spawned with")

	w, h := readRFBServerInit(t, conn)
	assert.Positive(t, w, "the agent must report a framebuffer width")
	assert.Positive(t, h, "the agent must report a framebuffer height")
	t.Logf("agent serves a %dx%d framebuffer", w, h)

	// The session watcher may drop the agent concurrently, so the handle is
	// read under the manager's lock.
	mgr.mu.Lock()
	agent := mgr.agent
	mgr.mu.Unlock()
	require.NotNil(t, agent, "the agent must still be running")
	mgr.Release()
	select {
	case <-agent.exited:
	case <-time.After(10 * time.Second):
		t.Fatal("the agent must exit once the last connection is released")
	}
}

// readRFBServerInit walks an RFB 3.8 handshake with no security as far as
// ServerInit and returns the framebuffer size.
func readRFBServerInit(t *testing.T, conn net.Conn) (width, height int) {
	t.Helper()
	require.NoError(t, conn.SetDeadline(time.Now().Add(15*time.Second)))

	version := make([]byte, 12)
	_, err := io.ReadFull(conn, version)
	require.NoError(t, err)
	require.Equal(t, "RFB 003.008\n", string(version))
	_, err = conn.Write(version)
	require.NoError(t, err)

	nTypes := make([]byte, 1)
	_, err = io.ReadFull(conn, nTypes)
	require.NoError(t, err)
	types := make([]byte, nTypes[0])
	_, err = io.ReadFull(conn, types)
	require.NoError(t, err)
	require.Contains(t, types, byte(1), "security type none must be offered to the daemon")
	_, err = conn.Write([]byte{1})
	require.NoError(t, err)

	result := make([]byte, 4)
	_, err = io.ReadFull(conn, result)
	require.NoError(t, err)
	require.Equal(t, []byte{0, 0, 0, 0}, result, "security result")

	_, err = conn.Write([]byte{1})
	require.NoError(t, err)
	init := make([]byte, 4)
	_, err = io.ReadFull(conn, init)
	require.NoError(t, err)
	return int(binary.BigEndian.Uint16(init[0:2])), int(binary.BigEndian.Uint16(init[2:4]))
}

// An agent that exits on its own is torn down, so its unit and crash-recovery
// record do not outlive it, while an agent the manager has already replaced is
// left to its new owner.
func TestReleaseOnExitTearsDownAnExitedAgent(t *testing.T) {
	released := 0
	exitedAgent := func() *spawnedAgent {
		exited := make(chan struct{})
		close(exited)
		return &spawnedAgent{exited: exited, stop: func() {}, release: func() { released++ }}
	}

	agent := exitedAgent()
	m := &linuxAgentManager{agent: agent}
	m.releaseOnExit(agent)
	assert.Equal(t, 1, released, "the exited agent's unit and record must be released")
	assert.Nil(t, m.agent, "the manager must forget the exited agent")

	old, current := exitedAgent(), exitedAgent()
	m = &linuxAgentManager{agent: current}
	m.releaseOnExit(old)
	assert.Equal(t, 1, released, "an agent that was already replaced must not release the current one")
	assert.Same(t, current, m.agent, "the current agent must stay")
}
