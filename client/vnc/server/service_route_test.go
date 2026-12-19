//go:build darwin || (linux && !android)

package server

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// countingAgent records Resolve calls and refuses every one.
type countingAgent struct {
	mu       sync.Mutex
	resolves int
}

func (a *countingAgent) Resolve(context.Context) (string, string, uint32, error) {
	a.mu.Lock()
	a.resolves++
	a.mu.Unlock()
	return "", "", 0, errors.New("no agent in this test")
}

func (a *countingAgent) Release() {}

// recordingVMGR records the users it was asked for and starts no session.
type recordingVMGR struct {
	mu    sync.Mutex
	users []string
}

func (m *recordingVMGR) GetOrCreate(username string, _, _ uint16) (vncSession, error) {
	m.mu.Lock()
	m.users = append(m.users, username)
	m.mu.Unlock()
	return nil, errors.New("no virtual sessions in this test")
}

func (m *recordingVMGR) StopAll() {}

func unixConnPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Skipf("AF_UNIX not available: %v", err)
	}
	conns := make([]net.Conn, 2)
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "pair")
		c, err := net.FileConn(f)
		_ = f.Close()
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })
		conns[i] = c
	}
	return conns[0], conns[1]
}

// readRejectReason reads the RFB failure a rejected connection receives.
func readRejectReason(t *testing.T, conn net.Conn) string {
	t.Helper()
	var version [12]byte
	_, err := io.ReadFull(conn, version[:])
	require.NoError(t, err)
	_, err = conn.Write(version[:])
	require.NoError(t, err)
	var hdr [5]byte
	_, err = io.ReadFull(conn, hdr[:])
	require.NoError(t, err)
	require.Equal(t, byte(0), hdr[0], "no security types means the connection failed")
	reason := make([]byte, binary.BigEndian.Uint32(hdr[1:]))
	_, err = io.ReadFull(conn, reason)
	require.NoError(t, err)
	return string(reason)
}

// In service mode a virtual session is served by the daemon's session manager,
// never by the console user's agent.
func TestServiceModeRoutesVirtualSessionToSessionManager(t *testing.T) {
	srv := New(Config{Capturer: &testCapturer{}, Injector: &StubInputInjector{}, DisableAuth: true})
	vmgr := &recordingVMGR{}
	srv.vmgr = vmgr
	agent := &countingAgent{}

	client, server := unixConnPair(t)
	require.NoError(t, client.SetDeadline(time.Now().Add(10*time.Second)))
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.handleServiceConnection(server, agent)
	}()

	writeHeaderPrefixWithUser(t, client, ModeSession, "alice")
	writeHeaderTail(t, client)
	reason := readRejectReason(t, client)
	<-done

	assert.Contains(t, reason, RejectCodeSessionError, "the session manager's failure is what the client sees")
	assert.Equal(t, []string{"alice"}, vmgr.users, "the session manager is asked for the requested user")
	assert.Zero(t, agent.resolves, "the console agent is not involved in a virtual session")
}
