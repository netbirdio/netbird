//go:build linux && !android

package pipewire

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestOpenRejectsAFdThatIsNotASocket(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Close() })
	fd, err := unix.Dup(int(w.Fd()))
	require.NoError(t, err)
	require.NoError(t, w.Close())

	s, err := Open(fd, 1, func(Frame) {})
	assert.Error(t, err)
	assert.Nil(t, s)
	assert.Error(t, unix.Fstat(fd, &unix.Stat_t{}), "Open owns the descriptor and must close it when it fails")
}

func TestStreamEndsWhenThePeerHangsUp(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Skipf("AF_UNIX not available: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fds[1]) })

	s, err := Open(fds[0], 1, func(Frame) {})
	require.NoError(t, err)
	t.Cleanup(s.Close)

	require.NoError(t, unix.Close(fds[1]))
	fds[1] = -1
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("stream did not notice the closed socket")
	}
	assert.Error(t, s.Err())
	s.Close()
	s.Close()
}

func TestAvailable(t *testing.T) {
	assert.True(t, Available())
}
