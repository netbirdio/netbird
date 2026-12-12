//go:build pipewire && linux && !android && (amd64 || arm64)

package pipewire

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func requireLibrary(t *testing.T) {
	t.Helper()
	if !Available() {
		t.Skip("libpipewire is not installed")
	}
}

func TestOpenRejectsNilHandler(t *testing.T) {
	requireLibrary(t)
	s, err := Open(-1, 1, nil)
	assert.Error(t, err)
	assert.Nil(t, s)
}

// libpipewire connects asynchronously, so a descriptor that is not a PipeWire
// socket may be accepted by Open and only fail later. Either way the stream
// must shut down on Close, and the descriptor must be closed afterwards.
func TestStreamOnNonPipeWireSocketShutsDown(t *testing.T) {
	requireLibrary(t)

	f, err := os.Open(os.DevNull)
	require.NoError(t, err)
	fd, err := unix.Dup(int(f.Fd()))
	require.NoError(t, err)
	require.NoError(t, f.Close())

	s, err := Open(fd, 1, func(Frame) {})
	if err == nil {
		closed := make(chan struct{})
		go func() {
			defer close(closed)
			s.Close()
			s.Close()
		}()
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatal("Close did not return")
		}
		select {
		case <-s.Done():
		default:
			t.Fatal("Done is not closed after Close")
		}
	}
	assert.Error(t, unix.Fstat(fd, &unix.Stat_t{}), "libpipewire owns the descriptor and must close it")
}
