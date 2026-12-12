//go:build (!(linux && !android) || mips || mips64 || ppc64 || s390x) && unix

package pipewire

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestOpenIsUnavailableWithoutPipeWire(t *testing.T) {
	assert.False(t, Available())

	f, err := os.Open(os.DevNull)
	require.NoError(t, err)
	fd, err := unix.Dup(int(f.Fd()))
	require.NoError(t, err)
	require.NoError(t, f.Close())

	s, err := Open(fd, 1, func(Frame) {})
	assert.ErrorIs(t, err, ErrUnavailable)
	assert.Nil(t, s)
	assert.Error(t, unix.Fstat(fd, &unix.Stat_t{}), "Open owns the descriptor and must close it when it fails")
}
