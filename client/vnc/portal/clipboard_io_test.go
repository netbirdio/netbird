//go:build linux && !android

package portal

import (
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// A peer that never writes must not hold a clipboard read forever.
func TestPipeFileReadTimesOut(t *testing.T) {
	var p [2]int
	require.NoError(t, unix.Pipe(p[:]), "a plain pipe is blocking, like the ones the portal passes")
	t.Cleanup(func() { _ = unix.Close(p[1]) })

	f, err := pipeFile(p[0], "test-read")
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	require.NoError(t, f.SetReadDeadline(time.Now().Add(100*time.Millisecond)))

	start := time.Now()
	_, err = io.ReadAll(f)
	assert.True(t, errors.Is(err, os.ErrDeadlineExceeded), "got %v", err)
	assert.Less(t, time.Since(start), 2*time.Second)
}
