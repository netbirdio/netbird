//go:build linux && !android

package portal

import (
	"os"

	"golang.org/x/sys/unix"
)

// pipeFile wraps a descriptor the portal passed for a clipboard transfer. The
// portal hands out blocking pipes, which os.File cannot put a deadline on, so a
// peer that never reads or writes would hold the transfer forever. Switching the
// descriptor to non-blocking mode makes the deadlines work.
func pipeFile(fd int, name string) (*os.File, error) {
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}
