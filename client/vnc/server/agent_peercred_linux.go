//go:build linux && !android

package server

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// validateAgentPeer enforces that the process behind the just-connected Unix
// socket runs under expectedUID, as the kernel recorded it when the socket was
// bound. It refuses anything else listening on the path, so the daemon never
// ships its per-spawn token to a process that is not the agent it spawned. A
// zero expectedUID is refused: the agent never runs as root.
func validateAgentPeer(conn net.Conn, expectedUID uint32) error {
	if expectedUID == 0 {
		return fmt.Errorf("peer cred: refusing to expect a root agent")
	}
	uconn, ok := conn.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("peer cred: expected *net.UnixConn, got %T", conn)
	}
	raw, err := uconn.SyscallConn()
	if err != nil {
		return fmt.Errorf("peer cred: syscall conn: %w", err)
	}
	var cred *unix.Ucred
	var inner error
	if err := raw.Control(func(fd uintptr) {
		cred, inner = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return fmt.Errorf("peer cred: control: %w", err)
	}
	if inner != nil {
		return fmt.Errorf("peer cred: getsockopt SO_PEERCRED: %w", inner)
	}
	if cred == nil {
		return fmt.Errorf("peer cred: nil ucred")
	}
	if cred.Uid != expectedUID {
		return fmt.Errorf("peer cred: agent uid %d does not match expected %d", cred.Uid, expectedUID)
	}
	return nil
}
