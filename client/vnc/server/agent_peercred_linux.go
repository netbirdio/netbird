//go:build linux && !android

package server

import (
	"fmt"
	"net"

	"github.com/netbirdio/netbird/client/internal/ipcauth"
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
	id, err := ipcauth.PeerIdentity(conn)
	if err != nil {
		return fmt.Errorf("peer cred: %w", err)
	}
	if id.UID != expectedUID {
		return fmt.Errorf("peer cred: agent uid %d does not match expected %d", id.UID, expectedUID)
	}
	return nil
}
