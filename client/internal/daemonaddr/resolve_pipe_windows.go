//go:build windows

package daemonaddr

import (
	"context"
	"net"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

// probeTimeout bounds each transport probe. Both are local, so a daemon that is
// listening answers immediately and one that is not fails immediately.
const probeTimeout = 300 * time.Millisecond

// ResolveDaemonAddr keeps a client on the named pipe and never silently moves it
// off. When the pipe does not answer it checks the legacy loopback TCP address, so
// a client meeting a daemon that has not restarted since the upgrade can say what
// is wrong, but it does not connect there.
//
// Using that address automatically would be a downgrade the user never asked for:
// any local process can bind 127.0.0.1 while the daemon is not listening, and the
// transport carries no caller identity, so a client that accepted whatever answered
// would hand a setup key, a pre-shared key or an SSO prompt to a local impostor. An
// operator who needs the legacy address during the upgrade window can still pass
// --daemon-addr explicitly, which is a deliberate choice and still refuses the
// privileged operations.
//
// Only the pipe address is resolved. A custom address is left alone, though passing
// --daemon-addr npipe://netbird explicitly is indistinguishable from the default
// here, so it is treated the same way.
func ResolveDaemonAddr(addr string) string {
	if addr != WindowsPipeAddr {
		return addr
	}

	for _, path := range PipePaths("netbird") {
		if pipeAvailable(path) {
			return addr
		}
	}

	if tcpAvailable(legacyWindowsAddr) {
		log.Warnf("the daemon is not serving %s, but something is listening on the legacy %s. "+
			"Restart the NetBird service so it serves the pipe. That address is not used automatically: "+
			"any local user can bind it and it carries no caller identity, so pass --daemon-addr %s "+
			"explicitly if you accept that",
			WindowsPipeAddr, legacyWindowsAddr, legacyWindowsAddr)
	}

	return addr
}

// pipeAvailable reports whether a daemon is serving the pipe at path. It dials
// through dialPipe, which requests the same access a real client does. A plain
// winio.DialPipe would ask for the create-instance right the pipe no longer
// grants ordinary callers, and be denied even while the daemon serves.
func pipeAvailable(path string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	conn, err := dialPipe(ctx, path)
	if err != nil {
		return false
	}
	if err := conn.Close(); err != nil {
		log.Debugf("close daemon pipe probe: %v", err)
	}
	return true
}

func tcpAvailable(addr string) bool {
	host := addr
	if _, after, ok := strings.Cut(addr, "://"); ok {
		host = after
	}

	conn, err := net.DialTimeout("tcp", host, probeTimeout)
	if err != nil {
		return false
	}
	if err := conn.Close(); err != nil {
		log.Debugf("close daemon TCP probe: %v", err)
	}
	return true
}
