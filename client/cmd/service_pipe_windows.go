//go:build windows

package cmd

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal/daemonaddr"
	"github.com/netbirdio/netbird/client/internal/ipcauth"
)

// protectedPipeWait bounds how long a daemon retries a taken protected name before
// giving up. protectedPipeRetry is the poll interval.
const (
	protectedPipeWait  = 3 * time.Second
	protectedPipeRetry = 100 * time.Millisecond
)

// listenNamedPipe creates the daemon control pipe and reports the path it ended
// up on. Without allowed principals the security descriptor lets any local
// caller connect, as a Unix socket at 0666 does, and the privileged operations
// are authorized separately from the caller's token; with them, only those
// principals may open the pipe at all.
//
// The protected name comes first so that an unprivileged process cannot take the
// name before the service does. Creating it requires being an administrator or
// LocalSystem, so a daemon an ordinary user runs themselves, as in netstack mode,
// falls back to the plain name; clients try both and check who serves them.
//
// A daemon that may create the protected name serves it or nothing, never the plain
// name: a client holding a handle across a restart keeps the name taken, and on the
// plain name any local caller could add instances that clients would trust.
func listenNamedPipe(name string, allowed []string) (net.Listener, string, error) {
	sddl, err := allowedPipeSDDL(allowed)
	if err != nil {
		return nil, "", err
	}

	var errs []error
	for _, path := range daemonaddr.PipePaths(name) {
		required := daemonaddr.IsProtectedPipePath(path) && ipcauth.SelfMayCreateProtectedPipe()

		listener, err := listenPipe(path, sddl, required)
		if err != nil {
			if required {
				return nil, "", fmt.Errorf("protected pipe %s, the only name this daemon may serve: %w", path, err)
			}
			log.Debugf("not serving the daemon on %s: %v", path, err)
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
			continue
		}
		return listener, path, nil
	}

	return nil, "", errors.Join(errs...)
}

// listenPipe creates the pipe at path. With wait set, a taken name is retried for
// protectedPipeWait: a previous daemon's clients may close their handles a moment
// after its successor starts.
func listenPipe(path, sddl string, wait bool) (net.Listener, error) {
	deadline := time.Now().Add(protectedPipeWait)
	for {
		listener, err := winio.ListenPipe(path, &winio.PipeConfig{
			SecurityDescriptor: sddl,
		})
		// Creating a name that already exists is refused with access denied.
		if err == nil || !wait || !errors.Is(err, fs.ErrPermission) || time.Now().After(deadline) {
			return listener, err
		}
		time.Sleep(protectedPipeRetry)
	}
}
