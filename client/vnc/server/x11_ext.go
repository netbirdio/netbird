//go:build (linux && !android) || freebsd

package server

import (
	"fmt"
	"sync"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
)

var (
	xExtensionMu     sync.Mutex
	xExtensionLoaded = map[string]bool{}
)

// initXExtension makes the X extension name usable on conn. The Init function
// of an xgb extension writes package-wide tables that every connection reads
// without a lock, so it runs for the first connection only; later ones just
// learn the extension's opcode.
func initXExtension(conn *xgb.Conn, name string, initFn func(*xgb.Conn) error) error {
	xExtensionMu.Lock()
	defer xExtensionMu.Unlock()

	if !xExtensionLoaded[name] {
		if err := initFn(conn); err != nil {
			return err
		}
		xExtensionLoaded[name] = true
		return nil
	}

	reply, err := xproto.QueryExtension(conn, uint16(len(name)), name).Reply()
	if err != nil {
		return err
	}
	if !reply.Present {
		return fmt.Errorf("no X extension named %s", name)
	}
	conn.ExtLock.Lock()
	defer conn.ExtLock.Unlock()
	conn.Extensions[name] = reply.MajorOpcode
	return nil
}
