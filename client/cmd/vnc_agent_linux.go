//go:build linux && !android

package cmd

import (
	"errors"
	"fmt"
	"os"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal"
	vncserver "github.com/netbirdio/netbird/client/vnc/server"
)

// newAgentResources builds the capturer and injector for the session the agent
// was started in.
func newAgentResources() (vncserver.ScreenCapturer, vncserver.InputInjector, error) {
	if exe, err := os.Executable(); err != nil {
		log.Debugf("VNC agent: resolve own executable for the desktop entry: %v", err)
	} else if err := vncserver.EnsureAgentDesktopEntry(exe); err != nil {
		log.Debugf("VNC agent: write desktop entry, the portal dialog will not name it: %v", err)
	} else {
		addAgentCleanup(func() {
			if err := vncserver.RemoveAgentDesktopEntry(); err != nil {
				log.Debugf("VNC agent: %v", err)
			}
		})
	}
	capturer, injector, ok := internal.NewVNCAgentResources()
	if !ok {
		return nil, nil, errors.New("no screen capture available in this session")
	}
	return capturer, injector, nil
}

// dropAgentPrivileges refuses to run unless the agent already is the target
// user. The daemon starts it with that user's credentials, so a mismatch means
// the spawn went wrong, and keeping root or another user's uid would put the
// capture, input and encoder paths at the wrong privilege level.
func dropAgentPrivileges(targetUID uint32) error {
	if targetUID == 0 {
		return errors.New("refusing to keep agent running as root (target uid 0)")
	}
	if uid, euid := uint32(os.Getuid()), uint32(os.Geteuid()); uid != targetUID || euid != targetUID {
		return fmt.Errorf("agent runs as uid %d (euid %d), want %d", uid, euid, targetUID)
	}
	return nil
}
