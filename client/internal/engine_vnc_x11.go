//go:build (linux && !android) || freebsd

package internal

import (
	"os"
	"runtime"
	"strings"

	log "github.com/sirupsen/logrus"

	vncserver "github.com/netbirdio/netbird/client/vnc/server"
)

func newPlatformVNC() (vncserver.ScreenCapturer, vncserver.InputInjector, bool) {
	// The per-session agent owns capture and input in service mode, so this
	// process needs neither.
	if vncNeedsServiceMode() {
		return &vncserver.StubCapturer{}, &vncserver.StubInputInjector{}, true
	}
	// Checked before X11, which would otherwise find Xwayland and serve its
	// empty root window.
	if capturer, injector, ok := newInProcessWaylandVNC(); ok {
		return capturer, injector, true
	}
	return newLocalPlatformVNC()
}

func newLocalPlatformVNC() (vncserver.ScreenCapturer, vncserver.InputInjector, bool) {
	// Prefer X11 when an X server is reachable. NewX11InputInjector probes
	// DISPLAY (and /proc) eagerly.
	injector, err := vncserver.NewX11InputInjector("", "", "")
	if err == nil {
		return vncserver.NewX11Poller("", ""), injector, true
	}
	log.Debugf("VNC: X11 input injection unavailable: %v", err)

	// That failure covers two different things: no display at all, and a
	// display whose server has no XTest extension. Only the first rules X11
	// out. A host with a screen worth streaming and no way to inject input is
	// still better served by a view-only X11 session than by falling through
	// to a framebuffer console that is blank while X owns the VT.
	probe, capErr := vncserver.NewX11Capturer("", "")
	if capErr == nil {
		probe.Close()
		log.Infof("VNC: X11 capture available without input injection, serving view-only")
		return vncserver.NewX11Poller("", ""), &vncserver.StubInputInjector{}, true
	}
	log.Debugf("VNC: X11 capture unavailable: %v", capErr)

	// Fallback for headless / pre-X states (kernel console, login manager
	// without X, physical server in recovery): stream the framebuffer and
	// inject input via /dev/uinput.
	consoleCap, consoleInj, err := newConsoleVNC()
	if err == nil {
		log.Infof("VNC: using framebuffer console capture (%dx%d)", consoleCap.Width(), consoleCap.Height())
		return consoleCap, consoleInj, true
	}
	log.Debugf("VNC: framebuffer console fallback unavailable: %v", err)

	// A Linux console running Wayland has nothing to capture in process, but
	// each connection is handed to an agent inside that session, so the server
	// still has to listen. A host without a Wayland desktop keeps it closed.
	if runtime.GOOS == "linux" && waylandSessionsInstalled() {
		log.Info("VNC: nothing to capture in process, serving Wayland console sessions through the per-session agent only")
		return &vncserver.StubCapturer{}, &vncserver.StubInputInjector{}, true
	}
	return &vncserver.StubCapturer{}, &vncserver.StubInputInjector{}, false
}

// waylandSessionDirs are where desktops install the session entries a display
// manager offers at login.
var waylandSessionDirs = []string{"/usr/share/wayland-sessions", "/usr/local/share/wayland-sessions"}

// waylandSessionsInstalled reports whether a Wayland desktop is installed, so a
// Wayland console session can appear on this host.
func waylandSessionsInstalled() bool {
	for _, dir := range waylandSessionDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".desktop") {
				return true
			}
		}
	}
	log.Debugf("VNC: no Wayland session entries in %v", waylandSessionDirs)
	return false
}
