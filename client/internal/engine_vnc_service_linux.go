//go:build linux && !android

package internal

import (
	"context"
	"os"
	"strconv"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/vnc/portal"
	vncserver "github.com/netbirdio/netbird/client/vnc/server"
)

// EnvVNCSessionAgent makes the VNC server capture through a per-session agent
// running as the console user, instead of in the daemon process.
const EnvVNCSessionAgent = "NB_VNC_SESSION_AGENT"

// vncNeedsServiceMode reports whether capture runs in a per-session agent.
// It is opt-in: unset or false keeps the in-process capture.
func vncNeedsServiceMode() bool {
	val := os.Getenv(EnvVNCSessionAgent)
	if val == "" {
		return false
	}
	enabled, err := strconv.ParseBool(val)
	if err != nil {
		log.Warnf("failed to parse %s: %v", EnvVNCSessionAgent, err)
		return false
	}
	return enabled
}

// NewVNCAgentResources builds the capturer and injector for the VNC agent
// process, which serves the session it was started in. A Wayland session is
// captured through the desktop portal and has no other path: when the portal
// is unavailable or the user refuses, there is nothing to serve.
func NewVNCAgentResources() (vncserver.ScreenCapturer, vncserver.InputInjector, bool) {
	if inWaylandSession() {
		capturer, injector, err := newPortalVNC()
		if err == nil {
			log.Info("VNC agent: capturing the Wayland session through the desktop portal")
			return capturer, injector, true
		}
		// Falling back to X11 would serve Xwayland's empty root window, a black
		// screen the viewer cannot tell from a working one. Failing makes the
		// service report that the agent could not start.
		log.Errorf("VNC agent: desktop portal capture failed, no screen to serve: %v", err)
		return nil, nil, false
	}
	return newLocalPlatformVNC()
}

// newInProcessWaylandVNC captures the Wayland session this process runs in
// through the desktop portal, for a daemon that is not root and therefore runs
// as that session's user: such a daemon cannot start an agent, and does not
// need one. ok is false when this does not apply or the portal is unavailable,
// and the caller then tries the other backends.
func newInProcessWaylandVNC() (vncserver.ScreenCapturer, vncserver.InputInjector, bool) {
	if os.Geteuid() == 0 || !inWaylandSession() {
		return nil, nil, false
	}
	capturer, injector, err := newPortalVNC()
	if err != nil {
		log.Warnf("VNC: desktop portal capture of this Wayland session failed, trying other backends: %v", err)
		return nil, nil, false
	}
	log.Info("VNC: not running as root, capturing this Wayland session in process through the desktop portal")
	return capturer, injector, true
}

// inWaylandSession reports whether this process runs inside a Wayland session.
func inWaylandSession() bool {
	return os.Getenv("XDG_SESSION_TYPE") == "wayland"
}

// newPortalVNC opens a desktop portal capture of the session this process
// runs in, reusing a saved restore token when there is one.
func newPortalVNC() (vncserver.ScreenCapturer, vncserver.InputInjector, error) {
	tokenPath, err := portal.TokenPath()
	if err != nil {
		log.Warnf("VNC: no place for the portal restore token: %v", err)
	}
	return vncserver.NewPortalBackend(context.Background(), tokenPath)
}
