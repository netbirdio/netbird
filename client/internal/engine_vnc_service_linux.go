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
	if os.Getenv("XDG_SESSION_TYPE") == "wayland" {
		tokenPath, err := portal.TokenPath()
		if err != nil {
			log.Warnf("VNC agent: no place for the portal restore token: %v", err)
		}
		capturer, injector, err := vncserver.NewPortalBackend(context.Background(), tokenPath)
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
