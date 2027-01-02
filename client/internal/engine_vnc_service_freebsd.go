//go:build freebsd

package internal

import vncserver "github.com/netbirdio/netbird/client/vnc/server"

// NewVNCAgentResources builds the capturer and injector for the VNC agent.
// FreeBSD has no agent, so this is the in-process path.
func NewVNCAgentResources() (vncserver.ScreenCapturer, vncserver.InputInjector, bool) {
	return newLocalPlatformVNC()
}

// vncNeedsServiceMode reports whether capture runs in a per-session agent.
// FreeBSD has no agent: the server captures in-process.
func vncNeedsServiceMode() bool {
	return false
}

// capturesWaylandInProcess reports that no in-process Wayland capture exists:
// FreeBSD has no desktop portal backend.
func capturesWaylandInProcess() bool {
	return false
}

// newInProcessWaylandVNC is never reached on FreeBSD.
func newInProcessWaylandVNC() (vncserver.ScreenCapturer, vncserver.InputInjector, bool) {
	return nil, nil, false
}
