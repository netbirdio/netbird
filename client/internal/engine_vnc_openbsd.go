package internal

import (
	vncserver "github.com/netbirdio/netbird/client/vnc/server"
)

// newPlatformVNC reports VNC as unsupported on OpenBSD.
func newPlatformVNC() (vncserver.ScreenCapturer, vncserver.InputInjector, bool) {
	return nil, nil, false
}

func vncNeedsServiceMode() bool {
	return false
}
