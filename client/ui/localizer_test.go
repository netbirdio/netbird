//go:build !android && !ios && !freebsd && !js

package main

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/netbirdio/netbird/client/ui/services"
)

func TestStatusLabelLimitedAccess(t *testing.T) {
	l := NewLocalizer(nil, nil)
	tests := []struct {
		status        string
		limitedAccess bool
		want          string
	}{
		{services.StatusIdle, false, "tray.status.disconnected"},
		{services.StatusIdle, true, "tray.status.limitedAccess"},
		{services.StatusNeedsLogin, false, "tray.status.needsLogin"},
		{services.StatusNeedsLogin, true, "tray.status.limitedAccessLogin"},
		{services.StatusSessionExpired, true, "tray.status.limitedAccessLogin"},
		// The user's own connection comes first while the device's one ends.
		{services.StatusConnecting, true, "tray.status.connecting"},
		{services.StatusConnected, true, "tray.status.connected"},
		{services.StatusLoginFailed, true, "tray.status.loginFailed"},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, l.StatusLabel(tt.status, tt.limitedAccess), "%s, limited access %v", tt.status, tt.limitedAccess)
	}
}
