//go:build linux && !android

package internal

import (
	"os"
	"strconv"

	log "github.com/sirupsen/logrus"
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
