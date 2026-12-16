package tls

import (
	"crypto/tls"
	"os"
	"strconv"

	log "github.com/sirupsen/logrus"
)

// EnvForceTLS13 makes relay WebSocket and QUIC connections refuse any TLS version
// below 1.3. It applies to whichever side reads it: the relay server's listeners or
// the client's relay dialers.
const EnvForceTLS13 = "NB_RELAY_FORCE_TLS13"

// TLS13Enforced reports whether EnvForceTLS13 is set to a true value.
func TLS13Enforced() bool {
	val := os.Getenv(EnvForceTLS13)
	if val == "" {
		return false
	}
	enforced, err := strconv.ParseBool(val)
	if err != nil {
		log.Warnf("failed to parse %s: %v", EnvForceTLS13, err)
		return false
	}
	return enforced
}

// ApplyMinVersion raises cfg.MinVersion to TLS 1.3 when EnvForceTLS13 is enabled
// and leaves cfg untouched otherwise. cfg must not be shared with other users.
func ApplyMinVersion(cfg *tls.Config) {
	if cfg == nil || !TLS13Enforced() {
		return
	}
	cfg.MinVersion = tls.VersionTLS13
}
