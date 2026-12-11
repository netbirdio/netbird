package tls

import (
	"crypto/tls"
	"os"
	"slices"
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

// ApplyPolicy applies the relay TLS policy from the environment to cfg: TLS 1.3 as
// the minimum when EnvForceTLS13 or EnvForcePQ is enabled, and post-quantum key
// exchange only when EnvForcePQ is. With neither set, cfg is left untouched. cfg
// must not be shared with other users.
func ApplyPolicy(cfg *tls.Config) {
	if cfg == nil {
		return
	}
	pq := PQEnforced()
	if pq || TLS13Enforced() {
		cfg.MinVersion = tls.VersionTLS13
	}
	if pq {
		cfg.CurvePreferences = slices.Clone(pqCurves)
	}
}
