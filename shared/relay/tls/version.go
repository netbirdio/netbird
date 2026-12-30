package tls

import (
	"crypto/tls"
	"os"
	"slices"
	"strconv"

	log "github.com/sirupsen/logrus"
)

// EnvForceTLS13 makes the relay server's WebSocket and QUIC listeners refuse any TLS
// version below 1.3. Agents do not read it: their relay dialers keep the crypto/tls
// defaults, which offer TLS 1.3 and ML-KEM first.
const EnvForceTLS13 = "NB_RELAY_FORCE_TLS13"

// TLS13Enforced reports whether EnvForceTLS13 asks for TLS 1.3. A value that does
// not parse enforces it, as for EnvForcePQ: a typo must not leave TLS 1.2 allowed.
func TLS13Enforced() bool {
	val := os.Getenv(EnvForceTLS13)
	if val == "" {
		return false
	}
	enforced, err := strconv.ParseBool(val)
	if err != nil {
		log.Warnf("failed to parse %s value %q, enforcing TLS 1.3: %v", EnvForceTLS13, val, err)
		return true
	}
	return enforced
}

// ApplyPolicy applies the relay server TLS policy from the environment to cfg: TLS
// 1.3 as the minimum when EnvForceTLS13 or EnvForcePQ is enabled, and post-quantum
// key exchange only when EnvForcePQ is. With neither set, cfg is left untouched. cfg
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
