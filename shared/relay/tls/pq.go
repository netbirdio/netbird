package tls

import (
	"crypto/tls"
	"os"
	"strconv"

	log "github.com/sirupsen/logrus"
)

// EnvForcePQ limits the relay server's WebSocket and QUIC key exchange to
// post-quantum hybrid groups and requires TLS 1.3, which those groups need. Like
// EnvForceTLS13, only the relay server reads it, and both can be set together.
const EnvForcePQ = "NB_RELAY_FORCE_PQ_CONN"

// pqCurves are the ML-KEM hybrid key exchange groups crypto/tls supports.
var pqCurves = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// PQEnforced reports whether EnvForcePQ asks for post-quantum key exchange. A value
// that does not parse enforces it: setting the variable at all is a request to
// enforce, so a typo must not leave classical key exchange allowed.
func PQEnforced() bool {
	val := os.Getenv(EnvForcePQ)
	if val == "" {
		return false
	}
	enforced, err := strconv.ParseBool(val)
	if err != nil {
		log.Warnf("failed to parse %s value %q, enforcing post-quantum key exchange: %v", EnvForcePQ, val, err)
		return true
	}
	return enforced
}
