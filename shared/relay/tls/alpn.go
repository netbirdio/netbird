package tls

import (
	"os"
	"strconv"

	log "github.com/sirupsen/logrus"
)

const (
	// NBalpn is the ALPN of the relay protocol that sends every message as a datagram.
	NBalpn = "nb-quic"
	// NBalpnCtrl is the ALPN of the relay protocol that sends control messages on a stream.
	NBalpnCtrl = "nb-quic-ctrl"

	// EnvDisableQUICCtrlStream stops the server from offering NBalpnCtrl.
	EnvDisableQUICCtrlStream = "NB_RELAY_DISABLE_QUIC_CTRL_STREAM"
)

// serverALPNs lists the protocols in the order the server prefers them.
func serverALPNs() []string {
	if ctrlStreamDisabledByEnv() {
		return []string{NBalpn}
	}
	return []string{NBalpnCtrl, NBalpn}
}

// clientALPNs lists the protocols the client offers. The server picks one of them.
func clientALPNs() []string {
	return []string{NBalpnCtrl, NBalpn}
}

func ctrlStreamDisabledByEnv() bool {
	val := os.Getenv(EnvDisableQUICCtrlStream)
	if val == "" {
		return false
	}
	disabled, err := strconv.ParseBool(val)
	if err != nil {
		log.Warnf("failed to parse %s: %v", EnvDisableQUICCtrlStream, err)
		return false
	}
	return disabled
}
