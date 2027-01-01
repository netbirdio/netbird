package device

import (
	"os"
	"runtime"
	"strconv"

	log "github.com/sirupsen/logrus"
)

// EnvPersistInterface enables reusing an existing persistent TUN interface and
// keeping the interface intact across shutdowns instead of destroying it.
// Supported on FreeBSD.
const EnvPersistInterface = "NB_PERSIST_INTERFACE"

// PersistInterfaceEnabled reports whether EnvPersistInterface is set to a true
// boolean value.
func PersistInterfaceEnabled() bool {
	val := os.Getenv(EnvPersistInterface)
	if val == "" {
		return false
	}
	enabled, err := strconv.ParseBool(val)
	if err != nil {
		log.Warnf("invalid boolean value for %s", EnvPersistInterface)
		return false
	}
	return enabled
}

// UsePersistentTUN reports whether this platform should use a persistent TUN
// interface for the current process.
func UsePersistentTUN() bool {
	return runtime.GOOS == "freebsd" && PersistInterfaceEnabled()
}
