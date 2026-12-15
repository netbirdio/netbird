package profilemanager

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/netbirdio/netbird/util"
)

// SignalBootFileSuffix names the sidecar next to a profile that stores its Signal boot.
const SignalBootFileSuffix = ".signalboot.json"

// signalBootMu serializes the read, compute and write of the sidecar. Two connection
// loops can overlap when Down stops waiting for the old one, and a late write of the
// older boot would otherwise replace the newer one.
var signalBootMu sync.Mutex

// signalBootFile is the sidecar holding the last Signal boot of a profile. It is kept
// out of the profile itself so the write on every start races no other config writer.
type signalBootFile struct {
	Boot uint64
}

// NextSignalBoot returns the boot for the next Signal client of this identity and
// stores it. Peers drop messages from an older boot as replays, so it is the largest of
// minBoot, the stored boot plus one and the clock: each keeps it growing when another
// does not. On error the returned boot is still the one to use.
func (config *Config) NextSignalBoot(minBoot uint64) (uint64, error) {
	boot := max(wallClockBoot(), minBoot)
	if config.path == "" {
		return boot, nil
	}

	signalBootMu.Lock()
	defer signalBootMu.Unlock()

	path := signalBootPath(config.path)
	stored := &signalBootFile{}
	var readErr error
	if _, err := util.ReadJson(path, stored); err != nil && !errors.Is(err, fs.ErrNotExist) {
		readErr = err
	}
	boot = max(boot, stored.Boot+1)

	write := util.WriteJson
	if runtime.GOOS == "ios" {
		// The App Group sandbox blocks the temp file an atomic write needs.
		write = util.DirectWriteJson
	}
	if err := write(context.Background(), path, &signalBootFile{Boot: boot}); err != nil {
		if readErr != nil {
			// One line: the caller logs it as a single Warn.
			return boot, fmt.Errorf("%w; %w", readErr, err)
		}
		return boot, err
	}
	return boot, readErr
}

// signalBootPath returns the sidecar of the profile stored at configPath.
func signalBootPath(configPath string) string {
	return strings.TrimSuffix(configPath, ".json") + SignalBootFileSuffix
}

func wallClockBoot() uint64 {
	return uint64(max(time.Now().UnixNano(), 0))
}
