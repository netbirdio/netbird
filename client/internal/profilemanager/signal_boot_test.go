package profilemanager

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/util"
)

func newStoredConfig(t *testing.T) (*Config, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	cfg, err := UpdateOrCreateConfig(ConfigInput{ConfigPath: path})
	require.NoError(t, err)
	return cfg, path
}

func storedBoot(t *testing.T, configPath string) uint64 {
	t.Helper()
	stored := &signalBootFile{}
	_, err := util.ReadJson(signalBootPath(configPath), stored)
	require.NoError(t, err)
	return stored.Boot
}

func TestNextSignalBoot_GrowsAndPersists(t *testing.T) {
	cfg, path := newStoredConfig(t)
	before := wallClockBoot()

	first, err := cfg.NextSignalBoot(0)
	require.NoError(t, err)
	second, err := cfg.NextSignalBoot(0)
	require.NoError(t, err)

	assert.GreaterOrEqual(t, first, before, "a first boot must not fall behind the clock")
	assert.Greater(t, second, first, "every start must get a newer boot")
	assert.Equal(t, second, storedBoot(t, path), "the boot must be on disk")

	again, err := GetExistingConfig(path)
	require.NoError(t, err)
	third, err := again.NextSignalBoot(0)
	require.NoError(t, err)
	assert.Greater(t, third, second, "a new run must continue above the stored boot")
}

// A clock that went back since the last start must not produce an older boot.
func TestNextSignalBoot_StoredBootBeatsClockGoneBack(t *testing.T) {
	cfg, path := newStoredConfig(t)
	ahead := wallClockBoot() + uint64(time.Hour)
	require.NoError(t, util.WriteJson(t.Context(), signalBootPath(path), &signalBootFile{Boot: ahead}))

	boot, err := cfg.NextSignalBoot(0)
	require.NoError(t, err)
	assert.Equal(t, ahead+1, boot, "the stored boot must win over a clock that went back")
}

// A floor above the clock and the stored boot must be stored too, or the next start
// after a restart would go back below the boot just used.
func TestNextSignalBoot_StoresFloor(t *testing.T) {
	cfg, path := newStoredConfig(t)
	floor := wallClockBoot() + uint64(time.Hour)

	boot, err := cfg.NextSignalBoot(floor)
	require.NoError(t, err)
	assert.Equal(t, floor, boot, "the floor must win over the clock and the stored boot")

	stored := &signalBootFile{}
	_, err = util.ReadJson(signalBootPath(path), stored)
	require.NoError(t, err)
	assert.Equal(t, floor, stored.Boot, "the stored boot must be the boot used")
}

// The bump runs on every start, so it must leave the profile alone: other processes
// write it without a shared lock.
func TestNextSignalBoot_LeavesProfileUntouched(t *testing.T) {
	cfg, path := newStoredConfig(t)
	before, err := os.ReadFile(path)
	require.NoError(t, err)

	_, err = cfg.NextSignalBoot(0)
	require.NoError(t, err)

	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, before, after, "the profile must not be rewritten")
}

// The daemon reads a profile that is not on disk yet and writes it right after, so
// the boot must be stored next to that file from the first start.
func TestNextSignalBoot_ProfileWrittenAfterRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	cfg, err := ReadConfigOrDefault(path)
	require.NoError(t, err)
	_, err = cfg.EnsureIdentity()
	require.NoError(t, err)
	require.NoError(t, WriteOutConfig(path, cfg))

	boot, err := cfg.NextSignalBoot(0)
	require.NoError(t, err)
	assert.Equal(t, boot, storedBoot(t, path), "a profile written after the read must store its boot")
}

func TestNextSignalBoot_InMemoryConfig(t *testing.T) {
	cfg, err := CreateInMemoryConfig(ConfigInput{})
	require.NoError(t, err)
	before := wallClockBoot()

	boot, err := cfg.NextSignalBoot(0)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, boot, before, "a config without a file must take the clock")
}

// A read-only config directory must not repeat a boot: the clock keeps it growing.
func TestNextSignalBoot_StoreFailureFallsBackToClock(t *testing.T) {
	cfg, path := newStoredConfig(t)
	// A directory where the sidecar belongs fails both the read and the write, as root too.
	require.NoError(t, os.Mkdir(signalBootPath(path), 0o700))
	before := wallClockBoot()

	boot, err := cfg.NextSignalBoot(0)
	require.Error(t, err, "a failed store must be reported")
	assert.NotContains(t, err.Error(), "\n", "the error is logged as one Warn line")
	assert.GreaterOrEqual(t, boot, before, "a failed store must still return a boot from the clock")
}

// Mobile clients reload an existing profile through the update paths on every start,
// so those must remember where the profile lives too.
func TestNextSignalBoot_UpdatedProfileStoresBoot(t *testing.T) {
	for name, update := range map[string]func(ConfigInput) (*Config, error){
		"UpdateOrCreateConfig":       UpdateOrCreateConfig,
		"DirectUpdateOrCreateConfig": DirectUpdateOrCreateConfig,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			_, err := update(ConfigInput{ConfigPath: path})
			require.NoError(t, err)
			cfg, err := update(ConfigInput{ConfigPath: path})
			require.NoError(t, err)

			boot, err := cfg.NextSignalBoot(0)
			require.NoError(t, err)
			assert.Equal(t, boot, storedBoot(t, path), "a reloaded profile must store its boot")
		})
	}
}

// Two connection loops can overlap after Down gives up waiting for the old one, so
// boots drawn at the same time must still be distinct and the stored one the largest.
func TestNextSignalBoot_ConcurrentStartsNeverStoreAnOlderBoot(t *testing.T) {
	cfg, path := newStoredConfig(t)
	// Ahead of the clock, so every boot comes from the stored value and not the clock.
	ahead := wallClockBoot() + uint64(time.Hour)
	require.NoError(t, util.WriteJson(context.Background(), signalBootPath(path), &signalBootFile{Boot: ahead}))

	const starts = 16
	boots := make(chan uint64, starts)
	var wg sync.WaitGroup
	for range starts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			boot, err := cfg.NextSignalBoot(0)
			assert.NoError(t, err)
			boots <- boot
		}()
	}
	wg.Wait()
	close(boots)

	seen := make(map[uint64]bool, starts)
	var highest uint64
	for b := range boots {
		assert.False(t, seen[b], "boot %d was handed to two starts", b)
		seen[b] = true
		highest = max(highest, b)
	}
	assert.Equal(t, highest, storedBoot(t, path), "the stored boot must be the largest one handed out")
}
