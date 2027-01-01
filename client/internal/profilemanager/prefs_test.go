package profilemanager

import (
	"encoding/json"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/ipcauth"
)

type testPrefsSection struct {
	Mode uint8  `json:"mode"`
	Dest string `json:"dest"`
}

// currentUsername returns the account the prefs store keys its legacy config
// directory by. Profile ownership itself is carried by an ipcauth.Identity, but
// the on-disk layout is still per-username.
func currentUsername(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	require.NoError(t, err)
	return u.Username
}

func TestProfilePrefs_RoundTrip(t *testing.T) {
	withTestSM(t, func(sm *ServiceManager, userID ipcauth.Identity) {
		username := currentUsername(t)
		created, err := sm.AddProfile("work", &userID)
		require.NoError(t, err)

		prefs, err := sm.ProfilePrefs(created.ID, username)
		require.NoError(t, err)

		require.NoError(t, prefs.Put("filedrop", testPrefsSection{Mode: 2, Dest: "/tmp/x"}))
		require.NoError(t, prefs.Put("other", map[string]int{"n": 1}))

		var got testPrefsSection
		found, err := prefs.Get("filedrop", &got)
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, testPrefsSection{Mode: 2, Dest: "/tmp/x"}, got)

		var other map[string]int
		found, err = prefs.Get("other", &other)
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, map[string]int{"n": 1}, other)
	})
}

func TestProfilePrefs_GetMissingNamespace(t *testing.T) {
	withTestSM(t, func(sm *ServiceManager, userID ipcauth.Identity) {
		username := currentUsername(t)
		created, err := sm.AddProfile("work", &userID)
		require.NoError(t, err)

		prefs, err := sm.ProfilePrefs(created.ID, username)
		require.NoError(t, err)

		var got testPrefsSection
		found, err := prefs.Get("filedrop", &got)
		require.NoError(t, err)
		assert.False(t, found)
	})
}

func TestProfilePrefs_RemoveNamespace(t *testing.T) {
	withTestSM(t, func(sm *ServiceManager, userID ipcauth.Identity) {
		username := currentUsername(t)
		created, err := sm.AddProfile("work", &userID)
		require.NoError(t, err)

		prefs, err := sm.ProfilePrefs(created.ID, username)
		require.NoError(t, err)

		require.NoError(t, prefs.Put("filedrop", testPrefsSection{Mode: 1}))
		require.NoError(t, prefs.Put("other", map[string]int{"n": 1}))
		require.NoError(t, prefs.Remove("filedrop"))
		require.NoError(t, prefs.Remove("missing"))

		var got testPrefsSection
		found, err := prefs.Get("filedrop", &got)
		require.NoError(t, err)
		assert.False(t, found)

		var other map[string]int
		found, err = prefs.Get("other", &other)
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, map[string]int{"n": 1}, other)
	})
}

func TestProfilePrefs_RejectsInvalidID(t *testing.T) {
	withTestSM(t, func(sm *ServiceManager, userID ipcauth.Identity) {
		username := currentUsername(t)
		_, err := sm.ProfilePrefs("../escape", username)
		assert.Error(t, err)
	})
}

func TestProfilePrefs_RejectsEmptyNamespace(t *testing.T) {
	withTestSM(t, func(sm *ServiceManager, userID ipcauth.Identity) {
		username := currentUsername(t)
		created, err := sm.AddProfile("work", &userID)
		require.NoError(t, err)

		prefs, err := sm.ProfilePrefs(created.ID, username)
		require.NoError(t, err)

		_, err = prefs.Get("", &testPrefsSection{})
		assert.Error(t, err)
		assert.Error(t, prefs.Put("", testPrefsSection{}))
		assert.Error(t, prefs.Remove(""))
	})
}

func TestProfilePrefs_DefaultProfile(t *testing.T) {
	withTestSM(t, func(sm *ServiceManager, userID ipcauth.Identity) {
		username := currentUsername(t)
		prefs, err := sm.ProfilePrefs(defaultProfileName, username)
		require.NoError(t, err)

		require.NoError(t, prefs.Put("filedrop", testPrefsSection{Mode: 1}))

		expected := filepath.Join(filepath.Dir(DefaultConfigPath), "default"+prefsFileSuffix)
		_, err = os.Stat(expected)
		require.NoError(t, err)
	})
}

func TestRemoveProfile_DeletesPrefsFile(t *testing.T) {
	withTestSM(t, func(sm *ServiceManager, userID ipcauth.Identity) {
		username := currentUsername(t)
		created, err := sm.AddProfile("work", &userID)
		require.NoError(t, err)

		prefs, err := sm.ProfilePrefs(created.ID, username)
		require.NoError(t, err)
		require.NoError(t, prefs.Put("filedrop", testPrefsSection{Mode: 2}))

		configDir, err := sm.getConfigDirLegacy(username)
		require.NoError(t, err)
		prefsPath := filepath.Join(configDir, created.ID.String()+prefsFileSuffix)
		_, err = os.Stat(prefsPath)
		require.NoError(t, err)

		require.NoError(t, sm.RemoveProfile(created.ID))
		_, err = os.Stat(prefsPath)
		assert.True(t, errors.Is(err, os.ErrNotExist), "prefs file should be removed")
	})
}

func TestProfilePrefs_UpdateTransformsInPlace(t *testing.T) {
	withTestSM(t, func(sm *ServiceManager, userID ipcauth.Identity) {
		username := currentUsername(t)
		created, err := sm.AddProfile("work", &userID)
		require.NoError(t, err)

		prefs, err := sm.ProfilePrefs(created.ID, username)
		require.NoError(t, err)
		require.NoError(t, prefs.Put("other", map[string]int{"n": 1}))

		appendItem := func(item string) error {
			return prefs.Update("list", func(current json.RawMessage) (any, bool, error) {
				var items []string
				if current != nil {
					if err := json.Unmarshal(current, &items); err != nil {
						return nil, false, err
					}
				}
				return append(items, item), true, nil
			})
		}

		// The first call sees no section at all, the second sees the first's result
		require.NoError(t, appendItem("a"))
		require.NoError(t, appendItem("b"))

		var items []string
		found, err := prefs.Get("list", &items)
		require.NoError(t, err)
		assert.True(t, found, "updated section should exist")
		assert.Equal(t, []string{"a", "b"}, items, "each update should build on the stored value")

		var other map[string]int
		found, err = prefs.Get("other", &other)
		require.NoError(t, err)
		assert.True(t, found, "untouched section should survive an update")
		assert.Equal(t, map[string]int{"n": 1}, other, "untouched section should keep its value")
	})
}

func TestProfilePrefs_UpdateWithoutStoreLeavesFileAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profiles", "abc"+prefsFileSuffix)
	prefs := &Prefs{path: path}

	err := prefs.Update("list", func(json.RawMessage) (any, bool, error) {
		return nil, false, nil
	})
	require.NoError(t, err)

	_, err = os.Stat(path)
	assert.True(t, errors.Is(err, os.ErrNotExist), "an update that stores nothing should not create the prefs file")

	failure := errors.New("transform failed")
	err = prefs.Update("list", func(json.RawMessage) (any, bool, error) {
		return nil, true, failure
	})
	assert.ErrorIs(t, err, failure, "the callback error should reach the caller")
}

func TestProfilePrefs_ReadLeavesNothingBehind(t *testing.T) {
	dir := t.TempDir()
	prefs := &Prefs{path: filepath.Join(dir, "profiles", "abc"+prefsFileSuffix)}

	var section testPrefsSection
	found, err := prefs.Get("filedrop", &section)
	require.NoError(t, err)
	assert.False(t, found, "a profile without prefs should report no section")
	require.NoError(t, prefs.Remove("filedrop"))

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries, "reading absent prefs should create neither a directory nor a lock file")
}

func TestRemovePrefsFile_LeavesNoPerProfileLock(t *testing.T) {
	dir := t.TempDir()

	// A profile that never stored anything has nothing to remove or to lock
	err := removePrefsFile(filepath.Join(dir, "never"+prefsFileSuffix))
	assert.True(t, os.IsNotExist(err), "removing absent prefs should report not-exist")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries, "removing absent prefs should not leave a lock file")

	// Profiles that did store something share the directory's single lock file
	for _, id := range []string{"one", "two"} {
		prefs := &Prefs{path: filepath.Join(dir, id+prefsFileSuffix)}
		require.NoError(t, prefs.Put("filedrop", testPrefsSection{Mode: 1}))
		require.NoError(t, removePrefsFile(prefs.path))
	}

	entries, err = os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "only the shared lock file should remain after both profiles are removed")
	assert.Equal(t, prefsLockFile, entries[0].Name(), "the remaining file should be the directory lock")
}
