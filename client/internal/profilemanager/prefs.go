package profilemanager

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/netbirdio/netbird/util"
)

const (
	prefsFileSuffix = ".prefs.json"
	stateFileSuffix = ".state.json"

	// prefsLockFile is the one lock file of a preferences directory. It is
	// shared by every profile stored there, so the number of lock files does
	// not grow with the number of profiles ever created.
	prefsLockFile = ".prefs.lock"
)

var prefsMu sync.Mutex

// Prefs is a namespaced per-profile preference store backed by a single JSON
// file next to the profile config; it is deleted together with the profile.
type Prefs struct {
	path string
}

// ProfilePrefs returns the preference store of the profile identified by id.
func (s *ServiceManager) ProfilePrefs(id ID, username string) (*Prefs, error) {
	if !IsValidProfileFilenameStem(id) {
		return nil, fmt.Errorf("invalid profile ID: %q", id)
	}
	if id == defaultProfileName {
		return &Prefs{path: filepath.Join(filepath.Dir(DefaultConfigPath), id.String()+prefsFileSuffix)}, nil
	}
	configDir, err := s.getConfigDirLegacy(username)
	if err != nil {
		return nil, fmt.Errorf("get config directory for user %s: %w", username, err)
	}
	return &Prefs{path: filepath.Join(configDir, id.String()+prefsFileSuffix)}, nil
}

// Get unmarshals the namespace section into v and reports whether it exists.
func (p *Prefs) Get(namespace string, v any) (bool, error) {
	if namespace == "" {
		return false, fmt.Errorf("empty prefs namespace")
	}

	prefsMu.Lock()
	defer prefsMu.Unlock()

	// Nothing stored yet: answer without taking the lock, so a read never
	// creates the directory or the lock file.
	if !prefsFileExists(p.path) {
		return false, nil
	}

	unlock, err := lockPrefsFile(p.path)
	if err != nil {
		return false, err
	}
	defer unlock()

	sections, err := readPrefsFile(p.path)
	if err != nil {
		return false, err
	}
	raw, ok := sections[namespace]
	if !ok {
		return false, nil
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return false, fmt.Errorf("decode prefs namespace %q: %w", namespace, err)
	}
	return true, nil
}

// Put stores v as the namespace section, replacing any previous value.
func (p *Prefs) Put(namespace string, v any) error {
	if namespace == "" {
		return fmt.Errorf("empty prefs namespace")
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encode prefs namespace %q: %w", namespace, err)
	}

	prefsMu.Lock()
	defer prefsMu.Unlock()

	unlock, err := lockPrefsFile(p.path)
	if err != nil {
		return err
	}
	defer unlock()

	sections, err := readPrefsFile(p.path)
	if err != nil {
		return err
	}
	sections[namespace] = raw
	return writePrefsFile(p.path, sections)
}

// Update replaces the namespace section with what fn makes of its current
// value, inside one hold of the lock. A caller that reads with Get and writes
// with Put holds the lock twice, and another process can store its own change
// to the same section in between, which the Put then overwrites.
//
// fn receives nil when the section does not exist. It reports whether there is
// anything to store; returning false leaves the file untouched.
// fn runs with the lock held, so it must not call back into Prefs.
func (p *Prefs) Update(namespace string, fn func(current json.RawMessage) (next any, store bool, err error)) error {
	if namespace == "" {
		return fmt.Errorf("empty prefs namespace")
	}

	prefsMu.Lock()
	defer prefsMu.Unlock()

	unlock, err := lockPrefsFile(p.path)
	if err != nil {
		return err
	}
	defer unlock()

	sections, err := readPrefsFile(p.path)
	if err != nil {
		return err
	}

	next, store, err := fn(sections[namespace])
	if err != nil {
		return err
	}
	if !store {
		return nil
	}

	raw, err := json.Marshal(next)
	if err != nil {
		return fmt.Errorf("encode prefs namespace %q: %w", namespace, err)
	}
	sections[namespace] = raw
	return writePrefsFile(p.path, sections)
}

// Remove deletes the namespace section; a missing one is not an error.
func (p *Prefs) Remove(namespace string) error {
	if namespace == "" {
		return fmt.Errorf("empty prefs namespace")
	}

	prefsMu.Lock()
	defer prefsMu.Unlock()

	if !prefsFileExists(p.path) {
		return nil
	}

	unlock, err := lockPrefsFile(p.path)
	if err != nil {
		return err
	}
	defer unlock()

	sections, err := readPrefsFile(p.path)
	if err != nil {
		return err
	}
	if _, ok := sections[namespace]; !ok {
		return nil
	}
	delete(sections, namespace)
	return writePrefsFile(p.path, sections)
}

func removePrefsFile(path string) error {
	prefsMu.Lock()
	defer prefsMu.Unlock()

	// A profile that never stored a preference has nothing to remove, and
	// taking the lock for it would only leave a lock file behind.
	if _, err := os.Stat(path); err != nil {
		return err
	}

	unlock, err := lockPrefsFile(path)
	if err != nil {
		return err
	}
	defer unlock()

	// The lock file is never removed. The lock binds to the inode, not to the
	// name, so unlinking it while holding it lets the next caller create a
	// fresh inode under the same name and lock that instead — two processes
	// would then be inside the read-modify-write at once, which is exactly
	// what the lock exists to prevent. It belongs to the directory rather
	// than to the profile, so removing profiles leaves nothing behind.
	return os.Remove(path)
}

// prefsFileExists reports whether the preference file is there. Any doubt
// counts as present, so the caller goes on to the locked read and reports
// the real error.
func prefsFileExists(path string) bool {
	_, err := os.Stat(path)
	return !os.IsNotExist(err)
}

func readPrefsFile(path string) (map[string]json.RawMessage, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]json.RawMessage{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read prefs: %w", err)
	}

	sections := map[string]json.RawMessage{}
	if err := json.Unmarshal(data, &sections); err != nil {
		return nil, fmt.Errorf("decode prefs: %w", err)
	}
	return sections, nil
}

func writePrefsFile(path string, sections map[string]json.RawMessage) error {
	if err := util.WriteJsonWithRestrictedPermission(context.Background(), path, sections); err != nil {
		return fmt.Errorf("write prefs: %w", err)
	}
	return nil
}
