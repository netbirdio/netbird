//go:build !ios && !android

package profilemanager

import (
	"context"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal/getent"
	"github.com/netbirdio/netbird/client/internal/ipcauth"
	"github.com/netbirdio/netbird/util"
)

// migrationMarkerName is the file in the shared profile directory that records
// a finished migration.
const migrationMarkerName = ".migrated"

// migrationVersion is the layout version the marker records.
const migrationVersion = 1

type migrationMarker struct {
	Version int `json:"version"`
}

// MigrateLegacyProfiles prepares the per-username layout for a daemon that
// addresses profiles by ID and owner.
//
// Two things have to be settled before a directory name can stop carrying
// meaning. Every profile needs an ID no other profile holds, since a legacy ID
// is a display name two accounts can each have, and the profiles of the account
// the machine last ran as need their owner recorded, which the active profile
// state is the only lossless record of.
//
// A marker file in the shared profile directory is written only once both are
// done, so a run that fails leaves no marker and is retried on the next start.
// The directory itself is no marker, since adding a profile creates it.
// Callers log a failure and carry on rather than refusing to start.
func (s *ServiceManager) MigrateLegacyProfiles() error {
	dest := s.profilesDirPath()
	marker := filepath.Join(dest, migrationMarkerName)
	if _, err := os.Stat(marker); err == nil {
		return nil
	}

	profiles, err := s.loadAllProfiles()
	if err != nil {
		return fmt.Errorf("load profiles: %w", err)
	}

	active, err := s.GetActiveProfileState()
	if err != nil {
		return fmt.Errorf("active profile state: %w", err)
	}

	unresolved, err := s.rekeyDuplicateIDs(profiles, active)
	if err != nil {
		return err
	}

	if err := s.stampActiveUserDir(profiles, active); err != nil {
		return err
	}

	if unresolved != "" {
		return fmt.Errorf("%w: %q is still held by more than one profile, the active profile state does not say which one is active",
			ErrAmbiguousActiveProfile, unresolved)
	}

	if err := os.MkdirAll(dest, 0700); err != nil {
		return fmt.Errorf("create shared profile directory: %w", err)
	}
	if err := util.WriteJsonWithRestrictedPermission(context.Background(), marker, migrationMarker{Version: migrationVersion}); err != nil {
		return fmt.Errorf("write migration marker: %w", err)
	}

	log.Infof("profile migration complete, %s now marks it done", marker)
	return nil
}

// rekeyDuplicateIDs gives every profile sharing an ID a fresh one, in place.
// The file stays in its directory, only its name changes, so nothing that holds
// a path to a sibling file is disturbed.
//
// It returns the one ID it could not settle, empty when it settled them all.
func (s *ServiceManager) rekeyDuplicateIDs(profiles []Profile, active *ActiveProfileState) (ID, error) {
	groups := make(map[ID][]*Profile, len(profiles))
	for i := range profiles {
		p := &profiles[i]
		if p.ID == defaultProfileName {
			continue
		}
		groups[p.ID] = append(groups[p.ID], p)
	}

	var unresolved ID
	activeDir := sanitizeProfileName(active.Username)
	for id, group := range groups {
		if len(group) < 2 {
			continue
		}

		// Renaming the active profile without knowing which of the namesakes it
		// is would leave the active state pointing at nothing. The recorded
		// username is the only thing that tells them apart, so without it the
		// safer move is to leave the group alone and keep resolving it the old
		// way.
		if id == active.ID && activeDir == "" {
			log.Warnf("leaving %d profiles named %q as they are, the active profile state does not say which one is active", len(group), id)
			unresolved = id
			continue
		}

		for _, p := range group {
			wasActive := id == active.ID && filepath.Base(filepath.Dir(p.Path)) == activeDir

			fresh, err := generateProfileID()
			if err != nil {
				return "", fmt.Errorf("generate profile ID: %w", err)
			}
			moved, err := rekeyProfile(p, fresh)
			if err != nil {
				return "", err
			}

			if !wasActive {
				continue
			}
			active.ID = fresh
			if err := writeActiveState(s, active); err != nil {
				// The active state still names the old ID, so the profile goes back to it.
				undoMoves(moved)
				return "", fmt.Errorf("repoint active profile: %w", err)
			}
		}
	}

	return unresolved, nil
}

// renameFile is os.Rename, replaced in tests that need a rename to fail.
var renameFile = os.Rename

// writeActiveState is SetActiveProfileState, replaced in tests that need the write to fail.
var writeActiveState = (*ServiceManager).SetActiveProfileState

// movedFile is a completed rename, kept so it can be undone.
type movedFile struct{ at, was string }

// rekeyProfile renames a profile and its state file to a fresh ID and returns
// the completed moves so a caller can undo them.
//
// The state and prefs files move first and the profile file last. A failed
// move puts back the files already moved.
func rekeyProfile(p *Profile, fresh ID) ([]movedFile, error) {
	// A legacy profile's display name is its filename, so it has to be in the
	// file before the filename stops meaning anything. The loader already
	// falls back to the stem, so writing p.Name is a no-op when the file
	// carries a name of its own.
	if err := writeProfileName(p.Path, p.Name); err != nil {
		return nil, fmt.Errorf("record display name of %s: %w", p.ID, err)
	}

	dir := filepath.Dir(p.Path)

	var moved []movedFile
	for _, suffix := range []string{stateFileSuffix, prefsFileSuffix, SignalBootFileSuffix} {
		src := filepath.Join(dir, p.ID.String()+suffix)
		if _, err := os.Stat(src); err != nil {
			continue
		}
		dst := filepath.Join(dir, fresh.String()+suffix)
		if err := renameFile(src, dst); err != nil {
			undoMoves(moved)
			return nil, fmt.Errorf("rekey %s alongside profile %s: %w", filepath.Base(src), p.ID, err)
		}
		moved = append(moved, movedFile{at: dst, was: src})
	}

	target := filepath.Join(dir, fresh.String()+".json")
	if err := renameFile(p.Path, target); err != nil {
		undoMoves(moved)
		return nil, fmt.Errorf("rekey %s: %w", p.ID, err)
	}

	log.Infof("profile %q in %s now has the unique ID %s", p.ID, dir, fresh)
	moved = append(moved, movedFile{at: target, was: p.Path})
	p.ID, p.Path = fresh, target
	return moved, nil
}

// undoMoves puts back what a half-finished rekey moved, so the next start finds
// the profile as this one did and can rekey it from scratch.
func undoMoves(moved []movedFile) {
	for _, m := range moved {
		if err := renameFile(m.at, m.was); err != nil {
			log.Errorf("could not move %s back to %s after a failed rekey, it is now orphaned: %v", m.at, m.was, err)
		}
	}
}

// stampActiveUserDir records the owner of every unowned profile in the
// directory of the account the active profile state names and the default
// profile.
//
// That name is the one lossless input the old layout left behind. Resolving it
// forward, from name to uid, avoids reversing a sanitized directory name, which
// no amount of enumeration does reliably.
func (s *ServiceManager) stampActiveUserDir(profiles []Profile, active *ActiveProfileState) error {
	if active.Username == "" {
		return nil
	}

	u, err := getent.LookupUser(active.Username)
	if err != nil {
		return fmt.Errorf("resolve %q: %w", active.Username, err)
	}

	principal, ok := PrincipalForUser(u)
	if !ok {
		return fmt.Errorf("account %q has no usable id %q", active.Username, u.Uid)
	}

	dir := sanitizeProfileName(active.Username)
	if dir == "" {
		log.Warnf("account %q leaves nothing after sanitizing, so its per-username profiles stay unowned", active.Username)
	}

	for i := range profiles {
		p := &profiles[i]
		if len(p.Owners) > 0 || !takesActiveAccountOwner(p, dir) {
			continue
		}
		if err := stampPrincipal(p.Path, principal); err != nil {
			log.Warnf("leaving %s unowned, its owner could not be recorded: %v", p.Path, err)
			continue
		}
		log.Infof("recorded %s as the owner of %s, the account the active profile state names", principal, p.Path)
	}

	return nil
}

// takesActiveAccountOwner reports whether an unowned profile should be stamped
// with the active account's principal, dir being the legacy directory name that
// account produced.
//
// An empty dir is the absence of a directory, not a directory whose name is
// empty, so nothing matches it.
func takesActiveAccountOwner(p *Profile, dir string) bool {
	if dir != "" && p.LegacyUserDir == dir {
		return true
	}
	return p.ID == defaultProfileName && !defaultProfileClaimDisabled()
}

// PrincipalForUser turns a resolved account into an owner principal. os/user
// reports a numeric id on Unix and a SID on Windows, which is what tells the
// two kinds apart without a build tag.
func PrincipalForUser(u *user.User) (string, bool) {
	if uid, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
		return ipcauth.UIDPrincipal(uint32(uid)), true
	}
	if strings.HasPrefix(u.Uid, "S-") {
		return ipcauth.SIDPrincipal(u.Uid), true
	}
	return "", false
}
