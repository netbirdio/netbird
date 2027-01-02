package server

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/netbirdio/netbird/client/iface/netstack"
	"github.com/netbirdio/netbird/client/internal/ipcauth"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/internal/userfilter"
)

var (
	sidA = ipcauth.Principal{Kind: ipcauth.KindSID, Value: "S-1-5-21-1-2-3-1001"}
	sidB = ipcauth.Principal{Kind: ipcauth.KindSID, Value: "S-1-5-21-1-2-3-1002"}

	ownedByA   = isolationOwner{principal: sidA, owned: true}
	unowned    = isolationOwner{}
	unreadable = isolationOwner{owned: true}

	errObserve = errors.New("enumerate sessions failed")
)

func principals(p ...ipcauth.Principal) []ipcauth.Principal { return p }

func TestDecideRunning(t *testing.T) {
	atConsole := consoleState{Console: sidA, Active: principals(sidA), SignedIn: principals(sidA)}

	tests := []struct {
		name        string
		owner       isolationOwner
		prev        consoleState
		st          consoleState
		err         error
		wantDefault isolationAction
		wantStrict  isolationAction
	}{
		{name: "owner at console", owner: ownedByA, prev: atConsole, st: atConsole, wantDefault: isolationNone, wantStrict: isolationNone},
		// Switch user disconnects the owner's session. By default nobody else
		// is at the console yet, so the connection stays; strict parks it after
		// the grace unless the session turns up again, as when it moves to RDP.
		{name: "owner switched away, logon screen", owner: ownedByA, prev: atConsole, st: consoleState{SignedIn: principals(sidA)}, wantDefault: isolationNone, wantStrict: isolationDeparting},
		{name: "another user at console", owner: ownedByA, prev: atConsole, st: consoleState{Console: sidB, Active: principals(sidB), SignedIn: principals(sidA, sidB)}, wantDefault: isolationPark, wantStrict: isolationPark},
		{name: "owner signed out", owner: ownedByA, prev: atConsole, st: consoleState{}, wantDefault: isolationNone, wantStrict: isolationPark},
		{name: "owner now remote, console empty", owner: ownedByA, prev: atConsole, st: consoleState{Active: principals(sidA), SignedIn: principals(sidA)}, wantDefault: isolationNone, wantStrict: isolationNone},
		// The daemon autoconnects at boot before anyone signs in; that is not a
		// departure and keeps the machine reachable before logon.
		{name: "connected at boot, nobody signed in yet", owner: ownedByA, st: consoleState{}, wantDefault: isolationNone, wantStrict: isolationNone},
		{name: "connected at boot, other user signs in", owner: ownedByA, st: consoleState{Console: sidB, Active: principals(sidB), SignedIn: principals(sidB)}, wantDefault: isolationPark, wantStrict: isolationPark},
		{name: "sessions unknown", owner: ownedByA, prev: atConsole, err: errObserve, wantDefault: isolationPark, wantStrict: isolationPark},
		// An owner entry that does not parse is nobody's, so the profile stays down.
		{name: "owner unreadable", owner: unreadable, prev: atConsole, st: atConsole, wantDefault: isolationPark, wantStrict: isolationPark},
		// An unowned profile (setup key, machine-level) is shared by design.
		{name: "unowned, other user at console", owner: unowned, prev: atConsole, st: consoleState{Console: sidB, Active: principals(sidB), SignedIn: principals(sidB)}, wantDefault: isolationNone, wantStrict: isolationNone},
		{name: "unowned, sessions unknown", owner: unowned, err: errObserve, wantDefault: isolationNone, wantStrict: isolationNone},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := decideRunning(tc.owner, tc.prev, tc.st, tc.err, false)
			assert.Equal(t, tc.wantDefault, got.action, "default action for %q", tc.name)
			got = decideRunning(tc.owner, tc.prev, tc.st, tc.err, true)
			assert.Equal(t, tc.wantStrict, got.action, "strict action for %q", tc.name)
		})
	}
}

func TestMayHoldConnection(t *testing.T) {
	tests := []struct {
		name  string
		owner isolationOwner
		st    consoleState
		err   error
		want  bool
	}{
		{name: "nobody signed in: connects before logon", owner: ownedByA, st: consoleState{}, want: true},
		{name: "owner at console", owner: ownedByA, st: consoleState{Console: sidA}, want: true},
		{name: "owner remote, console empty", owner: ownedByA, st: consoleState{Active: principals(sidA)}, want: true},
		{name: "another user at console", owner: ownedByA, st: consoleState{Console: sidB}, want: false},
		{name: "sessions unknown", owner: ownedByA, err: errObserve, want: false},
		{name: "owner unreadable", owner: unreadable, st: consoleState{}, want: false},
		{name: "unowned, another user at console", owner: unowned, st: consoleState{Console: sidB}, want: true},
		{name: "unowned, sessions unknown", owner: unowned, err: errObserve, want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := mayHoldConnection(tc.owner, tc.st, tc.err)
			assert.Equal(t, tc.want, got, "may hold connection for %q", tc.name)
		})
	}
}

func TestRestoreCandidate(t *testing.T) {
	parkedA := func(p ipcauth.Principal) bool { return samePrincipal(p, sidA) }
	parkedAB := func(p ipcauth.Principal) bool { return samePrincipal(p, sidA) || samePrincipal(p, sidB) }

	got, ok := restoreCandidate(consoleState{Console: sidA, Active: principals(sidA)}, parkedA)
	assert.True(t, ok, "parked owner at console comes back")
	assert.Equal(t, sidA, got, "candidate is the console user")

	_, ok = restoreCandidate(consoleState{Console: sidB, Active: principals(sidA, sidB)}, parkedA)
	assert.False(t, ok, "another user at console blocks the owner's remote session")

	got, ok = restoreCandidate(consoleState{Active: principals(sidA)}, parkedA)
	assert.True(t, ok, "owner moved to a remote session while the console is empty")
	assert.Equal(t, sidA, got, "candidate is the remote owner")

	_, ok = restoreCandidate(consoleState{Active: principals(sidA, sidB)}, parkedAB)
	assert.False(t, ok, "two parked remote owners: no single owner to restore")

	got, ok = restoreCandidate(consoleState{Active: principals(sidA, sidA)}, parkedA)
	assert.True(t, ok, "two active sessions of one owner are one candidate")
	assert.Equal(t, sidA, got, "candidate is the owner of both sessions")

	_, ok = restoreCandidate(consoleState{SignedIn: principals(sidA)}, parkedA)
	assert.False(t, ok, "a disconnected owner does not come back")
}

func TestIsolationSubject(t *testing.T) {
	cfg := func(reg profilemanager.RegistrationKind, owners ...string) *profilemanager.Config {
		return &profilemanager.Config{Owners: owners, Registration: reg}
	}
	sso, key, unknown := profilemanager.RegistrationSSO, profilemanager.RegistrationSetupKey, profilemanager.RegistrationUnknown

	tests := []struct {
		name   string
		config *profilemanager.Config
		strict bool
		want   isolationOwner
	}{
		{name: "sso, owned", config: cfg(sso, sidA.String()), want: ownedByA},
		{name: "sso, owned, strict", config: cfg(sso, sidA.String()), strict: true, want: ownedByA},
		{name: "sso, no owners", config: cfg(sso), want: unowned},
		// A setup-key profile the console user claimed is still the machine's
		// connection.
		{name: "setup key, owned", config: cfg(key, sidA.String()), want: unowned},
		{name: "setup key, owned, strict", config: cfg(key, sidA.String()), strict: true, want: unowned},
		// Registered before the kind was recorded: only strict isolates it.
		{name: "unknown, owned", config: cfg(unknown, sidA.String()), want: unowned},
		{name: "unknown, owned, strict", config: cfg(unknown, sidA.String()), strict: true, want: ownedByA},
		{name: "sso, unparseable owner", config: cfg(sso, "sid:"), want: unreadable},
		// Only a setup key exempts a profile: any other recorded value, such
		// as a different spelling or a future kind, is a user's registration.
		{name: "unrecognised registration", config: cfg("other", sidA.String()), want: ownedByA},
		{name: "registration in other case", config: cfg("SSO", sidA.String()), want: ownedByA},
		{name: "nil config", config: nil, want: unowned},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isolationSubject(tc.config, isolationMode{strict: tc.strict}), "subject for %q", tc.name)
		})
	}
}

func TestSamePrincipalIgnoresSIDCase(t *testing.T) {
	b := ipcauth.Principal{Kind: ipcauth.KindSID, Value: "s-1-5-21-1-2-3-1001"}
	assert.True(t, samePrincipal(sidA, b), "SIDs differing only in case name the same account")
}

type recordingFilter struct {
	applyErr error
	applied  []string
	removed  int
}

func (f *recordingFilter) Apply(ifaceName, ownerSID string) error {
	f.applied = append(f.applied, ifaceName+" "+ownerSID)
	return f.applyErr
}

func (f *recordingFilter) Remove() error {
	f.removed++
	return nil
}

func TestEnforceFilter(t *testing.T) {
	owner := isolationOwner{principal: ipcauth.Principal{Kind: ipcauth.KindSID, Value: "S-1-5-21-1-2-3-1001"}, owned: true}

	t.Run("default mode lifts the filter", func(t *testing.T) {
		f := &recordingFilter{}
		i := &sessionIsolation{filter: f}
		assert.Empty(t, i.enforceFilter(owner, "wt0", false), "no disconnect")
		assert.Empty(t, f.applied, "nothing applied outside strict mode")
		assert.Equal(t, 1, f.removed, "filter removed")
	})

	t.Run("unowned profile is not filtered", func(t *testing.T) {
		f := &recordingFilter{}
		i := &sessionIsolation{filter: f}
		assert.Empty(t, i.enforceFilter(isolationOwner{}, "wt0", true), "no disconnect")
		assert.Empty(t, f.applied, "a machine profile is shared by design")
		assert.Equal(t, 1, f.removed, "filter removed")
	})

	t.Run("strict mode refuses netstack mode", func(t *testing.T) {
		t.Setenv(netstack.EnvUseNetstackMode, "true")
		f := &recordingFilter{}
		i := &sessionIsolation{filter: f}
		assert.Equal(t, reasonNetstack, i.enforceFilter(owner, "wt0", true), "fail closed without an interface to restrict")
		assert.Empty(t, f.applied, "nothing to apply the filter to")
		assert.Empty(t, i.enforceFilter(owner, "wt0", false), "netstack mode is unaffected outside strict mode")
	})

	t.Run("strict mode restricts to the owner", func(t *testing.T) {
		f := &recordingFilter{}
		i := &sessionIsolation{filter: f}
		assert.Empty(t, i.enforceFilter(owner, "wt0", true), "no disconnect")
		assert.Equal(t, []string{"wt0 S-1-5-21-1-2-3-1001"}, f.applied, "filter for the owner on the interface")
	})

	t.Run("missing interface waits", func(t *testing.T) {
		f := &recordingFilter{applyErr: fmt.Errorf("wt0: %w", userfilter.ErrInterfaceNotFound)}
		i := &sessionIsolation{filter: f}
		assert.Empty(t, i.enforceFilter(owner, "wt0", true), "no traffic can flow without the interface")
		assert.True(t, i.filterPending.Load(), "retried soon, before peers are configured")

		f.applyErr = nil
		assert.Empty(t, i.enforceFilter(owner, "wt0", true), "no disconnect")
		assert.False(t, i.filterPending.Load(), "nothing pending once applied")
	})

	t.Run("install failure disconnects", func(t *testing.T) {
		f := &recordingFilter{applyErr: errors.New("access denied")}
		i := &sessionIsolation{filter: f}
		assert.Contains(t, i.enforceFilter(owner, "wt0", true), "access denied", "fail closed with the cause")
	})
}

func TestKickNeverBlocks(t *testing.T) {
	i := &sessionIsolation{wake: make(chan struct{}, 1)}
	// A burst of connects collapses into one pending evaluation.
	i.kick()
	i.kick()
	assert.Len(t, i.wake, 1, "one evaluation pending")
}

func TestDeferRestoreHoldsOffReconnect(t *testing.T) {
	i := &sessionIsolation{
		parked:  map[string]profilemanager.ID{sidA.String(): "default"},
		retryAt: map[string]time.Time{},
	}
	assert.True(t, i.restorable(sidA), "a parked owner may reconnect")

	// After a filter failure the owner is not reconnected right away, or the
	// connection would go up and down on every evaluation.
	i.deferRestore(sidA)
	assert.False(t, i.restorable(sidA), "reconnect waits for the retry delay")
	assert.False(t, i.restorable(sidB), "an owner with nothing parked is not restorable")
}
