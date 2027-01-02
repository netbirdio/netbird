//go:build !android && !ios && !freebsd && !js

package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/ui/services"
)

func TestNeedsLoginStatus(t *testing.T) {
	assert.True(t, needsLoginStatus(services.StatusNeedsLogin), "needs login")
	assert.True(t, needsLoginStatus(services.StatusSessionExpired), "session expired")
	// A login that failed without an authentication decision, such as
	// management being unreachable, cannot be fixed by opening the SSO login.
	assert.False(t, needsLoginStatus(services.StatusLoginFailed), "login failed")
	assert.False(t, needsLoginStatus(services.StatusConnected), "connected")
}

func TestSignInDecided(t *testing.T) {
	start := time.Now()
	for _, status := range []string{services.StatusNeedsLogin, services.StatusSessionExpired, services.StatusConnected} {
		assert.True(t, (&Tray{}).signInDecided(status, start), status)
	}

	tray := &Tray{}
	assert.False(t, tray.signInDecided(services.StatusIdle, start), "the daemon may still reconnect the profile")
	assert.False(t, tray.signInDecided(services.StatusConnecting, start.Add(10*time.Second)), "connecting")
	assert.True(t, tray.signInDecided(services.StatusNeedsLogin, start.Add(15*time.Second)), "the reconnect needs a login")
	assert.False(t, tray.signInDecided(services.StatusIdle, start.Add(30*time.Second)), "still early")
	assert.True(t, tray.signInDecided(services.StatusIdle, start.Add(signInIdleWindow)), "a user who stays disconnected is left alone")
}

func TestSignInProfile(t *testing.T) {
	fresh := services.Profile{ID: "a"}
	used := services.Profile{ID: "b", Email: "user@example.com"}
	tests := []struct {
		name       string
		own        []services.Profile
		active     string
		wantID     string
		wantCreate bool
	}{
		{name: "no profile yet", active: "other", wantCreate: true},
		{name: "never logged in", own: []services.Profile{fresh}, active: "other", wantID: "a"},
		{name: "already active", own: []services.Profile{fresh}, active: "a"},
		{name: "logged in before", own: []services.Profile{used}, active: "other"},
		{name: "several to choose from", own: []services.Profile{fresh, used}, active: "other"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id, create := signInProfile(tc.own, tc.active)
			assert.Equal(t, tc.wantID, id)
			assert.Equal(t, tc.wantCreate, create)
		})
	}
}

func TestAccountName(t *testing.T) {
	assert.Equal(t, "alice", accountName(`CORP\alice`))
	assert.Equal(t, "alice", accountName("alice"))
}

// fakeDaemon holds the profiles of one user. refuse is how many switches it
// refuses, and lost makes it switch and report an error anyway.
type fakeDaemon struct {
	own      []services.Profile
	active   string
	refuse   int
	lost     bool
	added    int
	switches int
}

func (d *fakeDaemon) List(context.Context, string) ([]services.Profile, error) { return d.own, nil }

func (d *fakeDaemon) GetActive(context.Context) (services.ActiveProfile, error) {
	return services.ActiveProfile{ID: d.active}, nil
}

func (d *fakeDaemon) Add(_ context.Context, p services.ProfileRef) (string, error) {
	d.added++
	d.own = append(d.own, services.Profile{ID: "new", Name: p.ProfileName})
	return "new", nil
}

func (d *fakeDaemon) SwitchActiveNoConnect(_ context.Context, p services.ProfileRef) error {
	d.switches++
	if d.switches <= d.refuse {
		return errors.New("another user's session is running")
	}
	d.active = p.ProfileName
	if d.lost {
		return errors.New("the connection to the daemon was lost")
	}
	return nil
}

func TestSignInLoginSelectsAProfile(t *testing.T) {
	tests := []struct {
		name       string
		daemon     fakeDaemon
		want       string
		wantActive string
		wantAdded  int
	}{
		{name: "no profile yet", daemon: fakeDaemon{active: "other"}, want: "new", wantActive: "new", wantAdded: 1},
		{name: "previous user still disconnecting", daemon: fakeDaemon{active: "other", refuse: 3}, want: "new", wantActive: "new", wantAdded: 1},
		{name: "switched although it reported an error", daemon: fakeDaemon{active: "other", lost: true}, want: "new", wantActive: "new", wantAdded: 1},
		{name: "created before, never used", daemon: fakeDaemon{active: "other", own: []services.Profile{{ID: "mine"}}}, want: "mine", wantActive: "mine"},
		{name: "used before", daemon: fakeDaemon{active: "other", own: []services.Profile{{ID: "mine", Email: "a@example.com"}}}, wantActive: "other"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			login := signInLogin{profiles: &tt.daemon, switcher: &tt.daemon}
			id, err := login.selectProfile(context.Background(), `CORP\alice`)
			require.NoError(t, err)
			assert.Equal(t, tt.want, id, "the profile to log in to")
			assert.Equal(t, tt.wantActive, tt.daemon.active)
			assert.Equal(t, tt.wantAdded, tt.daemon.added, "a retry must not create another profile")
			assert.Equal(t, tt.wantAdded > 0, login.created)
			if login.created {
				assert.Equal(t, "alice", tt.daemon.own[0].Name, "named after the account")
			}
		})
	}
}

func TestSignInLoginStillSelected(t *testing.T) {
	daemon := fakeDaemon{active: "other", own: []services.Profile{{ID: "mine"}}}
	login := signInLogin{profiles: &daemon, switcher: &daemon}
	id, err := login.selectProfile(context.Background(), `CORP\alice`)
	require.NoError(t, err)
	assert.True(t, login.stillSelected(context.Background(), id))

	daemon.active = "other"
	assert.False(t, login.stillSelected(context.Background(), id), "the user picked another profile")
}

func TestSignInLoginGivesUp(t *testing.T) {
	daemon := fakeDaemon{active: "other", refuse: signInProfileAttempts}
	login := signInLogin{profiles: &daemon, switcher: &daemon}
	id, err := login.selectProfile(context.Background(), `CORP\alice`)
	assert.Error(t, err)
	assert.Empty(t, id, "no login without a selected profile")
	assert.Equal(t, signInProfileAttempts, daemon.switches)
	assert.Equal(t, "other", daemon.active)
}
