//go:build !android && !ios && !freebsd && !js

package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/mdm"
	"github.com/netbirdio/netbird/client/ui/services"
)

const (
	// signInProfileAttempts and signInProfileRetryDelay cover a daemon that is
	// still starting when the user signs in, or still disconnecting the user who
	// was there before.
	signInProfileAttempts   = 10
	signInProfileRetryDelay = 3 * time.Second

	// signInReconnectWait is how long the login of a profile that existed
	// before leaves the daemon to reconnect it, as it does for a returning
	// user. That would cancel a login in progress.
	signInReconnectWait = 30 * time.Second
	// signInIdleWindow is how long an idle daemon can still turn out to need a
	// login at sign-in.
	signInIdleWindow = time.Minute
)

// openOwnProfileAtSignIn gives a user of a shared device a profile of their own
// and starts its SSO login, when the administrator set the
// open-login-at-sign-in policy. Without it, only the first user of the device
// gets a login: the default profile becomes theirs, and the status of someone
// else's profile is withheld from everyone after them.
func (t *Tray) openOwnProfileAtSignIn(ctx context.Context) {
	if v, ok := t.svc.MDMLoader.Load().GetBool(mdm.KeyOpenLoginAtSignIn); !ok || !v {
		return
	}
	username, err := t.svc.Profiles.Username()
	if err != nil {
		log.Warnf("login at sign-in: current user: %v", err)
		return
	}

	login := signInLogin{profiles: t.svc.Profiles, switcher: t.svc.ProfileSwitcher, retryDelay: signInProfileRetryDelay}
	id, err := login.selectProfile(ctx, username)
	if err != nil {
		log.Warnf("login at sign-in: no profile selected: %v", err)
		return
	}
	if id == "" {
		return
	}
	log.Debugf("login at sign-in: selected profile %s", id)
	if !login.created {
		// loginAtSignIn takes over once the reconnect reports that a login is
		// needed.
		select {
		case <-ctx.Done():
			return
		case <-time.After(signInReconnectWait):
		}
		if status := t.currentStatus(); strings.EqualFold(status, services.StatusConnected) ||
			strings.EqualFold(status, services.StatusConnecting) {
			log.Debugf("login at sign-in: the daemon is %s, not starting a login", status)
			return
		}
		if !login.stillSelected(ctx, id) {
			return
		}
	}
	t.startLoginAtSignIn()
}

func (t *Tray) currentStatus() string {
	t.statusMu.Lock()
	defer t.statusMu.Unlock()
	return t.lastStatus
}

// startLoginAtSignIn starts the SSO login, unless the sign-in started one
// already.
func (t *Tray) startLoginAtSignIn() {
	t.signInLogin.Do(func() {
		log.Infof("login at sign-in: profile needs a login, starting SSO (policy %s)", mdm.KeyOpenLoginAtSignIn)
		t.app.Event.Emit(services.EventTriggerLogin)
	})
}

// profileStore is the part of services.Profiles the login at sign-in uses.
type profileStore interface {
	List(ctx context.Context, username string) ([]services.Profile, error)
	GetActive(ctx context.Context) (services.ActiveProfile, error)
	Add(ctx context.Context, p services.ProfileRef) (string, error)
}

// profileSelector is the part of services.ProfileSwitcher it uses.
type profileSelector interface {
	SwitchActiveNoConnect(ctx context.Context, p services.ProfileRef) error
}

// signInLogin selects the profile to log in to at sign-in.
type signInLogin struct {
	profiles   profileStore
	switcher   profileSelector
	retryDelay time.Duration
	// requested is the profile the last switch asked for.
	requested string
	// created is set when the profile was made for this sign-in.
	created bool
}

// selectProfile makes the profile to log in to the active one, creating it if
// the user has none, and returns its ID. It returns an empty ID when there is
// none to log in to. Every attempt starts over, as the user may have picked a
// profile meanwhile.
func (l *signInLogin) selectProfile(ctx context.Context, username string) (string, error) {
	for attempt := 1; ; attempt++ {
		id, err := l.trySelect(ctx, username)
		if err == nil {
			return id, nil
		}
		if attempt == signInProfileAttempts {
			return "", fmt.Errorf("gave up after %d attempts: %w", attempt, err)
		}
		log.Debugf("login at sign-in: trying again in %s: %v", l.retryDelay, err)
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(l.retryDelay):
		}
	}
}

// stillSelected reports whether id is still the active profile. The login goes
// to the active one, and the user can have picked another meanwhile.
func (l *signInLogin) stillSelected(ctx context.Context, id string) bool {
	active, err := l.profiles.GetActive(ctx)
	if err != nil {
		log.Debugf("login at sign-in: get active profile: %v", err)
		return false
	}
	if active.ID != id {
		log.Debugf("login at sign-in: profile %s is active instead of %s, not starting a login", active.ID, id)
		return false
	}
	return true
}

func (l *signInLogin) trySelect(ctx context.Context, username string) (string, error) {
	profiles, err := l.profiles.List(ctx, username)
	if err != nil {
		return "", fmt.Errorf("list profiles: %w", err)
	}
	active, err := l.profiles.GetActive(ctx)
	if err != nil {
		return "", fmt.Errorf("get active profile: %w", err)
	}
	// The daemon can have switched although the request reported an error.
	if l.requested != "" && active.ID == l.requested {
		return l.requested, nil
	}
	id, create := signInProfile(profiles, active.ID)
	if create {
		id, err = l.profiles.Add(ctx, services.ProfileRef{ProfileName: accountName(username), Username: username})
		if err != nil {
			return "", fmt.Errorf("create a profile: %w", err)
		}
		l.created = true
	}
	if id == "" {
		return "", nil
	}
	// Not connected here: the login does that once it succeeded. The daemon
	// refuses the switch while another user's connection is up, so this never
	// takes one down.
	l.requested = id
	if err := l.switcher.SwitchActiveNoConnect(ctx, services.ProfileRef{ProfileName: id, Username: username}); err != nil {
		return "", fmt.Errorf("select profile %s: %w", id, err)
	}
	return id, nil
}

// signInProfile picks the profile to log in to while someone else's profile is
// active: the user's only profile if it was never logged in to, or a new one if
// they have none. It picks nothing when the active profile is the user's own,
// which loginAtSignIn covers, or when they have used a profile before, which
// they or the daemon bring back.
func signInProfile(own []services.Profile, activeID string) (id string, create bool) {
	if len(own) == 0 {
		return "", true
	}
	if len(own) > 1 || own[0].ID == activeID || own[0].Email != "" {
		return "", false
	}
	return own[0].ID, false
}

// accountName strips the domain from a Windows account name.
func accountName(username string) string {
	return username[strings.LastIndex(username, `\`)+1:]
}
