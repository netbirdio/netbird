//go:build !android && !ios && !freebsd && !js

package main

import (
	"context"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/mdm"
	"github.com/netbirdio/netbird/client/ui/services"
)

const (
	// signInProfileAttempts and signInProfileRetryDelay cover a daemon that is
	// still starting when the user signs in.
	signInProfileAttempts   = 10
	signInProfileRetryDelay = 3 * time.Second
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

	profiles, active, err := t.profilesOnceReady(ctx, username)
	if err != nil {
		log.Warnf("login at sign-in: read profiles: %v", err)
		return
	}
	id, create := signInProfile(profiles, active.ID)
	if create {
		id, err = t.svc.Profiles.Add(ctx, services.ProfileRef{ProfileName: accountName(username), Username: username})
		if err != nil {
			log.Warnf("login at sign-in: create a profile: %v", err)
			return
		}
	}
	if id == "" {
		return
	}

	// Not connected here: the login does that once it succeeded, and until then
	// the device keeps the connection it has.
	if err := t.svc.ProfileSwitcher.SwitchActiveNoConnect(ctx, services.ProfileRef{ProfileName: id, Username: username}); err != nil {
		log.Warnf("login at sign-in: select profile %s: %v", id, err)
		return
	}
	log.Infof("login at sign-in: starting SSO for profile %s (policy %s)", id, mdm.KeyOpenLoginAtSignIn)
	t.app.Event.Emit(services.EventTriggerLogin)
}

// profilesOnceReady returns the user's profiles and the active one, waiting for
// the daemon to answer.
func (t *Tray) profilesOnceReady(ctx context.Context, username string) ([]services.Profile, services.ActiveProfile, error) {
	var err error
	for attempt := 0; attempt < signInProfileAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, services.ActiveProfile{}, ctx.Err()
			case <-time.After(signInProfileRetryDelay):
			}
		}
		var profiles []services.Profile
		if profiles, err = t.svc.Profiles.List(ctx, username); err != nil {
			continue
		}
		var active services.ActiveProfile
		if active, err = t.svc.Profiles.GetActive(ctx); err != nil {
			continue
		}
		return profiles, active, nil
	}
	return nil, services.ActiveProfile{}, err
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
