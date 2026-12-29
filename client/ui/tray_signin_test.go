//go:build !android && !ios && !freebsd && !js

package main

import (
	"testing"

	"github.com/stretchr/testify/assert"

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
