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
