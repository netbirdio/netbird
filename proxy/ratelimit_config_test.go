package proxy

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/proxy/internal/auth"
)

func TestCredentialRateLimitsDefaults(t *testing.T) {
	var limits CredentialRateLimits

	form, err := limits.formLimits()
	require.NoError(t, err)
	assert.Equal(t, auth.DefaultCredentialLimits(), form, "zero config must keep the form defaults")

	header, err := limits.headerLimits()
	require.NoError(t, err)
	assert.Equal(t, auth.DefaultHeaderLimits(), header, "zero config must keep the header defaults")
}

func TestCredentialRateLimitsOverrides(t *testing.T) {
	limits := CredentialRateLimits{
		FailureLimit:        3,
		BlockDuration:       time.Hour,
		FormCheckBurst:      2,
		HeaderCheckInterval: 250 * time.Millisecond,
	}

	form, err := limits.formLimits()
	require.NoError(t, err)
	assert.Equal(t, 3, form.FailureLimit, "the shared failure limit must apply to forms")
	assert.Equal(t, time.Hour, form.BlockDuration, "the shared block duration must apply to forms")
	assert.Equal(t, 2, form.CheckBurst, "the form burst override must apply")
	assert.Equal(t, auth.DefaultCredentialLimits().CheckInterval, form.CheckInterval, "unset form interval must keep its default")
	assert.Equal(t, auth.DefaultCredentialLimits().FailureWindow, form.FailureWindow, "unset failure window must keep its default")

	header, err := limits.headerLimits()
	require.NoError(t, err)
	assert.Equal(t, 3, header.FailureLimit, "the shared failure limit must apply to headers")
	assert.Equal(t, 250*time.Millisecond, header.CheckInterval, "the header interval override must apply")
	assert.Equal(t, auth.DefaultHeaderLimits().CheckBurst, header.CheckBurst, "the form burst must not leak into headers")
}

func TestCredentialRateLimitsRejectsNegative(t *testing.T) {
	_, err := CredentialRateLimits{FailureLimit: -1}.authOptions()
	assert.Error(t, err, "a negative failure limit must be rejected")

	_, err = CredentialRateLimits{HeaderCheckInterval: -time.Second}.authOptions()
	assert.Error(t, err, "a negative header interval must be rejected")
}
