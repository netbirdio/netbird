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
		FailureWindow:       10 * time.Minute,
		BlockDuration:       time.Hour,
		FormCheckInterval:   2 * time.Second,
		FormCheckBurst:      2,
		HeaderCheckInterval: 250 * time.Millisecond,
		HeaderCheckBurst:    20,
	}
	want := auth.CredentialLimits{
		FailureLimit:  3,
		FailureWindow: 10 * time.Minute,
		BlockDuration: time.Hour,
	}

	form, err := limits.formLimits()
	require.NoError(t, err)
	wantForm := want
	wantForm.CheckInterval, wantForm.CheckBurst = 2*time.Second, 2
	assert.Equal(t, wantForm, form, "form limits must take the shared and form overrides")

	header, err := limits.headerLimits()
	require.NoError(t, err)
	wantHeader := want
	wantHeader.CheckInterval, wantHeader.CheckBurst = 250*time.Millisecond, 20
	assert.Equal(t, wantHeader, header, "header limits must take the shared and header overrides")
}

func TestCredentialRateLimitsPartialOverride(t *testing.T) {
	form, err := CredentialRateLimits{FormCheckBurst: 2}.formLimits()
	require.NoError(t, err)
	want := auth.DefaultCredentialLimits()
	want.CheckBurst = 2
	assert.Equal(t, want, form, "unset fields must keep their defaults")

	header, err := CredentialRateLimits{FormCheckBurst: 2}.headerLimits()
	require.NoError(t, err)
	assert.Equal(t, auth.DefaultHeaderLimits(), header, "the form burst must not leak into headers")
}

func TestCredentialRateLimitsRejectsNegative(t *testing.T) {
	tests := map[string]CredentialRateLimits{
		"failure limit":         {FailureLimit: -1},
		"failure window":        {FailureWindow: -time.Second},
		"block duration":        {BlockDuration: -time.Second},
		"form check interval":   {FormCheckInterval: -time.Second},
		"form check burst":      {FormCheckBurst: -1},
		"header check interval": {HeaderCheckInterval: -time.Second},
		"header check burst":    {HeaderCheckBurst: -1},
	}
	for name, limits := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := limits.authOptions()
			assert.Error(t, err, "a negative %s must be rejected", name)
		})
	}
}
