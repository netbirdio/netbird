package pqkem

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEnvFlags(t *testing.T) {
	cases := []struct {
		value string
		want  bool
	}{
		{"", false},
		{"on", true},
		{"ON", true},
		{"  on  ", true},
		{"off", false},
		{"Off", false},
		{"true", true},
		{"TRUE", true},
		{"1", true},
		{"t", true},
		{"false", false},
		{"0", false},
		{" 1 ", true},
	}

	flags := []struct {
		env string
		get func() bool
	}{
		{EnvEnabled, Enabled},
		{EnvStrict, Strict},
	}

	for _, f := range flags {
		for _, c := range cases {
			t.Run(f.env+"="+c.value, func(t *testing.T) {
				t.Setenv(f.env, c.value)
				assert.Equal(t, c.want, f.get(), "%s=%q", f.env, c.value)
			})
		}
	}
}

// An unparseable value never weakens strict mode: a mistyped attempt to turn strict on
// must not end up permissive.
func TestEnvFlagsUnparseable(t *testing.T) {
	for _, value := range []string{"yes", "garbage", "not-a-bool"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv(EnvEnabled, "")
			t.Setenv(EnvStrict, value)
			assert.True(t, Strict(), "%s=%q must select strict mode", EnvStrict, value)
		})
	}
}

// A mistyped enable leaves ML-KEM off on its own, but not when strict mode is set: the
// operator asked for ML-KEM, and dropping it would leave the tunnel classical.
func TestEnvEnabledUnparseable(t *testing.T) {
	cases := []struct {
		strict string
		want   bool
	}{
		{"", false},
		{"off", false},
		{"false", false},
		{"on", true},
		{"true", true},
		{"garbage", true},
	}
	for _, value := range []string{"yes", "garbage", "not-a-bool"} {
		for _, c := range cases {
			t.Run(value+"/strict="+c.strict, func(t *testing.T) {
				t.Setenv(EnvEnabled, value)
				t.Setenv(EnvStrict, c.strict)
				assert.Equal(t, c.want, Enabled(), "%s=%q with %s=%q", EnvEnabled, value, EnvStrict, c.strict)
			})
		}
	}
}

func TestEnvFlagsUnset(t *testing.T) {
	for _, env := range []string{EnvEnabled, EnvStrict} {
		t.Setenv(env, "")
		require.NoError(t, os.Unsetenv(env))
	}
	assert.False(t, Enabled(), "an unset %s must leave ML-KEM disabled", EnvEnabled)
	assert.False(t, Strict(), "an unset %s must leave strict mode off", EnvStrict)
}
