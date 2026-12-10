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
		get func() (bool, bool)
	}{
		{EnvEnabled, EnabledFromEnv},
		{EnvStrict, StrictFromEnv},
	}

	for _, f := range flags {
		for _, c := range cases {
			t.Run(f.env+"="+c.value, func(t *testing.T) {
				t.Setenv(f.env, c.value)
				got, set := f.get()
				assert.True(t, set, "%s=%q is a valid value and must decide the setting", f.env, c.value)
				assert.Equal(t, c.want, got, "%s=%q", f.env, c.value)
			})
		}
		t.Run(f.env+"=empty", func(t *testing.T) {
			t.Setenv(f.env, "")
			_, set := f.get()
			assert.False(t, set, "an empty %s must leave the decision to the profile", f.env)
		})
	}
}

// An unparseable value never weakens strict mode: a mistyped attempt to turn strict on
// must not end up permissive.
func TestEnvFlagsUnparseable(t *testing.T) {
	for _, value := range []string{"yes", "garbage", "not-a-bool"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv(EnvEnabled, "")
			t.Setenv(EnvStrict, value)
			strict, set := StrictFromEnv()
			assert.True(t, set, "%s=%q must decide the setting", EnvStrict, value)
			assert.True(t, strict, "%s=%q must select strict mode", EnvStrict, value)
		})
	}
}

// A mistyped enable leaves the decision to the profile, but not when strict mode is set:
// the operator asked for ML-KEM, and dropping it would leave the tunnel classical.
func TestEnvEnabledUnparseable(t *testing.T) {
	cases := []struct {
		strict  string
		want    bool
		wantSet bool
	}{
		{"", false, false},
		{"off", false, false},
		{"false", false, false},
		{"on", true, true},
		{"true", true, true},
		{"garbage", true, true},
	}
	for _, value := range []string{"yes", "garbage", "not-a-bool"} {
		for _, c := range cases {
			t.Run(value+"/strict="+c.strict, func(t *testing.T) {
				t.Setenv(EnvEnabled, value)
				t.Setenv(EnvStrict, c.strict)
				enabled, set := EnabledFromEnv()
				assert.Equal(t, c.wantSet, set, "%s=%q with %s=%q: whether the env decides", EnvEnabled, value, EnvStrict, c.strict)
				assert.Equal(t, c.want, enabled, "%s=%q with %s=%q", EnvEnabled, value, EnvStrict, c.strict)
			})
		}
	}
}

func TestEnvFlagsUnset(t *testing.T) {
	for _, env := range []string{EnvEnabled, EnvStrict} {
		t.Setenv(env, "")
		require.NoError(t, os.Unsetenv(env))
	}
	enabled, set := EnabledFromEnv()
	assert.False(t, enabled || set, "an unset %s must leave the decision to the profile", EnvEnabled)
	strict, set := StrictFromEnv()
	assert.False(t, strict || set, "an unset %s must leave the decision to the profile", EnvStrict)
}
