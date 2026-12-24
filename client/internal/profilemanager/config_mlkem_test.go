package profilemanager

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/pqkem"
	"github.com/netbirdio/netbird/client/mdm"
)

// setMLKEMEnv sets the ML-KEM environment variables for the test, leaving a variable
// unset when its value is nil.
func setMLKEMEnv(t *testing.T, enabled, strict *string) {
	t.Helper()
	for env, v := range map[string]*string{pqkem.EnvEnabled: enabled, pqkem.EnvStrict: strict} {
		t.Setenv(env, "")
		if v == nil {
			require.NoError(t, os.Unsetenv(env))
			continue
		}
		t.Setenv(env, *v)
	}
}

func strPtr(s string) *string { return &s }

// NB_ENABLE_PQ_MLKEM and NB_PQ_MLKEM_STRICT win over the profile when set, as
// environment variables do for every other option; unset, the profile decides.
func TestMLKEMPrecedence(t *testing.T) {
	for _, tc := range []struct {
		name       string
		envEnabled *string
		envStrict  *string
		profile    Config
		wantOn     bool
		wantStrict bool
	}{
		{name: "unset env and profile leave ML-KEM off"},
		{name: "profile enables", profile: Config{MLKEMEnabled: true}, wantOn: true},
		{name: "profile enables strict", profile: Config{MLKEMEnabled: true, MLKEMStrict: true}, wantOn: true, wantStrict: true},
		{name: "env enables over profile off", envEnabled: strPtr("on"), wantOn: true},
		{name: "env disables over profile on", envEnabled: strPtr("off"), profile: Config{MLKEMEnabled: true, MLKEMStrict: true}},
		{name: "env strict over profile permissive", envStrict: strPtr("true"), profile: Config{MLKEMEnabled: true}, wantOn: true, wantStrict: true},
		{name: "env permissive over profile strict", envStrict: strPtr("false"), profile: Config{MLKEMEnabled: true, MLKEMStrict: true}, wantOn: true},
		{name: "strict without enable stays off", profile: Config{MLKEMStrict: true}},
		{name: "env strict without enable stays off", envStrict: strPtr("on")},
		{name: "unparseable env enable falls back to the profile", envEnabled: strPtr("maybe"), profile: Config{MLKEMEnabled: true}, wantOn: true},
		{name: "unparseable env enable with env strict enables", envEnabled: strPtr("maybe"), envStrict: strPtr("on"), wantOn: true, wantStrict: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setMLKEMEnv(t, tc.envEnabled, tc.envStrict)
			cfg := tc.profile
			on, strict := cfg.MLKEMInEffect()
			assert.Equal(t, tc.wantOn, on, "effective ML-KEM enabled")
			assert.Equal(t, tc.wantStrict, strict, "effective ML-KEM strict")
		})
	}
}

// An MDM policy wins over the environment, in both directions and per key.
func TestMLKEMMDMWinsOverEnv(t *testing.T) {
	t.Run("policy off beats env on", func(t *testing.T) {
		setMLKEMEnv(t, strPtr("on"), strPtr("on"))
		cfg := (&Config{}).WithMDMPolicy(mdm.NewPolicy(map[string]any{mdm.KeyMLKEMEnabled: false}))
		on, strict := cfg.MLKEMInEffect()
		assert.False(t, on, "the policy disables ML-KEM")
		assert.False(t, strict, "strict does not apply while ML-KEM is off")
	})
	t.Run("policy strict beats env permissive", func(t *testing.T) {
		setMLKEMEnv(t, strPtr("on"), strPtr("off"))
		cfg := (&Config{}).WithMDMPolicy(mdm.NewPolicy(map[string]any{mdm.KeyMLKEMStrict: true}))
		on, strict := cfg.MLKEMInEffect()
		assert.True(t, on, "the unmanaged enable key follows the environment")
		assert.True(t, strict, "the policy enforces strict mode")
	})
}

// A policy that forces Rosenpass on and leaves ML-KEM unmanaged turns ML-KEM off, since
// the two cannot run together and the UI shows ML-KEM locked off in that case. A policy
// that also manages ML-KEM keeps its own ML-KEM value.
func TestMLKEMOffWhenPolicyForcesRosenpass(t *testing.T) {
	for _, tc := range []struct {
		name    string
		env     *string
		profile Config
		policy  map[string]any
		wantOn  bool
	}{
		{name: "profile on, Rosenpass forced on", profile: Config{MLKEMEnabled: true, MLKEMStrict: true}, policy: map[string]any{mdm.KeyRosenpassEnabled: true}},
		{name: "env on, Rosenpass forced on", env: strPtr("on"), policy: map[string]any{mdm.KeyRosenpassEnabled: true}},
		{name: "profile on, Rosenpass forced off", profile: Config{MLKEMEnabled: true}, policy: map[string]any{mdm.KeyRosenpassEnabled: false}, wantOn: true},
		{name: "both forced on, ML-KEM managed", profile: Config{MLKEMEnabled: true}, policy: map[string]any{mdm.KeyRosenpassEnabled: true, mdm.KeyMLKEMEnabled: true}, wantOn: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setMLKEMEnv(t, tc.env, nil)
			cfg := (&tc.profile).WithMDMPolicy(mdm.NewPolicy(tc.policy))
			on, strict := cfg.MLKEMInEffect()
			assert.Equal(t, tc.wantOn, on, "effective ML-KEM enabled")
			if !tc.wantOn {
				assert.False(t, strict, "strict does not apply while ML-KEM is off")
			}
		})
	}
}

func TestApply_MLKEMInputPersists(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "config.json")
	configWithMDM(t, ConfigInput{ConfigPath: tmp, MLKEMEnabled: boolPtr(true), MLKEMStrict: boolPtr(true)}, mdm.NewPolicy(nil))
	cfg := configWithMDM(t, ConfigInput{ConfigPath: tmp}, mdm.NewPolicy(nil))

	assert.True(t, cfg.MLKEMEnabled, "the enable flag is persisted")
	assert.True(t, cfg.MLKEMStrict, "the strict flag is persisted")
}

func TestApply_MDMMLKEMOverridesOnDiskValue(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "config.json")
	configWithMDM(t, ConfigInput{ConfigPath: tmp, MLKEMEnabled: boolPtr(false)}, mdm.NewPolicy(nil))
	cfg := configWithMDM(t, ConfigInput{ConfigPath: tmp}, mdm.NewPolicy(map[string]any{mdm.KeyMLKEMEnabled: true}))

	assert.True(t, cfg.MLKEMEnabled, "the policy value applies")
}

func TestMDMConflicts_MLKEM(t *testing.T) {
	policy := mdm.NewPolicy(map[string]any{mdm.KeyMLKEMEnabled: true, mdm.KeyMLKEMStrict: false})

	assert.Nil(t, MDMConflicts(ConfigInput{}, policy), "an unset value does not conflict")
	assert.Nil(t, MDMConflicts(ConfigInput{MLKEMEnabled: boolPtr(true), MLKEMStrict: boolPtr(false)}, policy),
		"values matching the policy do not conflict")
	assert.ElementsMatch(t, []string{mdm.KeyMLKEMEnabled, mdm.KeyMLKEMStrict},
		MDMConflicts(ConfigInput{MLKEMEnabled: boolPtr(false), MLKEMStrict: boolPtr(true)}, policy),
		"differing values conflict")
}
