package profilemanager

import (
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal/pqkem"
	"github.com/netbirdio/netbird/client/mdm"
)

// MLKEMInEffect resolves the ML-KEM post-quantum settings key by key: an MDM policy
// wins over everything, then NB_ENABLE_PQ_MLKEM and NB_PQ_MLKEM_STRICT in the daemon
// environment win over the profile. Strict applies only while ML-KEM is enabled.
// A policy that forces Rosenpass on without managing ML-KEM keeps ML-KEM off.
func (config *Config) MLKEMInEffect() (enabled, strict bool) {
	enabled = config.boolInEffect(mdm.KeyMLKEMEnabled, config.MLKEMEnabled, pqkem.EnabledFromEnv)
	if enabled && config.policyForcesRosenpassOnly() {
		enabled = false
	}
	strict = config.boolInEffect(mdm.KeyMLKEMStrict, config.MLKEMStrict, pqkem.StrictFromEnv)
	return enabled, enabled && strict
}

// boolInEffect returns the stored value when the policy manages key, since the MDM
// value was applied to the config on load, otherwise the environment value when set.
func (config *Config) boolInEffect(key string, stored bool, fromEnv func() (bool, bool)) bool {
	if _, managed := config.Policy().GetBool(key); managed {
		return stored
	}
	if v, set := fromEnv(); set {
		return v
	}
	return stored
}

// policyForcesRosenpassOnly reports that the policy forces Rosenpass on and leaves
// ML-KEM unmanaged. The engine runs ML-KEM over Rosenpass when both are on.
func (config *Config) policyForcesRosenpassOnly() bool {
	policy := config.Policy()
	if _, managed := policy.GetBool(mdm.KeyMLKEMEnabled); managed {
		return false
	}
	on, managed := policy.GetBool(mdm.KeyRosenpassEnabled)
	return managed && on
}

func (config *Config) applyMLKEMInput(input ConfigInput) (updated bool) {
	if input.MLKEMEnabled != nil && *input.MLKEMEnabled != config.MLKEMEnabled {
		log.Infof("switching ML-KEM to %t", *input.MLKEMEnabled)
		config.MLKEMEnabled = *input.MLKEMEnabled
		updated = true
	}
	if input.MLKEMStrict != nil && *input.MLKEMStrict != config.MLKEMStrict {
		log.Infof("switching ML-KEM strict mode to %t", *input.MLKEMStrict)
		config.MLKEMStrict = *input.MLKEMStrict
		updated = true
	}
	return updated
}
