package profilemanager

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegistrationIsPersisted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	_, err := UpdateOrCreateConfig(ConfigInput{ConfigPath: path})
	require.NoError(t, err)

	sso := RegistrationSSO
	_, err = UpdateConfig(ConfigInput{ConfigPath: path, Registration: &sso})
	require.NoError(t, err)

	read, err := GetExistingConfig(path)
	require.NoError(t, err)
	assert.Equal(t, RegistrationSSO, read.Registration, "registration survives a round trip through the file")

	// A later registration with another credential replaces the record.
	key := RegistrationSetupKey
	_, err = UpdateConfig(ConfigInput{ConfigPath: path, Registration: &key})
	require.NoError(t, err)
	read, err = GetExistingConfig(path)
	require.NoError(t, err)
	assert.Equal(t, RegistrationSetupKey, read.Registration, "re-registration overwrites the recorded kind")
}

func TestNewKeyClearsRegistration(t *testing.T) {
	config := &Config{Registration: RegistrationSSO}
	generated, err := config.EnsureIdentity()
	require.NoError(t, err)
	require.True(t, generated, "an empty key is generated")
	assert.Equal(t, RegistrationUnknown, config.Registration, "a new key is an unregistered peer")

	config.Registration = RegistrationSSO
	_, err = config.EnsureIdentity()
	require.NoError(t, err)
	assert.Equal(t, RegistrationSSO, config.Registration, "an existing key keeps its registration")
}
