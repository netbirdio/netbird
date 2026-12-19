//go:build windows && privileged

package device

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// skipIfAccessDenied skips the test when HKLM is not writable, which is the case
// for a process that is not elevated.
func skipIfAccessDenied(t *testing.T, err error) {
	t.Helper()
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Skip("writing HKLM needs an elevated process")
	}
}

func TestDisableDNSRegistration(t *testing.T) {
	const guid = "{5d1f6a52-7e0b-4c64-9a53-0e2a1c7b9d11}"
	keyPath := tcpipInterfacesPath + `\` + guid
	t.Cleanup(func() {
		if err := registry.DeleteKey(registry.LOCAL_MACHINE, keyPath); err != nil && !errors.Is(err, registry.ErrNotExist) {
			t.Logf("delete test key: %v", err)
		}
	})

	// The interface key does not exist yet, as is the case before the first
	// address is assigned to a freshly created adapter.
	err := DisableDNSRegistration(guid)
	skipIfAccessDenied(t, err)
	require.NoError(t, err, "key must be created and written")

	k, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.QUERY_VALUE)
	require.NoError(t, err)
	defer k.Close()

	want := map[string]uint64{
		"DisableDynamicUpdate":           1,
		"RegistrationEnabled":            0,
		"MaxNumberOfAddressesToRegister": 0,
	}
	for name, expected := range want {
		got, _, err := k.GetIntegerValue(name)
		require.NoError(t, err, "value %s must be present", name)
		assert.Equal(t, expected, got, "value %s", name)
	}
}

func TestDisableDNSRegistrationOverwritesExistingValues(t *testing.T) {
	const guid = "{5d1f6a52-7e0b-4c64-9a53-0e2a1c7b9d12}"
	keyPath := tcpipInterfacesPath + `\` + guid
	t.Cleanup(func() {
		if err := registry.DeleteKey(registry.LOCAL_MACHINE, keyPath); err != nil && !errors.Is(err, registry.ErrNotExist) {
			t.Logf("delete test key: %v", err)
		}
	})

	pre, _, err := registry.CreateKey(registry.LOCAL_MACHINE, keyPath, registry.SET_VALUE)
	skipIfAccessDenied(t, err)
	require.NoError(t, err)
	require.NoError(t, pre.SetDWordValue("DisableDynamicUpdate", 0))
	require.NoError(t, pre.SetDWordValue("RegistrationEnabled", 1))
	require.NoError(t, pre.Close())

	require.NoError(t, DisableDNSRegistration(guid))

	k, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.QUERY_VALUE)
	require.NoError(t, err)
	defer k.Close()

	got, _, err := k.GetIntegerValue("DisableDynamicUpdate")
	require.NoError(t, err)
	assert.Equal(t, uint64(1), got, "a value an admin or Windows set earlier must be replaced")
	got, _, err = k.GetIntegerValue("RegistrationEnabled")
	require.NoError(t, err)
	assert.Equal(t, uint64(0), got)
}

func TestRemoveDNSRegistrationKey(t *testing.T) {
	const guid = "{5d1f6a52-7e0b-4c64-9a53-0e2a1c7b9d13}"
	keyPath := tcpipInterfacesPath + `\` + guid

	err := DisableDNSRegistration(guid)
	skipIfAccessDenied(t, err)
	require.NoError(t, err)

	require.NoError(t, removeDNSRegistrationKey(guid))
	_, err = registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.QUERY_VALUE)
	assert.ErrorIs(t, err, registry.ErrNotExist, "the interface key must be gone after removal")

	assert.NoError(t, removeDNSRegistrationKey(guid), "removing an absent key is not an error")
}
