//go:build windows

package device

import (
	"errors"
	"fmt"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/windows/registry"
)

const tcpipInterfacesPath = `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces`

// disableDNSRegistration stops the DNS client and Netlogon from registering the
// addresses of the interface with the given GUID. It must run before the first
// address is assigned: Netlogon registers within about half a second of an
// address appearing, and a record registered in that window outlives the
// registry values written after it.
func disableDNSRegistration(guid string) error {
	// CreateKey opens the key when it exists, and the interface key is removed on
	// teardown, so it is usually absent here.
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, tcpipInterfacesPath+`\`+guid, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open interface key: %w", err)
	}
	defer func() {
		if err := k.Close(); err != nil {
			log.Debugf("close interface key: %v", err)
		}
	}()

	values := []struct {
		name  string
		value uint32
	}{
		{"DisableDynamicUpdate", 1},
		{"RegistrationEnabled", 0},
		{"MaxNumberOfAddressesToRegister", 0},
	}
	for _, v := range values {
		if err := k.SetDWordValue(v.name, v.value); err != nil {
			return fmt.Errorf("set %s: %w", v.name, err)
		}
	}
	return nil
}

// removeDNSRegistrationKey deletes the interface key written by
// disableDNSRegistration. Windows removes the key of an adapter it created on
// its own, but not one that already holds values written by the caller.
func removeDNSRegistrationKey(guid string) error {
	err := registry.DeleteKey(registry.LOCAL_MACHINE, tcpipInterfacesPath+`\`+guid)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return fmt.Errorf("delete interface key: %w", err)
	}
	return nil
}
