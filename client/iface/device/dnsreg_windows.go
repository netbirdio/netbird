//go:build windows

package device

import (
	"errors"
	"fmt"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/windows/registry"
)

const tcpipInterfacesPath = `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces`

// dnsRegistrationValues are the per-interface settings that make the DNS client
// and Netlogon skip an interface when they register addresses.
var dnsRegistrationValues = []struct {
	name  string
	value uint32
}{
	{"DisableDynamicUpdate", 1},
	{"RegistrationEnabled", 0},
	{"MaxNumberOfAddressesToRegister", 0},
}

// DisableDNSRegistration stops the DNS client and Netlogon from registering the
// addresses of the interface with the given GUID, creating the interface key when
// it does not exist. It has to run before the first address is assigned:
// Netlogon registers within about half a second of an address appearing, and a
// record registered in that window outlives the values written after it.
func DisableDNSRegistration(guid string) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, tcpipInterfacesPath+`\`+guid, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open interface key: %w", err)
	}
	defer func() {
		if err := k.Close(); err != nil {
			log.Debugf("close interface key: %v", err)
		}
	}()

	for _, v := range dnsRegistrationValues {
		if err := k.SetDWordValue(v.name, v.value); err != nil {
			return fmt.Errorf("set %s: %w", v.name, err)
		}
	}
	return nil
}

// removeDNSRegistrationKey deletes the interface key of the adapter with the given
// GUID. Windows removes the key itself when it removes an adapter it configured,
// but not one that this package created before the adapter had a key of its own.
func removeDNSRegistrationKey(guid string) error {
	err := registry.DeleteKey(registry.LOCAL_MACHINE, tcpipInterfacesPath+`\`+guid)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return fmt.Errorf("delete interface key: %w", err)
	}
	return nil
}
