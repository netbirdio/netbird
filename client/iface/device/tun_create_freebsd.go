//go:build freebsd

package device

import "github.com/netbirdio/netbird/client/iface/wgbackend"

func createTUN(name string, mtu int) (wgbackend.TUN, error) {
	if PersistInterfaceEnabled() {
		return wgbackend.CreatePersistentTUN(name, mtu)
	}
	return wgbackend.CreateTUN(name, mtu)
}
