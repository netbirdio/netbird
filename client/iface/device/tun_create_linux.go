//go:build linux && !android

package device

import "github.com/netbirdio/netbird/client/iface/wgbackend"

func createTUN(name string, mtu int) (wgbackend.TUN, error) {
	return wgbackend.CreateTUN(name, mtu)
}
