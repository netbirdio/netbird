package wgbackend

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"

	"github.com/netbirdio/wireguard-go/tun"
)

var (
	CreateTUN         = createTUN
	CreateTUNFromFile = tun.CreateTUNFromFile
)

// tunNameRE matches the names the OpenBSD tun driver accepts, bounded to units
// 0-255: wireguard-go derives the name back from the device minor modulo 256,
// so a larger or zero-padded unit would alias another interface. Checked before
// the name is passed to MAKEDEV(8), which runs it through shell expansion.
var tunNameRE = regexp.MustCompile(`^tun(0|[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-5])$`)

// createTUN creates the device node before opening it: OpenBSD ships nodes
// for tun0 through tun3 only, and the default interface sits at tun100.
func createTUN(name string, mtu int) (tun.Device, error) {
	if err := ensureDeviceNode(name); err != nil {
		return nil, err
	}
	return tun.CreateTUN(name, mtu)
}

func ensureDeviceNode(name string) error {
	if !tunNameRE.MatchString(name) {
		return fmt.Errorf("invalid tun device name %q", name)
	}

	if _, err := os.Stat("/dev/" + name); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat /dev/%s: %w", name, err)
	}

	// MAKEDEV creates nodes relative to its working directory.
	cmd := exec.Command("/dev/MAKEDEV", name)
	cmd.Dir = "/dev"
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("create /dev/%s with MAKEDEV: %s: %w", name, out, err)
	}
	return nil
}
