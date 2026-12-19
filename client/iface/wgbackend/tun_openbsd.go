package wgbackend

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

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
	created, err := ensureDeviceNode(name)
	if err != nil {
		return nil, err
	}

	device, err := tun.CreateTUN(name, mtu)
	// A busy device means another process opened the node in the meantime
	// and now owns it, so it stays.
	if err != nil && created && !errors.Is(err, unix.EBUSY) {
		if rmErr := os.Remove("/dev/" + name); rmErr != nil {
			log.Warnf("failed to remove device node /dev/%s after failed tun create: %v", name, rmErr)
		}
	}
	return device, err
}

// ensureDeviceNode reports whether it created the node, so a failed open can
// remove it again instead of leaving an orphan behind.
func ensureDeviceNode(name string) (bool, error) {
	if !tunNameRE.MatchString(name) {
		return false, fmt.Errorf("invalid tun device name %q", name)
	}

	if _, err := os.Stat("/dev/" + name); err == nil {
		return false, nil
	} else if !os.IsNotExist(err) {
		return false, fmt.Errorf("stat /dev/%s: %w", name, err)
	}

	// MAKEDEV creates nodes relative to its working directory.
	cmd := exec.Command("/dev/MAKEDEV", name)
	cmd.Dir = "/dev"
	if out, err := cmd.CombinedOutput(); err != nil {
		return false, fmt.Errorf("create /dev/%s with MAKEDEV: %s: %w", name, out, err)
	}
	return true, nil
}
