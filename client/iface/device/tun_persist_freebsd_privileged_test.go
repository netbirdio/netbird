//go:build freebsd && privileged

package device

import (
	"net"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func registerTunCleanup(t *testing.T, dev interface{ Close() error }) func() error {
	t.Helper()
	closed := false
	closeOnce := func() error {
		if closed {
			return nil
		}
		closed = true
		return dev.Close()
	}
	t.Cleanup(func() {
		_ = closeOnce()
	})
	return closeOnce
}

func TestPersistentTun_FreeBSDKernelLifecycle(t *testing.T) {
	t.Setenv(EnvPersistInterface, "true")

	t.Run("reuses pre-created tun and preserves ifindex and groups across close", func(t *testing.T) {
		const (
			ifName    = "nbpersist0"
			groupName = "nbtestgrp"
			mtu       = 1380
		)

		_ = exec.Command("ifconfig", ifName, "destroy").Run()
		out, err := exec.Command("ifconfig", "tun", "create", "name", ifName).CombinedOutput()
		require.NoError(t, err, "pre-creating persistent tun failed: %s", string(out))
		t.Cleanup(func() {
			_ = exec.Command("ifconfig", ifName, "destroy").Run()
		})

		out, err = exec.Command("ifconfig", ifName, "group", groupName).CombinedOutput()
		require.NoError(t, err, "attaching custom group failed: %s", string(out))

		beforeIface, err := net.InterfaceByName(ifName)
		require.NoError(t, err)

		tunDev, err := createTUN(ifName, mtu)
		require.NoError(t, err)
		closeTunDev := registerTunCleanup(t, tunDev)

		gotMTU, err := tunDev.MTU()
		require.NoError(t, err)
		assert.Equal(t, mtu, gotMTU, "MTU must be applied to reused interface")

		dupDev, err := createTUN(ifName, mtu)
		if dupDev != nil {
			_ = dupDev.Close()
		}
		assert.Error(t, err, "opening an already-held persistent tun must fail")

		require.NoError(t, closeTunDev(), "closing persistent tun must succeed")

		afterIface, err := net.InterfaceByName(ifName)
		require.NoError(t, err, "persistent tun must survive Close")
		assert.Equal(t, beforeIface.Index, afterIface.Index, "ifindex must be preserved across Close")

		ifcfgOut, err := exec.Command("ifconfig", ifName).CombinedOutput()
		require.NoError(t, err)
		assert.Contains(t, string(ifcfgOut), groupName, "custom interface group must survive Close")

		tunDev2, err := createTUN(ifName, mtu)
		require.NoError(t, err, "re-attaching to persistent tun after Close must succeed")
		closeTunDev2 := registerTunCleanup(t, tunDev2)
		require.NoError(t, closeTunDev2())
	})

	t.Run("creates persistent tun when absent and keeps it after close", func(t *testing.T) {
		const ifName = "nbpersist1"

		_ = exec.Command("ifconfig", ifName, "destroy").Run()
		t.Cleanup(func() {
			_ = exec.Command("ifconfig", ifName, "destroy").Run()
		})

		tunDev, err := createTUN(ifName, 1280)
		require.NoError(t, err)
		closeTunDev := registerTunCleanup(t, tunDev)

		createdIface, err := net.InterfaceByName(ifName)
		require.NoError(t, err)
		require.NoError(t, closeTunDev())

		persistedIface, err := net.InterfaceByName(ifName)
		require.NoError(t, err, "auto-created persistent tun must survive Close")
		assert.Equal(t, createdIface.Index, persistedIface.Index, "ifindex must persist after Close")

		ifcfgOut, err := exec.Command("ifconfig", ifName).CombinedOutput()
		require.NoError(t, err)
		assert.True(t, strings.Contains(string(ifcfgOut), "groups:") && strings.Contains(string(ifcfgOut), "tun"),
			"persisted interface should remain a tun device")
	})

	t.Run("rejects existing tap interface without bringing it down", func(t *testing.T) {
		const ifName = "nbpersisttap0"

		_ = exec.Command("ifconfig", ifName, "destroy").Run()
		out, err := exec.Command("ifconfig", "tap", "create", "name", ifName, "up").CombinedOutput()
		require.NoError(t, err, "creating tap interface failed: %s", string(out))
		t.Cleanup(func() {
			_ = exec.Command("ifconfig", ifName, "destroy").Run()
		})

		beforeIface, err := net.InterfaceByName(ifName)
		require.NoError(t, err)
		require.NotZero(t, beforeIface.Flags&net.FlagUp, "tap interface must start UP")

		tapDev, err := createTUN(ifName, 1280)
		if tapDev != nil {
			_ = tapDev.Close()
		}
		assert.Error(t, err, "reusing a tap interface as a persistent tun must fail")

		afterIface, err := net.InterfaceByName(ifName)
		require.NoError(t, err, "tap interface must still exist after rejected open")
		assert.NotZero(t, afterIface.Flags&net.FlagUp, "rejected tap interface must remain UP")
	})
}
