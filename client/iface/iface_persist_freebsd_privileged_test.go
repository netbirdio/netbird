//go:build freebsd && privileged

package iface

import (
	"net"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/iface/device"
	nbnetstack "github.com/netbirdio/netbird/client/iface/netstack"
	"github.com/netbirdio/netbird/client/iface/wgaddr"
	"github.com/netbirdio/netbird/client/internal/stdnet"
)

func TestWGIface_DisablingPersistencePreservesExistingTun(t *testing.T) {
	const ifName = "nbpersist2"

	t.Setenv(nbnetstack.EnvUseNetstackMode, "")
	_ = exec.Command("ifconfig", ifName, "destroy").Run()
	t.Cleanup(func() {
		_ = exec.Command("ifconfig", ifName, "destroy").Run()
	})

	privKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)

	newOpts := func() WGIFaceOpts {
		return WGIFaceOpts{
			IFaceName:    ifName,
			Address:      wgaddr.MustParseWGAddress("100.64.99.1/30"),
			WGPort:       33199,
			WGPrivKey:    privKey.String(),
			MTU:          DefaultMTU,
			TransportNet: stdnet.NewNet(t.Context(), []string{"wt", "utun", "tun0", ifName}, nil),
		}
	}

	t.Setenv(device.EnvPersistInterface, "true")
	persistentIface, err := NewWGIFace(newOpts())
	require.NoError(t, err)
	require.True(t, persistentIface.tunOwnedByOS, "persistent FreeBSD interface must be marked OS-owned")
	require.NoError(t, persistentIface.Create())
	require.NoError(t, persistentIface.Close())

	beforeIface, err := net.InterfaceByName(ifName)
	require.NoError(t, err, "persistent interface must remain after Close")

	t.Setenv(device.EnvPersistInterface, "false")
	ephemeralIface, err := NewWGIFace(newOpts())
	require.NoError(t, err)
	require.False(t, ephemeralIface.tunOwnedByOS, "non-persistent interface must not be marked OS-owned")
	require.Error(t, ephemeralIface.Create(), "non-persistent Create must fail when interface already exists")

	start := time.Now()
	err = ephemeralIface.Close()
	elapsed := time.Since(start)

	assert.NoError(t, err, "Close after failed Create must not fail")
	assert.Less(t, elapsed, time.Second, "Close after failed Create must not wait for interface removal")

	afterIface, err := net.InterfaceByName(ifName)
	require.NoError(t, err, "Close after failed Create must not destroy pre-existing interface")
	assert.Equal(t, beforeIface.Index, afterIface.Index, "pre-existing interface index must remain unchanged")
}
