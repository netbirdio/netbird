//go:build !linux && !ios && !android && !js

package iface

import (
	"net/netip"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/iface/device"
	nbnetstack "github.com/netbirdio/netbird/client/iface/netstack"
	"github.com/netbirdio/netbird/client/iface/wgaddr"
)

func TestNewWGIFace_PersistentTUNOwnership(t *testing.T) {
	addr := wgaddr.Address{
		IP:      netip.MustParseAddr("100.64.0.1"),
		Network: netip.MustParsePrefix("100.64.0.0/16"),
	}
	opts := WGIFaceOpts{
		IFaceName: "wt0",
		Address:   addr,
		WGPort:    DefaultWgPort,
		MTU:       DefaultMTU,
	}

	t.Run("default does not mark interface as OS-owned", func(t *testing.T) {
		t.Setenv(device.EnvPersistInterface, "")
		t.Setenv(nbnetstack.EnvUseNetstackMode, "")

		wgIface, err := NewWGIFace(opts)
		require.NoError(t, err)
		assert.False(t, wgIface.tunOwnedByOS, "tunOwnedByOS must default to false")
	})

	t.Run("enabled marks interface as OS-owned only on FreeBSD", func(t *testing.T) {
		t.Setenv(device.EnvPersistInterface, "true")
		t.Setenv(nbnetstack.EnvUseNetstackMode, "")

		wgIface, err := NewWGIFace(opts)
		require.NoError(t, err)
		assert.Equal(t, runtime.GOOS == "freebsd", wgIface.tunOwnedByOS, "tunOwnedByOS must only be set on FreeBSD")
	})

	t.Run("netstack mode ignores persistent TUN setting", func(t *testing.T) {
		t.Setenv(device.EnvPersistInterface, "true")
		t.Setenv(nbnetstack.EnvUseNetstackMode, "true")

		wgIface, err := NewWGIFace(opts)
		require.NoError(t, err)
		assert.False(t, wgIface.tunOwnedByOS, "netstack mode must not mark interface as OS-owned")
	})
}
