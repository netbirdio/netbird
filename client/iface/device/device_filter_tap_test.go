package device

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	mocks "github.com/netbirdio/netbird/client/iface/mocks"
)

// TestFilteredDevice_InboundTap checks that the tap runs before the filter, that a
// consumed packet reaches neither the filter nor the host, and that the other packets
// still go through the filter.
func TestFilteredDevice_InboundTap(t *testing.T) {
	ctrl := gomock.NewController(t)

	consumed := []byte{0x45, 1}
	passed := []byte{0x45, 2}

	tun := mocks.NewMockDevice(ctrl)
	tun.EXPECT().Write([][]byte{passed}, 0).Return(1, nil)

	filter := mocks.NewMockPacketFilter(ctrl)
	filter.EXPECT().FilterInbound(passed, len(passed)).Return(false)

	wrapped := newDeviceFilter(tun)
	wrapped.filter = filter

	var seen [][]byte
	wrapped.SetInboundTap(func(packet []byte) bool {
		seen = append(seen, packet)
		return packet[1] == 1
	})

	n, err := wrapped.Write([][]byte{consumed, passed}, 0)
	require.NoError(t, err)
	assert.Equal(t, 2, n, "a consumed packet counts as written")
	assert.Equal(t, [][]byte{consumed, passed}, seen, "the tap must see every inbound packet")

	wrapped.SetInboundTap(nil)
	tun.EXPECT().Write([][]byte{consumed}, 0).Return(1, nil)
	filter.EXPECT().FilterInbound(consumed, len(consumed)).Return(false)
	_, err = wrapped.Write([][]byte{consumed}, 0)
	require.NoError(t, err)
	assert.Len(t, seen, 2, "a removed tap must not be called")
}
