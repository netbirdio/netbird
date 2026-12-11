package stunutil

import (
	"net"
	"testing"

	"github.com/pion/stun/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// decodeWithValue returns a decoded binding response whose only attribute is an
// XOR-MAPPED-ADDRESS carrying value verbatim. Raw has no spare capacity, as for a
// message copied out of a read buffer.
func decodeWithValue(t *testing.T, value []byte) *stun.Message {
	t.Helper()

	built, err := stun.Build(
		stun.BindingSuccess,
		stun.RawAttribute{Type: stun.AttrXORMappedAddress, Value: value},
	)
	require.NoError(t, err)

	raw := make([]byte, len(built.Raw))
	copy(raw, built.Raw)
	msg := &stun.Message{Raw: raw}
	require.NoError(t, msg.Decode())
	return msg
}

func TestParseXORMappedAddressRejectsMalformed(t *testing.T) {
	tests := []struct {
		name  string
		value []byte
	}{
		{name: "empty", value: nil},
		{name: "header truncated", value: []byte{0x00, 0x01, 0x00}},
		{name: "unknown family", value: []byte{0x00, 0x03, 0x00, 0x00}},
		{name: "ipv4 truncated", value: []byte{0x00, 0x01, 0x00, 0x00, 0x01, 0x02, 0x03}},
		{name: "ipv6 truncated", value: append([]byte{0x00, 0x02, 0x00, 0x00}, make([]byte, 15)...)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := decodeWithValue(t, tt.value)

			require.NotPanics(t, func() {
				addr, err := ParseXORMappedAddress(msg)
				assert.Error(t, err)
				assert.Nil(t, addr)
			})
		})
	}
}

func TestParseXORMappedAddress(t *testing.T) {
	tests := []struct {
		name string
		ip   net.IP
	}{
		{name: "ipv4", ip: net.IPv4(203, 0, 113, 7)},
		{name: "ipv6", ip: net.ParseIP("2001:db8::7")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			built, err := stun.Build(stun.BindingSuccess, &stun.XORMappedAddress{IP: tt.ip, Port: 40000})
			require.NoError(t, err)

			msg := &stun.Message{Raw: append([]byte{}, built.Raw...)}
			require.NoError(t, msg.Decode())

			addr, err := ParseXORMappedAddress(msg)
			require.NoError(t, err)
			assert.True(t, tt.ip.Equal(addr.IP), "decoded address must match the encoded one")
			assert.Equal(t, 40000, addr.Port)
		})
	}
}

func TestParseXORMappedAddressMissingAttribute(t *testing.T) {
	built, err := stun.Build(stun.BindingSuccess)
	require.NoError(t, err)
	msg := &stun.Message{Raw: append([]byte{}, built.Raw...)}
	require.NoError(t, msg.Decode())

	addr, err := ParseXORMappedAddress(msg)
	assert.Error(t, err)
	assert.Nil(t, addr)
}
