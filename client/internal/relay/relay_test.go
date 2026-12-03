package relay

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/pion/stun/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serveBindingResponse answers the first binding request on conn with a success response
// carrying the given XOR-MAPPED-ADDRESS attribute value verbatim.
func serveBindingResponse(t *testing.T, conn *net.UDPConn, value []byte) {
	t.Helper()

	go func() {
		buf := make([]byte, 1500)
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}

		req := &stun.Message{Raw: append([]byte{}, buf[:n]...)}
		if err := req.Decode(); err != nil {
			return
		}

		resp, err := stun.Build(
			stun.NewTransactionIDSetter(req.TransactionID),
			stun.BindingSuccess,
			stun.RawAttribute{Type: stun.AttrXORMappedAddress, Value: value},
		)
		if err != nil {
			return
		}
		_, _ = conn.WriteToUDP(resp.Raw, from)
	}()
}

// A STUN server can send an XOR-MAPPED-ADDRESS shorter than its address family requires.
// The probe must not report an address decoded from a truncated attribute.
func TestProbeSTUNRejectsTruncatedXORMappedAddress(t *testing.T) {
	tests := []struct {
		name  string
		value []byte
	}{
		{name: "empty", value: nil},
		{name: "ipv4 truncated", value: []byte{0x00, 0x01, 0x00, 0x00, 0x01, 0x02, 0x03}},
		{name: "ipv6 truncated", value: append([]byte{0x00, 0x02, 0x00, 0x00}, make([]byte, 15)...)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			require.NoError(t, err)
			t.Cleanup(func() { _ = server.Close() })
			serveBindingResponse(t, server, tt.value)

			uri, err := stun.ParseURI(fmt.Sprintf("stun:127.0.0.1:%d", server.LocalAddr().(*net.UDPAddr).Port))
			require.NoError(t, err)

			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			t.Cleanup(cancel)

			var addr string
			require.NotPanics(t, func() {
				addr, err = NewStunTurnProbe(time.Minute).probeSTUN(ctx, uri)
			})
			assert.Error(t, err, "a truncated XOR-MAPPED-ADDRESS must not produce a probe result")
			assert.Empty(t, addr, "no address may be reported from a truncated attribute")
		})
	}
}

func TestProbeSTUNReportsMappedAddress(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Close() })

	value, err := xorMappedValue(net.IPv4(203, 0, 113, 7), 40000)
	require.NoError(t, err)
	serveBindingResponse(t, server, value)

	uri, err := stun.ParseURI(fmt.Sprintf("stun:127.0.0.1:%d", server.LocalAddr().(*net.UDPAddr).Port))
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)

	addr, err := NewStunTurnProbe(time.Minute).probeSTUN(ctx, uri)
	require.NoError(t, err)
	assert.Equal(t, "203.0.113.7:40000", addr)
}

// xorMappedValue returns the attribute value a STUN server would send for the given
// address. The transaction ID only matters for IPv6, so IPv4 is enough here.
func xorMappedValue(ip net.IP, port int) ([]byte, error) {
	msg, err := stun.Build(stun.BindingSuccess, &stun.XORMappedAddress{IP: ip, Port: port})
	if err != nil {
		return nil, err
	}
	return msg.Get(stun.AttrXORMappedAddress)
}
