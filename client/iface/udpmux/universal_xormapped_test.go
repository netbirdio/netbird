package udpmux

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/pion/stun/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// bindingResponse builds a STUN binding success response whose only attribute is an
// XOR-MAPPED-ADDRESS carrying value verbatim, padded to the 4-byte attribute boundary.
func bindingResponse(value []byte) []byte {
	padded := (len(value) + 3) &^ 3
	pkt := make([]byte, 20+4+padded)
	binary.BigEndian.PutUint16(pkt[0:2], 0x0101)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(4+padded))
	binary.BigEndian.PutUint32(pkt[4:8], 0x2112A442)
	copy(pkt[8:20], "transaction!")
	binary.BigEndian.PutUint16(pkt[20:22], uint16(stun.AttrXORMappedAddress))
	binary.BigEndian.PutUint16(pkt[22:24], uint16(len(value)))
	copy(pkt[24:], value)
	return pkt
}

// decodeLikeReader decodes a packet the way ReadFromConn does: Raw is a fresh copy, so
// its capacity equals its length and the library cannot read past the packet.
func decodeLikeReader(t *testing.T, pkt []byte) *stun.Message {
	t.Helper()
	raw := make([]byte, len(pkt))
	copy(raw, pkt)
	msg := &stun.Message{Raw: raw}
	require.NoError(t, msg.Decode())
	return msg
}

func xorMappedIPv4Value(ip net.IP, port int) []byte {
	value := make([]byte, 8)
	binary.BigEndian.PutUint16(value[0:2], 0x0001)
	binary.BigEndian.PutUint16(value[2:4], uint16(port)^0x2112)
	copy(value[4:], ip.To4())
	for i := 0; i < 4; i++ {
		value[4+i] ^= []byte{0x21, 0x12, 0xA4, 0x42}[i]
	}
	return value
}

// A STUN response from the server we asked carries an attacker-controlled attribute
// value. A truncated XOR-MAPPED-ADDRESS must be rejected without panicking and without
// recording a mapping.
func TestHandleSTUNMessageRejectsTruncatedXORMappedAddress(t *testing.T) {
	tests := []struct {
		name  string
		value []byte
	}{
		{name: "empty", value: nil},
		{name: "one byte", value: []byte{0x00}},
		{name: "family only", value: []byte{0x00, 0x01}},
		{name: "unknown family", value: []byte{0x00, 0x03, 0x00, 0x00}},
		{name: "family and port, no address", value: []byte{0x00, 0x01, 0x00, 0x00}},
		{name: "ipv4 truncated", value: []byte{0x00, 0x01, 0x00, 0x00, 0x01, 0x02, 0x03}},
		{name: "ipv6 truncated", value: append([]byte{0x00, 0x02, 0x00, 0x00}, make([]byte, 15)...)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })

			m := NewUniversalUDPMuxDefault(UniversalUDPMuxParams{UDPConn: conn})
			server := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 3478}
			pending := &xorMapped{waitAddrReceived: make(chan struct{}), expiresAt: time.Now().Add(time.Minute)}
			m.xorMappedMap[server.String()] = pending

			msg := decodeLikeReader(t, bindingResponse(tt.value))

			require.NotPanics(t, func() {
				assert.NoError(t, m.HandleSTUNMessage(msg, server))
			})
			assert.True(t, pending.pending(), "a malformed response must not complete the pending lookup")
		})
	}
}

// The reader goroutine runs for the life of the daemon, so a malformed response must
// not stop it from handling the next valid one.
func TestReadFromConnSurvivesTruncatedXORMappedAddress(t *testing.T) {
	stunServer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = stunServer.Close() })
	agentConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = agentConn.Close() })

	m := NewUniversalUDPMuxDefault(UniversalUDPMuxParams{UDPConn: agentConn, MTU: 1280})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go m.ReadFromConn(ctx)

	type result struct {
		addr *stun.XORMappedAddress
		err  error
	}
	done := make(chan result, 1)
	go func() {
		addr, err := m.GetXORMappedAddr(stunServer.LocalAddr(), 3*time.Second)
		done <- result{addr, err}
	}()

	require.NoError(t, stunServer.SetReadDeadline(time.Now().Add(2*time.Second)))
	request := make([]byte, 1500)
	_, from, err := stunServer.ReadFromUDP(request)
	require.NoError(t, err, "the mux must send a binding request to the STUN server")

	_, err = stunServer.WriteToUDP(bindingResponse(nil), from)
	require.NoError(t, err)
	_, err = stunServer.WriteToUDP(bindingResponse(xorMappedIPv4Value(net.IPv4(203, 0, 113, 7), 40000)), from)
	require.NoError(t, err)

	select {
	case res := <-done:
		require.NoError(t, res.err)
		assert.Equal(t, "203.0.113.7", res.addr.IP.String())
		assert.Equal(t, 40000, res.addr.Port)
	case <-time.After(5 * time.Second):
		t.Fatal("the mux stopped handling STUN responses after a malformed one")
	}
}
