package bind

import (
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/relay/batch"
)

type plainRelayConn struct {
	net.Conn
	writes [][]byte
}

func (c *plainRelayConn) Write(b []byte) (int, error) {
	c.writes = append(c.writes, slices.Clone(b))
	return len(b), nil
}

type batchRelayConn struct {
	plainRelayConn
	writer batch.Writer
}

func (c *batchRelayConn) BatchWriter() batch.Writer {
	return c.writer
}

type recordingBatchWriter struct {
	batches [][]batch.Packet
}

func (w *recordingBatchWriter) WritePackets(pkts []batch.Packet) error {
	copied := make([]batch.Packet, 0, len(pkts))
	for _, pkt := range pkts {
		copied = append(copied, batch.Packet{Conn: pkt.Conn, Payload: slices.Clone(pkt.Payload)})
	}
	w.batches = append(w.batches, copied)
	return nil
}

func TestICEBind_SendToRelayedPeer(t *testing.T) {
	bufs := [][]byte{[]byte("one"), []byte("two"), []byte("three")}

	t.Run("several packets go out as one batch", func(t *testing.T) {
		writer := &recordingBatchWriter{}
		conn := &batchRelayConn{writer: writer}
		sendToRelayedPeer(t, conn, bufs)

		require.Len(t, writer.batches, 1, "the packets must be handed over in one call")
		payloads := make([][]byte, 0, len(bufs))
		for _, pkt := range writer.batches[0] {
			assert.Same(t, conn, pkt.Conn, "every packet must name the peer connection")
			payloads = append(payloads, pkt.Payload)
		}
		assert.Equal(t, bufs, payloads, "the batch must keep the packets and their order")
		assert.Empty(t, conn.writes, "a batched send must not also write packet by packet")
	})

	t.Run("a single packet is written directly", func(t *testing.T) {
		writer := &recordingBatchWriter{}
		conn := &batchRelayConn{writer: writer}
		sendToRelayedPeer(t, conn, bufs[:1])

		assert.Equal(t, bufs[:1], conn.writes, "a lone packet must take the plain write")
		assert.Empty(t, writer.batches, "a lone packet must not open a batch")
	})

	t.Run("a connection without a batch writer gets every packet", func(t *testing.T) {
		conn := &batchRelayConn{}
		sendToRelayedPeer(t, conn, bufs)

		assert.Equal(t, bufs, conn.writes, "every packet must be written in order")
	})

	t.Run("a plain connection gets every packet", func(t *testing.T) {
		conn := &plainRelayConn{}
		sendToRelayedPeer(t, conn, bufs)

		assert.Equal(t, bufs, conn.writes, "every packet must be written in order")
	})
}

func sendToRelayedPeer(t *testing.T, conn net.Conn, bufs [][]byte) {
	t.Helper()
	iceBind := setupICEBind(t)
	fakeIP := netip.MustParseAddr("127.1.0.5")
	iceBind.SetEndpoint(fakeIP, conn)

	ep, err := iceBind.ParseEndpoint(netip.AddrPortFrom(fakeIP, 51820).String())
	require.NoError(t, err)
	require.NoError(t, iceBind.Send(bufs, ep))
}
