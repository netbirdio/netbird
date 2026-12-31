//go:build linux && !android

package udp

import (
	"net"

	"golang.org/x/net/ipv4"

	"github.com/netbirdio/netbird/shared/relay/batch"
)

// readBatchSize is smaller than in the loopback proxy because every relayed peer has its own
// proxy here, so the read buffers of a batch are held once per peer.
const readBatchSize = 16

type readBatch struct {
	conn       net.Conn
	packetConn *ipv4.PacketConn
	msgs       []ipv4.Message
	bufs       [][]byte
	pkts       []batch.Packet
}

func newReadBatch(conn net.Conn, bufSize int) *readBatch {
	b := &readBatch{
		conn: conn,
		bufs: make([][]byte, 0, readBatchSize),
		pkts: make([]batch.Packet, 0, readBatchSize),
	}

	size := 1
	if udpConn, ok := conn.(*net.UDPConn); ok {
		b.packetConn = ipv4.NewPacketConn(udpConn)
		size = readBatchSize
	}
	b.msgs = make([]ipv4.Message, size)
	for i := range b.msgs {
		b.msgs[i].Buffers = [][]byte{make([]byte, bufSize)}
	}
	return b
}

func (b *readBatch) read() ([][]byte, error) {
	b.bufs = b.bufs[:0]
	if b.packetConn == nil {
		buf := b.msgs[0].Buffers[0]
		n, err := b.conn.Read(buf)
		if err != nil {
			return nil, err
		}
		b.bufs = append(b.bufs, buf[:n])
		return b.bufs, nil
	}

	n, err := b.packetConn.ReadBatch(b.msgs, 0)
	if err != nil {
		return nil, err
	}
	for i := range n {
		b.bufs = append(b.bufs, b.msgs[i].Buffers[0][:b.msgs[i].N])
	}
	return b.bufs, nil
}

func (b *readBatch) packets(conn net.Conn, bufs [][]byte) []batch.Packet {
	b.pkts = b.pkts[:0]
	for _, buf := range bufs {
		b.pkts = append(b.pkts, batch.Packet{Conn: conn, Payload: buf})
	}
	return b.pkts
}
