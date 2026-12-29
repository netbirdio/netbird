//go:build linux && !android

package loopback

import (
	"net"
	"net/netip"

	"golang.org/x/net/ipv4"

	"github.com/netbirdio/netbird/shared/relay/batch"
)

// readBatchSize is how many packets one read takes from the socket. That many full-size
// packets are three writes of the relay connection's 16 KiB write buffer.
const readBatchSize = 32

type relayGroup struct {
	writer batch.Writer
	pkts   []batch.Packet
}

type readBatch struct {
	msgs   []ipv4.Message
	groups []relayGroup

	lastDst  netip.Addr
	lastConn net.Conn
}

func newReadBatch(bufSize int) *readBatch {
	msgs := make([]ipv4.Message, readBatchSize)
	for i := range msgs {
		msgs[i].Buffers = [][]byte{make([]byte, bufSize)}
		msgs[i].OOB = ipv4.NewControlMessage(ipv4.FlagDst | ipv4.FlagInterface)
	}
	return &readBatch{msgs: msgs}
}

func (b *readBatch) add(writer batch.Writer, conn net.Conn, payload []byte) {
	group := b.group(writer)
	group.pkts = append(group.pkts, batch.Packet{Conn: conn, Payload: payload})
}

func (b *readBatch) group(writer batch.Writer) *relayGroup {
	for i := range b.groups {
		if b.groups[i].writer == writer {
			return &b.groups[i]
		}
	}

	// A slot left over from an earlier batch still owns its packet slice, so taking it back
	// avoids growing a new slice for every batch.
	if len(b.groups) < cap(b.groups) {
		b.groups = b.groups[:len(b.groups)+1]
	} else {
		b.groups = append(b.groups, relayGroup{})
	}
	group := &b.groups[len(b.groups)-1]
	group.writer = writer
	return group
}

func (b *readBatch) reset() {
	for i := range b.groups {
		clear(b.groups[i].pkts)
		b.groups[i].pkts = b.groups[i].pkts[:0]
		b.groups[i].writer = nil
	}
	b.groups = b.groups[:0]
	b.lastDst = netip.Addr{}
	b.lastConn = nil
}
