package client

import (
	"errors"
	"net"

	"github.com/netbirdio/netbird/shared/relay/batch"
	netErr "github.com/netbirdio/netbird/shared/relay/client/dialer/net"
	"github.com/netbirdio/netbird/shared/relay/messages"
)

// WritePackets sends the packets of this session's peers through the relay connection as one batch.
func (s *session) WritePackets(pkts []batch.Packet) error {
	bufPtrs := make([]*[]byte, 0, len(pkts))
	msgs := make([][]byte, 0, len(pkts))
	defer func() {
		for _, bufPtr := range bufPtrs {
			s.client.bufPool.Put(bufPtr)
		}
	}()

	s.mu.Lock()
	for _, pkt := range pkts {
		conn, ok := pkt.Conn.(*Conn)
		if !ok || !s.ownsLocked(conn) {
			continue
		}
		bufPtr := s.client.bufPool.Get().(*[]byte)
		bufPtrs = append(bufPtrs, bufPtr)
		msgs = append(msgs, messages.AppendTransportMsg((*bufPtr)[:0], s.encoder.Version(), conn.dstID, pkt.Payload))
	}
	s.mu.Unlock()

	if len(msgs) == 0 {
		return net.ErrClosed
	}
	err := s.conn.WriteBatch(msgs)
	if errors.Is(err, netErr.ErrDatagramTooLarge) {
		s.onDatagramTooLarge(err)
	}
	return err
}

func (s *session) ownsLocked(conn *Conn) bool {
	container, ok := s.conns[conn.dstID]
	return ok && container.conn == conn
}
