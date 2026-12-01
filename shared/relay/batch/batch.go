// Package batch defines how a caller hands packets for several relayed peers to the relay
// connection those peers share.
package batch

import "net"

// Writer writes packets through one relay connection.
type Writer interface {
	// WritePackets sends the packets whose Conn uses this writer and skips the rest.
	WritePackets(pkts []Packet) error
}

// Conn is a relayed peer connection that knows the writer of its relay connection.
type Conn interface {
	net.Conn
	// BatchWriter returns the same writer for every Conn on one relay connection.
	BatchWriter() Writer
}

// Packet is a payload addressed to one relayed peer.
type Packet struct {
	Conn    net.Conn
	Payload []byte
}

// WriterOf returns the batch writer of conn, or nil when conn has none.
func WriterOf(conn net.Conn) Writer {
	batchConn, ok := conn.(Conn)
	if !ok {
		return nil
	}
	return batchConn.BatchWriter()
}
