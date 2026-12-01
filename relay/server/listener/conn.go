package listener

import (
	"context"
	"net"
)

// Conn is the relay connection contract implemented by WS and QUIC transports.
type Conn interface {
	Read(ctx context.Context, b []byte) (n int, err error)
	Write(ctx context.Context, b []byte) (n int, err error)
	// WriteBatch writes each buffer as its own message and stops at the first error.
	WriteBatch(ctx context.Context, bufs [][]byte) (n int, err error)
	// BatchSize returns how many messages a single WriteBatch should carry at most.
	BatchSize() int
	RemoteAddr() net.Addr
	Close() error
	// Protocol returns the transport name.
	Protocol() string
	// MaxMessageSize returns the largest message a single Write carries.
	MaxMessageSize() int
}
