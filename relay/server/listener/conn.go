package listener

import (
	"context"
	"net"
)

// Conn is the relay connection contract implemented by WS and QUIC transports.
type Conn interface {
	Read(ctx context.Context, b []byte) (n int, err error)
	Write(ctx context.Context, b []byte) (n int, err error)
	RemoteAddr() net.Addr
	Close() error
	// Protocol returns the transport name.
	Protocol() string
	// MaxMessageSize returns the largest message a single Write carries.
	MaxMessageSize() int
}

// GracefulCloser is implemented by a Conn that can let the peer read the messages
// already written before it closes.
type GracefulCloser interface {
	CloseGracefully(ctx context.Context) error
}
