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
	// CloseGracefully lets the peer read the messages already written before it
	// closes. A transport that cannot wait for that closes at once.
	CloseGracefully(ctx context.Context) error
	// Protocol returns the transport name.
	Protocol() string
	// MaxMessageSize returns the largest message to send after the handshake.
	// The auth message is bounded by messages.MaxHandshakeSize.
	MaxMessageSize() int
}
