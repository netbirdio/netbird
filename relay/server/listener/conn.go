package listener

import (
	"context"
	"net"

	"github.com/netbirdio/netbird/shared/relay/rawpath"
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

type RawConn interface {
	EnableRaw() error
	RawKey() (rawpath.Key, bool)
	RawReady() bool
	WriteRaw(b []byte) (int, error)
}
