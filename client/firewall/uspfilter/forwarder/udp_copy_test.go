package forwarder

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lastDatagramConn returns one datagram together with io.EOF, which the io.Reader contract permits.
type lastDatagramConn struct {
	net.Conn
	datagram []byte
	read     bool
}

func (c *lastDatagramConn) Read(b []byte) (int, error) {
	if c.read {
		return 0, io.EOF
	}
	c.read = true
	return copy(b, c.datagram), io.EOF
}

func (c *lastDatagramConn) SetDeadline(time.Time) error { return nil }

type recordingConn struct {
	net.Conn
	written bytes.Buffer
}

func (c *recordingConn) Write(b []byte) (int, error) { return c.written.Write(b) }

func TestUDPCopyForwardsDatagramReturnedWithError(t *testing.T) {
	src := &lastDatagramConn{datagram: []byte("last")}
	dst := &recordingConn{}
	pool := &sync.Pool{New: func() any { b := make([]byte, 1500); return &b }}

	n, err := (&udpPacketConn{}).copy(context.Background(), dst, src, pool, "test")
	require.ErrorIs(t, err, io.EOF)
	assert.Equal(t, int64(4), n, "the datagram returned with the error must be counted")
	assert.Equal(t, "last", dst.written.String(), "the datagram returned with the error must be forwarded")
}
