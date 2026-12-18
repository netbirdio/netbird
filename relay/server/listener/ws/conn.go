package ws

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/netbirdio/websocket"
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/shared/relay/messages"
)

const (
	writeTimeout = 10 * time.Second

	// batchSize is 32 because the HTTP server hands over a 4 KiB write buffer that flushes
	// itself when full, and about 32 small messages fit one flush. A larger batch saves no
	// syscalls, it only holds the write lock and the write timeout for longer.
	batchSize = 32
)

type Conn struct {
	*websocket.Conn
	rAddr *net.TCPAddr

	closed   bool
	closedMu sync.Mutex

	writeMu    sync.Mutex
	writeTimer *time.Timer
}

func NewConn(wsConn *websocket.Conn, rAddr *net.TCPAddr) *Conn {
	c := &Conn{
		Conn:  wsConn,
		rAddr: rAddr,
	}
	c.writeTimer = time.AfterFunc(writeTimeout, c.closeOnWriteTimeout)
	c.writeTimer.Stop()
	return c
}

func (c *Conn) Read(ctx context.Context, b []byte) (n int, err error) {
	t, r, err := c.Reader(ctx)
	if err != nil {
		return 0, c.ioErrHandling(err)
	}

	if t != websocket.MessageBinary {
		log.Errorf("unexpected message type: %d", t)
		return 0, fmt.Errorf("unexpected message type")
	}

	n, err = r.Read(b)
	if err != nil {
		return 0, c.ioErrHandling(err)
	}
	return n, err
}

// Write writes a binary message with the given payload.
// It does not block until fill the internal buffer.
// If the buffer filled up, wait until the buffer is drained or timeout.
func (c *Conn) Write(ctx context.Context, b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.writeTimer.Reset(writeTimeout)
	err := c.Conn.Write(ctx, websocket.MessageBinary, b)
	if !c.writeTimer.Stop() && err != nil {
		err = fmt.Errorf("write timed out after %s: %w", writeTimeout, os.ErrDeadlineExceeded)
	}
	return len(b), err
}

// WriteBatch writes every payload as its own binary message and flushes them together.
func (c *Conn) WriteBatch(ctx context.Context, bufs [][]byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.writeTimer.Reset(writeTimeout)
	n, err := c.writeBatch(ctx, bufs)
	if !c.writeTimer.Stop() && err != nil {
		err = fmt.Errorf("write timed out after %s: %w", writeTimeout, os.ErrDeadlineExceeded)
	}
	return n, err
}

func (c *Conn) RemoteAddr() net.Addr {
	return c.rAddr
}

// Protocol returns the transport name for this connection.
func (c *Conn) Protocol() string {
	return "ws"
}

// MaxMessageSize returns the largest message a single Write carries.
func (c *Conn) MaxMessageSize() int {
	return messages.MaxMessageSize
}

// BatchSize returns how many messages a single WriteBatch should carry at most.
func (c *Conn) BatchSize() int {
	return batchSize
}

func (c *Conn) Close() error {
	c.closedMu.Lock()
	c.closed = true
	c.closedMu.Unlock()
	return c.CloseNow()
}

// CloseGracefully closes the connection at once, as Close does.
func (c *Conn) CloseGracefully(context.Context) error {
	return c.Close()
}

func (c *Conn) writeBatch(ctx context.Context, bufs [][]byte) (int, error) {
	bw, err := c.BulkWriter(ctx)
	if err != nil {
		return 0, err
	}
	closed := false
	defer func() {
		if closed {
			return
		}
		if closeErr := bw.Close(); closeErr != nil {
			log.Debugf("failed to close the bulk writer after a write error: %v", closeErr)
		}
	}()

	n := 0
	for _, b := range bufs {
		if err := bw.Write(websocket.MessageBinary, b); err != nil {
			return 0, err
		}
		n += len(b)
	}

	closed = true
	if err := bw.Close(); err != nil {
		return 0, err
	}
	return n, nil
}

func (c *Conn) isClosed() bool {
	c.closedMu.Lock()
	defer c.closedMu.Unlock()
	return c.closed
}

func (c *Conn) ioErrHandling(err error) error {
	if c.isClosed() {
		return net.ErrClosed
	}

	var wErr *websocket.CloseError
	if !errors.As(err, &wErr) {
		return err
	}
	if wErr.Code == websocket.StatusNormalClosure {
		return net.ErrClosed
	}
	return err
}

func (c *Conn) closeOnWriteTimeout() {
	if err := c.Close(); err != nil {
		log.Debugf("failed to close websocket after a write timeout: %v", err)
	}
}
