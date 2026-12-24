package quic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	log "github.com/sirupsen/logrus"

	nbRelay "github.com/netbirdio/netbird/shared/relay"
	"github.com/netbirdio/netbird/shared/relay/ctrlstream"
	"github.com/netbirdio/netbird/shared/relay/messages"
	quictls "github.com/netbirdio/netbird/shared/relay/tls"
)

const writeTimeout = 10 * time.Second

type Conn struct {
	session  *quic.Conn
	closed   bool
	closedMu sync.Mutex

	writeMu    sync.Mutex
	writeTimer *time.Timer

	// ctrl is nil when the client did not negotiate the control stream.
	ctrl *ctrlstream.Stream
}

func NewConn(session *quic.Conn) *Conn {
	c := &Conn{
		session: session,
	}
	c.writeTimer = time.AfterFunc(writeTimeout, c.closeOnWriteTimeout)
	c.writeTimer.Stop()

	if session.ConnectionState().TLS.NegotiatedProtocol == quictls.NBalpnCtrl {
		c.ctrl = ctrlstream.Accept(session, nbRelay.QUICMaxStreamMsgSize, messages.MsgTypeAuth)
		go c.ctrl.Run()
	}
	return c
}

func (c *Conn) Read(ctx context.Context, b []byte) (int, error) {
	if c.ctrl == nil {
		return c.readDatagram(ctx, b)
	}

	n, err := c.ctrl.Read(ctx, b)
	if err != nil {
		return 0, c.remoteCloseErrHandling(err)
	}
	return n, nil
}

// Write sends transport and health check messages as datagrams. With a control
// stream every other message goes on the stream.
func (c *Conn) Write(ctx context.Context, b []byte) (int, error) {
	if c.ctrl == nil {
		return c.writeDatagram(ctx, b)
	}

	if messages.IsDatagramMsg(b) {
		return c.writeDatagram(ctx, b)
	}

	n, err := c.ctrl.Write(b, writeTimeoutFor(ctx))
	if err != nil {
		return 0, c.remoteCloseErrHandling(err)
	}
	return n, nil
}

func (c *Conn) readDatagram(ctx context.Context, b []byte) (n int, err error) {
	dgram, err := c.session.ReceiveDatagram(ctx)
	if err != nil {
		return 0, c.remoteCloseErrHandling(err)
	}
	// Copy data to b, ensuring we don’t exceed the size of b
	n = copy(b, dgram)
	return n, nil
}

func (c *Conn) writeDatagram(ctx context.Context, b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	timeout := writeTimeoutFor(ctx)
	c.writeTimer.Reset(timeout)
	err := c.session.SendDatagram(b)
	timedOut := !c.writeTimer.Stop()
	if err == nil {
		return len(b), nil
	}
	if timedOut {
		return 0, fmt.Errorf("write timed out after %s: %w", timeout, os.ErrDeadlineExceeded)
	}
	return 0, c.remoteCloseErrHandling(err)
}

// WriteBatch sends every payload as its own datagram.
func (c *Conn) WriteBatch(ctx context.Context, bufs [][]byte) (int, error) {
	total := 0
	for _, b := range bufs {
		n, err := c.Write(ctx, b)
		if err != nil {
			return 0, err
		}
		total += n
	}
	return total, nil
}

func (c *Conn) RemoteAddr() net.Addr {
	return c.session.RemoteAddr()
}

// Protocol returns the transport name for this connection.
func (c *Conn) Protocol() string {
	return "quic"
}

// MaxMessageSize returns the largest message a datagram carries. A message on
// the control stream can be up to QUICMaxStreamMsgSize.
func (c *Conn) MaxMessageSize() int {
	return nbRelay.QUICMaxDatagramSize
}

// BatchSize returns how many messages a single WriteBatch should carry at most.
func (c *Conn) BatchSize() int {
	return 1
}

func (c *Conn) Close() error {
	c.closedMu.Lock()
	if c.closed {
		c.closedMu.Unlock()
		return nil
	}
	c.closed = true
	c.closedMu.Unlock()

	sessionErr := c.session.CloseWithError(0, "normal closure")
	if c.ctrl != nil {
		<-c.ctrl.Done()
	}
	return sessionErr
}

// CloseGracefully closes the connection after the client had the chance to read
// the messages written to the control stream. Without a control stream it closes
// at once.
func (c *Conn) CloseGracefully(ctx context.Context) error {
	if c.ctrl != nil {
		c.ctrl.Finish(ctx)
	}
	return c.Close()
}

func (c *Conn) isClosed() bool {
	c.closedMu.Lock()
	defer c.closedMu.Unlock()
	return c.closed
}

func (c *Conn) remoteCloseErrHandling(err error) error {
	if c.isClosed() {
		return net.ErrClosed
	}

	// The client closed the control stream.
	if errors.Is(err, io.EOF) {
		return net.ErrClosed
	}

	// Check if the connection was closed remotely
	var appErr *quic.ApplicationError
	if errors.As(err, &appErr) && appErr.ErrorCode == 0x0 {
		return net.ErrClosed
	}

	return err
}

func (c *Conn) closeOnWriteTimeout() {
	if err := c.session.CloseWithError(0, "write timeout"); err != nil {
		log.Debugf("failed to close quic connection after a write timeout: %v", err)
	}
}

func writeTimeoutFor(ctx context.Context) time.Duration {
	if deadline, ok := ctx.Deadline(); ok {
		return min(writeTimeout, time.Until(deadline))
	}
	return writeTimeout
}
