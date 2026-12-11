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
	netErr "github.com/netbirdio/netbird/shared/relay/client/dialer/net"
	"github.com/netbirdio/netbird/shared/relay/ctrlstream"
	"github.com/netbirdio/netbird/shared/relay/messages"
	quictls "github.com/netbirdio/netbird/shared/relay/tls"
)

const (
	Network = "quic"

	writeTimeout = 10 * time.Second
)

type Addr struct {
	addr string
}

func (a Addr) Network() string {
	return Network
}

func (a Addr) String() string {
	return a.addr
}

type Conn struct {
	session *quic.Conn
	ctx     context.Context

	writeMu      sync.Mutex
	writeTimeout time.Duration
	writeTimer   *time.Timer

	// ctrl is nil when the server did not negotiate the control stream.
	ctrl *ctrlstream.Stream
}

func NewConn(session *quic.Conn) net.Conn {
	c := &Conn{
		session:      session,
		ctx:          context.Background(),
		writeTimeout: writeTimeout,
	}
	c.writeTimer = time.AfterFunc(writeTimeout, c.closeOnWriteTimeout)
	c.writeTimer.Stop()

	if session.ConnectionState().TLS.NegotiatedProtocol == quictls.NBalpnCtrl {
		c.openCtrlStream()
	}
	return c
}

// openCtrlStream opens the stream for the control messages. The server sees it
// once the first message is written. A connection that cannot open the stream
// is closed, so every Read and Write on it fails.
func (c *Conn) openCtrlStream() {
	ctrl, err := ctrlstream.Open(c.session, nbRelay.QUICMaxStreamMsgSize, messages.MsgTypeAuthResponse)
	if err != nil {
		log.Warnf("failed to open the control stream to the relay: %v", err)
		if closeErr := c.session.CloseWithError(0, "no control stream"); closeErr != nil {
			log.Debugf("failed to close relay quic connection without a control stream: %v", closeErr)
		}
		return
	}

	c.ctrl = ctrl
	go c.ctrl.Run()
}

func (c *Conn) Read(b []byte) (int, error) {
	if c.ctrl == nil {
		return c.readDatagram(b)
	}

	n, err := c.ctrl.Read(c.ctx, b)
	if err != nil {
		return 0, c.remoteCloseErrHandling(err)
	}
	return n, nil
}

// Write sends transport and health check messages as datagrams. With a control
// stream every other message goes on the stream.
func (c *Conn) Write(b []byte) (int, error) {
	if c.ctrl == nil || messages.IsDatagramMsg(b) {
		return c.writeDatagram(b)
	}

	n, err := c.ctrl.Write(b, c.writeTimeout)
	if err != nil {
		return 0, c.remoteCloseErrHandling(err)
	}
	return n, nil
}

func (c *Conn) readDatagram(b []byte) (n int, err error) {
	dgram, err := c.session.ReceiveDatagram(c.ctx)
	if err != nil {
		return 0, c.remoteCloseErrHandling(err)
	}

	n = copy(b, dgram)
	return n, nil
}

func (c *Conn) writeDatagram(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.writeTimer.Reset(c.writeTimeout)
	err := c.session.SendDatagram(b)
	timedOut := !c.writeTimer.Stop()
	if err == nil {
		return len(b), nil
	}
	if timedOut {
		return 0, fmt.Errorf("write timed out after %s: %w", c.writeTimeout, os.ErrDeadlineExceeded)
	}
	return 0, c.writeErrHandling(err, len(b))
}

// Protocol returns the transport name for this connection.
func (c *Conn) Protocol() string {
	return Network
}

// MaxMessageSize returns the largest message a datagram carries. A message on
// the control stream can be up to QUICMaxStreamMsgSize.
func (c *Conn) MaxMessageSize() int {
	return nbRelay.QUICMaxDatagramSize
}

func (c *Conn) RemoteAddr() net.Addr {
	return c.session.RemoteAddr()
}

func (c *Conn) LocalAddr() net.Addr {
	if c.session != nil {
		return c.session.LocalAddr()
	}
	return Addr{addr: "unknown"}
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	return fmt.Errorf("SetReadDeadline is not implemented")
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	return fmt.Errorf("SetWriteDeadline is not implemented")
}

func (c *Conn) SetDeadline(t time.Time) error {
	return nil
}

func (c *Conn) Close() error {
	err := c.session.CloseWithError(0, "normal closure")
	if c.ctrl != nil {
		<-c.ctrl.Done()
	}
	return err
}

// CloseGracefully closes the connection after the server had the chance to read
// the messages written to the control stream. Without a control stream it closes
// at once.
func (c *Conn) CloseGracefully(ctx context.Context) error {
	if c.ctrl != nil {
		c.ctrl.Finish(ctx)
	}
	return c.Close()
}

func (c *Conn) remoteCloseErrHandling(err error) error {
	// The server closed the control stream.
	if errors.Is(err, io.EOF) {
		return netErr.ErrClosedByServer
	}

	var appErr *quic.ApplicationError
	if errors.As(err, &appErr) && appErr.ErrorCode == 0x0 && appErr.Remote {
		return netErr.ErrClosedByServer
	}
	return err
}

// writeErrHandling normalizes SendDatagram errors. A datagram that exceeds the
// path's QUIC packet budget is mapped to ErrDatagramTooLarge (annotated with the
// datagram size and path budget) so the relay client can fall back to a
// non-datagram transport.
func (c *Conn) writeErrHandling(err error, size int) error {
	var tooLarge *quic.DatagramTooLargeError
	if errors.As(err, &tooLarge) {
		return fmt.Errorf("%w: %d byte datagram over path budget %d", netErr.ErrDatagramTooLarge, size, tooLarge.MaxDatagramPayloadSize)
	}
	return c.remoteCloseErrHandling(err)
}

func (c *Conn) closeOnWriteTimeout() {
	if err := c.session.CloseWithError(0, "write timeout"); err != nil {
		log.Debugf("failed to close relay quic connection after a write timeout: %v", err)
	}
}
