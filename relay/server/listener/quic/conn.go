package quic

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	log "github.com/sirupsen/logrus"

	nbRelay "github.com/netbirdio/netbird/shared/relay"
	"github.com/netbirdio/netbird/shared/relay/messages"
	"github.com/netbirdio/netbird/shared/relay/rawpath"
)

const writeTimeout = 10 * time.Second

var errRawNotReady = errors.New("raw path is not ready")

type Conn struct {
	session  *quic.Conn
	mux      *rawMux
	closed   bool
	closedMu sync.Mutex

	raw          atomic.Pointer[rawBinding]
	datagrams    chan []byte
	datagramsErr error

	writeMu    sync.Mutex
	writeTimer *time.Timer
}

func NewConn(session *quic.Conn, mux *rawMux) *Conn {
	c := &Conn{
		session: session,
		mux:     mux,
	}
	c.writeTimer = time.AfterFunc(writeTimeout, c.closeOnWriteTimeout)
	c.writeTimer.Stop()
	return c
}

func (c *Conn) Read(ctx context.Context, b []byte) (n int, err error) {
	if binding := c.raw.Load(); binding != nil {
		return c.readWithRaw(ctx, binding, b)
	}

	dgram, err := c.session.ReceiveDatagram(ctx)
	if err != nil {
		return 0, c.remoteCloseErrHandling(err)
	}
	// Copy data to b, ensuring we don’t exceed the size of b
	n = copy(b, dgram)
	return n, nil
}

func (c *Conn) Write(ctx context.Context, b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	timeout := writeTimeout
	if deadline, ok := ctx.Deadline(); ok {
		timeout = min(timeout, time.Until(deadline))
	}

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

func (c *Conn) RemoteAddr() net.Addr {
	return c.session.RemoteAddr()
}

// Protocol returns the transport name for this connection.
func (c *Conn) Protocol() string {
	return "quic"
}

// MaxMessageSize returns the largest message a single Write carries.
func (c *Conn) MaxMessageSize() int {
	return nbRelay.QUICMaxDatagramSize
}

func (c *Conn) Close() error {
	c.closedMu.Lock()
	if c.closed {
		c.closedMu.Unlock()
		return nil
	}
	c.closed = true
	c.closedMu.Unlock()

	if binding := c.raw.Load(); binding != nil {
		c.mux.Unregister(binding)
	}

	sessionErr := c.session.CloseWithError(0, "normal closure")
	return sessionErr
}

func (c *Conn) EnableRaw() error {
	key, err := rawpath.ExportKey(c.session.ConnectionState().TLS)
	if err != nil {
		return err
	}

	c.closedMu.Lock()
	defer c.closedMu.Unlock()

	if c.closed {
		return net.ErrClosed
	}
	if c.raw.Load() != nil {
		return nil
	}

	binding := newRawBinding(key)
	c.datagrams = make(chan []byte)
	c.raw.Store(binding)
	c.mux.Register(binding)
	go c.pumpDatagrams()
	return nil
}

func (c *Conn) RawKey() (rawpath.Key, bool) {
	binding := c.raw.Load()
	if binding == nil {
		return rawpath.Key{}, false
	}
	return binding.key, true
}

func (c *Conn) RawReady() bool {
	binding := c.raw.Load()
	if binding == nil {
		return false
	}
	_, ok := binding.Target()
	return ok
}

func (c *Conn) WriteRaw(b []byte) (int, error) {
	binding := c.raw.Load()
	if binding == nil {
		return 0, errRawNotReady
	}
	addr, ok := binding.Target()
	if !ok {
		return 0, errRawNotReady
	}
	return c.mux.WriteTo(b, addr)
}

func (c *Conn) readWithRaw(ctx context.Context, binding *rawBinding, b []byte) (int, error) {
	for {
		select {
		case <-ctx.Done():
			return 0, c.remoteCloseErrHandling(ctx.Err())
		case dgram, ok := <-c.datagrams:
			if !ok {
				return 0, c.remoteCloseErrHandling(c.datagramsErr)
			}
			if c.consumeProbeAck(binding, dgram) {
				continue
			}
			return copy(b, dgram), nil
		case bufPtr := <-binding.packets:
			n := copy(b, *bufPtr)
			rawBufPool.Put(bufPtr)
			return n, nil
		}
	}
}

func (c *Conn) consumeProbeAck(binding *rawBinding, dgram []byte) bool {
	msgType, err := messages.DetermineClientMessageType(dgram)
	if err != nil || msgType != messages.MsgTypeRawProbeAck {
		return false
	}

	nonce, err := messages.UnmarshalRawProbeAck(dgram)
	if err != nil {
		log.Debugf("failed to unmarshal raw probe ack: %s", err)
		return true
	}
	c.mux.Confirm(binding, nonce)
	return true
}

func (c *Conn) pumpDatagrams() {
	done := c.session.Context().Done()
	for {
		dgram, err := c.session.ReceiveDatagram(context.Background())
		if err != nil {
			c.datagramsErr = err
			close(c.datagrams)
			return
		}

		select {
		case c.datagrams <- dgram:
		case <-done:
		}
	}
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
