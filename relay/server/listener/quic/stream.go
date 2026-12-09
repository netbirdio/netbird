package quic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/netbirdio/netbird/shared/relay/messages"
	"github.com/quic-go/quic-go"
	log "github.com/sirupsen/logrus"

	nbRelay "github.com/netbirdio/netbird/shared/relay"
)

// gracefulCloseTimeout bounds the wait for the client to close its side of the stream.
const gracefulCloseTimeout = time.Second

var (
	errStreamNotOpen           = errors.New("control stream is not open")
	errDatagramReadInterrupted = errors.New("datagram read interrupted")
	errDatagramMsgOnStream     = errors.New("message type must be sent as a datagram")
	errUnexpectedFirstMsg      = errors.New("unexpected first message type")
)

// ctrlStream is the reliable stream that carries the control messages of a
// connection. It reads the datagrams of the connection as well, so that a stream
// message can interrupt a datagram read.
type ctrlStream struct {
	session    *quic.Conn
	maxMsgSize int
	// firstMsgType is the type the first stream message must have.
	firstMsgType messages.MsgType

	// stream is set by run once the client has opened it.
	stream atomic.Pointer[quic.Stream]
	// msgs hands the stream messages from run to read. It is closed when the
	// stream ends. err is set before that.
	msgs chan []byte
	err  error
	// done is closed when run has returned.
	done chan struct{}
	// started is set once read has returned the first stream message.
	started atomic.Bool

	// cancelDatagramRead holds the context.CancelFunc of the datagram read in
	// progress. read sets it for every datagram read.
	cancelDatagramRead atomic.Value

	writeMu    sync.Mutex
	writeTimer *time.Timer
}

func newCtrlStream(session *quic.Conn, maxMsgSize int, firstMsgType messages.MsgType) *ctrlStream {
	s := &ctrlStream{
		session:      session,
		maxMsgSize:   maxMsgSize,
		firstMsgType: firstMsgType,
		msgs:         make(chan []byte, 1),
		done:         make(chan struct{}),
	}
	s.writeTimer = time.AfterFunc(writeTimeout, func() { s.closeSession("write timeout") })
	s.writeTimer.Stop()
	return s
}

// run hands the messages of the stream to read until the stream ends. The
// connection does not outlive the stream.
func (s *ctrlStream) run() {
	defer close(s.done)

	s.err = streamEndErr(s.pump())
	close(s.msgs)
	s.interruptDatagramRead()
	s.closeSession("control stream closed")
}

// pump moves the messages of the stream to msgs until the stream or the
// connection ends.
func (s *ctrlStream) pump() error {
	ctx := s.session.Context()

	stream, err := s.session.AcceptStream(ctx)
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		return err
	}
	s.stream.Store(stream)

	first := true
	for {
		msg, err := readStreamMsg(stream, s.maxMsgSize)
		if err != nil {
			return err
		}
		if first && !s.isFirstMsgType(msg) {
			return errUnexpectedFirstMsg
		}
		first = false

		select {
		case s.msgs <- msg:
			s.interruptDatagramRead()
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}

func (s *ctrlStream) isFirstMsgType(msg []byte) bool {
	msgType, err := messages.ReadMsgType(msg)
	return err == nil && msgType == s.firstMsgType
}

// readStreamMsg reads a message of a stream with a 2-byte
// prefix header. Blocking.
func readStreamMsg(stream *quic.Stream, maxSize int) ([]byte, error) {
	buf := make([]byte, nbRelay.StreamMsgHeaderSize)
	if _, err := io.ReadFull(stream, buf); err != nil {
		return nil, err
	}

	length, err := nbRelay.UnmarshalStreamMsgHeader(buf, maxSize)
	if err != nil {
		return nil, err
	}

	buf = make([]byte, length)
	if _, err := io.ReadFull(stream, buf); err != nil {
		// The stream ended inside a message, which is not a clean end.
		if errors.Is(err, io.EOF) {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}

	if messages.IsDatagramMsg(buf) {
		return nil, errDatagramMsgOnStream
	}
	return buf, nil
}

// streamEndErr is the error read returns once the stream has ended. A stream
// that the client closed between two messages counts as a closed connection.
func streamEndErr(err error) error {
	if errors.Is(err, io.EOF) {
		return net.ErrClosed
	}
	return fmt.Errorf("control stream: %w", err)
}

// read returns the next stream message or datagram, stream messages first.
func (s *ctrlStream) read(ctx context.Context, b []byte) (int, error) {
	if !s.started.Load() {
		return s.readFirstMsg(ctx, b)
	}

	for {
		n, err := s.readMsgOrDatagram(ctx, b)
		if !errors.Is(err, errDatagramReadInterrupted) {
			return n, err
		}
	}
}

// readFirstMsg waits for the first stream message. It reads no datagrams, so
// none is handled before that message.
func (s *ctrlStream) readFirstMsg(ctx context.Context, b []byte) (int, error) {
	select {
	case msg, ok := <-s.msgs:
		n, err := s.takeMsg(b, msg, ok)
		if err == nil {
			s.started.Store(true)
		}
		return n, err
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

// readMsgOrDatagram returns the stream message that is waiting, or else the next
// datagram. A stream message that arrives during the datagram read ends it with
// errDatagramReadInterrupted.
func (s *ctrlStream) readMsgOrDatagram(ctx context.Context, b []byte) (int, error) {
	dgramCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Stored before msgs is checked. A message queued after the check then still
	// ends the datagram read.
	s.cancelDatagramRead.Store(cancel)

	select {
	case msg, ok := <-s.msgs:
		return s.takeMsg(b, msg, ok)
	default:
	}

	dgram, err := s.session.ReceiveDatagram(dgramCtx)
	if err == nil {
		return copy(b, dgram), nil
	}
	if ctx.Err() == nil && dgramCtx.Err() != nil {
		return 0, errDatagramReadInterrupted
	}
	return 0, err
}

// takeMsg copies a message received from msgs to b. ok is false once the stream
// has ended.
func (s *ctrlStream) takeMsg(b, msg []byte, ok bool) (int, error) {
	if !ok {
		return 0, s.err
	}
	if len(msg) > len(b) {
		return 0, io.ErrShortBuffer
	}
	return copy(b, msg), nil
}

// interruptDatagramRead ends the datagram read in progress, so that read can
// take the stream message that is waiting.
func (s *ctrlStream) interruptDatagramRead() {
	if cancel, ok := s.cancelDatagramRead.Load().(context.CancelFunc); ok {
		cancel()
	}
}

// write sends one message on the stream.
func (s *ctrlStream) write(ctx context.Context, b []byte) (int, error) {
	stream := s.stream.Load()
	if stream == nil {
		return 0, errStreamNotOpen
	}

	out, err := nbRelay.MarshalStreamMsg(b, s.maxMsgSize)
	if err != nil {
		return 0, err
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	timeout := writeTimeoutFor(ctx)
	s.writeTimer.Reset(timeout)
	_, err = stream.Write(out)
	timedOut := !s.writeTimer.Stop()
	if err == nil {
		return len(b), nil
	}
	if timedOut {
		return 0, fmt.Errorf("write timed out after %s: %w", timeout, os.ErrDeadlineExceeded)
	}

	// A failed write may have left part of a message on the stream.
	s.closeSession("control stream write failed")
	return 0, err
}

// finish closes the write side of the stream and waits for the client to close its side.
func (s *ctrlStream) finish(ctx context.Context) {
	stream := s.stream.Load()
	if stream == nil {
		return
	}

	s.writeMu.Lock()
	err := stream.Close()
	s.writeMu.Unlock()
	if err != nil {
		log.Debugf("failed to close the write side of the control stream: %v", err)
		return
	}

	timer := time.NewTimer(gracefulCloseTimeout)
	defer timer.Stop()

	select {
	case <-s.done:
	case <-timer.C:
	case <-ctx.Done():
	}
}

func (s *ctrlStream) closeSession(reason string) {
	if err := s.session.CloseWithError(0, reason); err != nil {
		log.Debugf("failed to close quic connection (%s): %v", reason, err)
	}
}
