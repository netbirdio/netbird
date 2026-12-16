// Package ctrlstream carries the control messages of a relay QUIC connection on
// a reliable stream. Both ends of the connection use it.
package ctrlstream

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

	"github.com/quic-go/quic-go"
	log "github.com/sirupsen/logrus"

	nbRelay "github.com/netbirdio/netbird/shared/relay"
	"github.com/netbirdio/netbird/shared/relay/messages"
)

// GracefulCloseTimeout bounds the wait for the peer to close its side of the stream.
const GracefulCloseTimeout = time.Second

var (
	ErrNotOpen             = errors.New("control stream is not open")
	ErrDatagramMsgOnStream = errors.New("message type must be sent as a datagram")
	ErrUnexpectedFirstMsg  = errors.New("unexpected first message type")

	errDatagramReadInterrupted = errors.New("datagram read interrupted")
)

// Stream is the reliable stream that carries the control messages of a
// connection. It reads the datagrams of the connection as well, so that a stream
// message can interrupt a datagram read.
type Stream struct {
	session    *quic.Conn
	maxMsgSize int
	// firstMsgType is the type the first stream message must have.
	firstMsgType messages.MsgType

	// stream is set by Open, or by Run once the peer has opened it.
	stream atomic.Pointer[quic.Stream]
	// msgs hands the stream messages from Run to Read. It is closed when the
	// stream ends. err is set before that.
	msgs chan []byte
	err  error
	// done is closed when Run has returned.
	done chan struct{}
	// started is set once Read has returned the first stream message.
	started atomic.Bool

	// cancelDatagramRead holds the context.CancelFunc of the datagram read in
	// progress. Read sets it for every datagram read.
	cancelDatagramRead atomic.Value

	writeMu sync.Mutex
	// finished is set by Finish. writeMu guards it.
	finished bool
}

// Accept returns the control stream of a connection whose peer opens the
// stream. Run waits for the peer to open it.
func Accept(session *quic.Conn, maxMsgSize int, firstMsgType messages.MsgType) *Stream {
	return newStream(session, maxMsgSize, firstMsgType)
}

// Open opens the control stream on the connection. The peer sees the stream
// once the first message is written to it.
func Open(session *quic.Conn, maxMsgSize int, firstMsgType messages.MsgType) (*Stream, error) {
	stream, err := session.OpenStream()
	if err != nil {
		return nil, err
	}

	s := newStream(session, maxMsgSize, firstMsgType)
	s.stream.Store(stream)
	return s, nil
}

func newStream(session *quic.Conn, maxMsgSize int, firstMsgType messages.MsgType) *Stream {
	return &Stream{
		session:      session,
		maxMsgSize:   maxMsgSize,
		firstMsgType: firstMsgType,
		msgs:         make(chan []byte, 1),
		done:         make(chan struct{}),
	}
}

// Run hands the messages of the stream to Read until the stream ends. The
// connection does not outlive the stream.
func (s *Stream) Run() {
	defer close(s.done)

	s.err = streamEndErr(s.pump())
	close(s.msgs)
	s.interruptDatagramRead()
	s.closeSession("control stream closed")
}

// Done is closed when Run has returned.
func (s *Stream) Done() <-chan struct{} {
	return s.done
}

// pump moves the messages of the stream to msgs until the stream or the
// connection ends.
func (s *Stream) pump() error {
	ctx := s.session.Context()

	stream, err := s.openedOrAcceptedStream(ctx)
	if err != nil {
		return err
	}

	first := true
	for {
		msg, err := readStreamMsg(stream, s.maxMsgSize)
		if err != nil {
			return err
		}
		if first && !s.isFirstMsgType(msg) {
			return ErrUnexpectedFirstMsg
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

// openedOrAcceptedStream returns the stream this side opened, or else waits for
// the peer to open it.
func (s *Stream) openedOrAcceptedStream(ctx context.Context) (*quic.Stream, error) {
	if stream := s.stream.Load(); stream != nil {
		return stream, nil
	}

	stream, err := s.session.AcceptStream(ctx)
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return nil, cause
		}
		return nil, err
	}
	s.stream.Store(stream)
	return stream, nil
}

func (s *Stream) isFirstMsgType(msg []byte) bool {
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
		return nil, ErrDatagramMsgOnStream
	}
	return buf, nil
}

// streamEndErr is the error Read returns once the stream has ended. A stream
// that the peer closed between two messages ends with io.EOF.
func streamEndErr(err error) error {
	if errors.Is(err, io.EOF) {
		return io.EOF
	}
	return fmt.Errorf("control stream: %w", err)
}

// Read returns the next stream message or datagram, stream messages first. It
// returns io.EOF once the peer has closed the stream.
func (s *Stream) Read(ctx context.Context, b []byte) (int, error) {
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
func (s *Stream) readFirstMsg(ctx context.Context, b []byte) (int, error) {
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
func (s *Stream) readMsgOrDatagram(ctx context.Context, b []byte) (int, error) {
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
func (s *Stream) takeMsg(b, msg []byte, ok bool) (int, error) {
	if !ok {
		return 0, s.err
	}
	if len(msg) > len(b) {
		return 0, io.ErrShortBuffer
	}
	return copy(b, msg), nil
}

// interruptDatagramRead ends the datagram read in progress, so that Read can
// take the stream message that is waiting.
func (s *Stream) interruptDatagramRead() {
	if cancel, ok := s.cancelDatagramRead.Load().(context.CancelFunc); ok {
		cancel()
	}
}

// Write sends one message on the stream. A write that takes longer than the
// timeout closes the connection. A write after Finish fails with net.ErrClosed.
func (s *Stream) Write(b []byte, timeout time.Duration) (int, error) {
	stream := s.stream.Load()
	if stream == nil {
		return 0, ErrNotOpen
	}

	out, err := nbRelay.MarshalStreamMsg(b, s.maxMsgSize)
	if err != nil {
		return 0, err
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	// The connection stays open, so Finish can go on waiting for the peer.
	if s.finished {
		return 0, net.ErrClosed
	}

	timer := time.AfterFunc(timeout, func() { s.closeSession("write timeout") })
	_, err = stream.Write(out)
	// The timer is checked first. quic-go can report a blocked write as done
	// once the timeout has closed the connection.
	if timedOut := !timer.Stop(); timedOut {
		return 0, fmt.Errorf("write timed out after %s: %w", timeout, os.ErrDeadlineExceeded)
	}
	if err != nil {
		// A failed write may have left part of a message on the stream.
		s.closeSession("control stream write failed")
		return 0, err
	}
	return len(b), nil
}

// Finish closes the write side of the stream and waits for the peer to close
// its side. Writes fail from then on, also on a stream the peer opens later.
func (s *Stream) Finish(ctx context.Context) {
	s.writeMu.Lock()
	s.finished = true
	stream := s.stream.Load()
	if stream == nil {
		s.writeMu.Unlock()
		return
	}
	err := stream.Close()
	s.writeMu.Unlock()
	if err != nil {
		log.Debugf("failed to close the write side of the control stream: %v", err)
		return
	}

	timer := time.NewTimer(GracefulCloseTimeout)
	defer timer.Stop()

	select {
	case <-s.done:
	case <-timer.C:
	case <-ctx.Done():
	}
}

func (s *Stream) closeSession(reason string) {
	if err := s.session.CloseWithError(0, reason); err != nil {
		log.Debugf("failed to close quic connection (%s): %v", reason, err)
	}
}
