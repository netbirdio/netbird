//go:build linux && !android && !(mips || mips64 || ppc64 || s390x)

package native

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Wire framing, translated from src/modules/module-protocol-native/connection.c
// (PipeWire, MIT licensed): a 16 byte header of four u32 words (id,
// opcode<<24|size, seq, n_fds) followed by size payload bytes. File
// descriptors travel as SCM_RIGHTS data on the same stream and are matched to
// messages by their n_fds counts.

const (
	// HeaderSize is the protocol version 3 header length (HDR_SIZE).
	HeaderSize = 16
	// MaxFDs bounds the fds buffered for one connection (MAX_FDS).
	MaxFDs = 1024
	// MaxFDsPerSend is the most fds attached to one sendmsg (MAX_FDS_MSG).
	MaxFDsPerSend = 28
	// SeqMask is SPA_ASYNC_SEQ_MASK.
	SeqMask = 1<<30 - 1

	maxPayload = 0xffffff
)

// sendTimeout bounds one write to the daemon. A daemon that stops reading
// for this long is treated as gone. Tests shorten it.
var sendTimeout = 10 * time.Second

// ErrProtocol reports a peer that broke the wire protocol.
var ErrProtocol = errors.New("pipewire: protocol error")

// Header is a decoded message header.
type Header struct {
	ID     uint32
	Opcode uint8
	Size   uint32
	Seq    uint32
	NFds   uint32
}

// AppendMessage appends the header and payload of one message to dst. The
// header's Size is taken from len(payload).
func AppendMessage(dst []byte, h Header, payload []byte) ([]byte, error) {
	if len(payload) > maxPayload {
		return nil, fmt.Errorf("payload of %d bytes exceeds the 24 bit size field", len(payload))
	}
	dst = binary.LittleEndian.AppendUint32(dst, h.ID)
	dst = binary.LittleEndian.AppendUint32(dst, uint32(h.Opcode)<<24|uint32(len(payload)))
	dst = binary.LittleEndian.AppendUint32(dst, h.Seq)
	dst = binary.LittleEndian.AppendUint32(dst, h.NFds)
	return append(dst, payload...), nil
}

// ParseHeader decodes the first HeaderSize bytes of b.
func ParseHeader(b []byte) (Header, error) {
	if len(b) < HeaderSize {
		return Header{}, fmt.Errorf("%w: header of %d bytes", ErrProtocol, len(b))
	}
	w1 := binary.LittleEndian.Uint32(b[4:])
	h := Header{
		ID:     binary.LittleEndian.Uint32(b),
		Opcode: uint8(w1 >> 24),
		Size:   w1 & maxPayload,
		Seq:    binary.LittleEndian.Uint32(b[8:]),
		NFds:   binary.LittleEndian.Uint32(b[12:]),
	}
	if h.NFds > MaxFDs {
		return Header{}, fmt.Errorf("%w: %d fds in one message", ErrProtocol, h.NFds)
	}
	return h, nil
}

func nextSeq(s uint32) uint32 { return (s + 1) & SeqMask }

// Msg builds a message payload together with the fds it references.
type Msg struct {
	Builder
	fds []int
}

// AddFd registers fd with the message and returns the index to store in an Fd
// pod. An fd already in the message returns its existing index; a negative fd
// returns SPA_IDX_INVALID. The caller keeps ownership of fd.
func (m *Msg) AddFd(fd int) int64 {
	if fd < 0 {
		return int64(spaIDInvalid)
	}
	for i, f := range m.fds {
		if f == fd {
			return int64(i)
		}
	}
	m.fds = append(m.fds, fd)
	return int64(len(m.fds) - 1)
}

// FDs returns the fds referenced by the message in index order.
func (m *Msg) FDs() []int { return m.fds }

// Message is a received message. The receiver owns FDs and must close them.
type Message struct {
	ID      uint32
	Opcode  uint8
	Seq     uint32
	Payload []byte
	FDs     []int

	taken []bool
}

// TakeFD returns the fd at index, claiming ownership of it. An index of
// SPA_IDX_INVALID yields -1. An index already taken is a protocol error, so an
// fd never has two owners. Fds nobody claims are closed by the dispatcher.
func (m *Message) TakeFD(index int64) (int, error) {
	// pw_protocol_native_connection_get_fd takes a uint32, so -1 and
	// SPA_IDX_INVALID both mean "no fd".
	if uint32(index) == spaIDInvalid {
		return -1, nil
	}
	if index < 0 || index >= int64(len(m.FDs)) {
		return -1, fmt.Errorf("%w: fd index %d of %d", ErrProtocol, index, len(m.FDs))
	}
	if m.taken == nil {
		m.taken = make([]bool, len(m.FDs))
	}
	if m.taken[index] {
		return -1, fmt.Errorf("%w: fd index %d referenced twice", ErrProtocol, index)
	}
	m.taken[index] = true
	return m.FDs[index], nil
}

func (m *Message) closeUnclaimed() {
	for i, fd := range m.FDs {
		if m.taken == nil || !m.taken[i] {
			_ = unix.Close(fd)
		}
	}
}

// Conn carries protocol messages over a unix stream socket. Send may be
// called from several goroutines; Recv from one.
type Conn struct {
	uc *net.UnixConn

	sendMu sync.Mutex
	seq    uint32

	in  []byte
	fds []int
}

// NewConn wraps a connected unix stream socket.
func NewConn(uc *net.UnixConn) *Conn { return &Conn{uc: uc} }

// Close closes the socket. Fds received but not yet delivered are closed by the
// goroutine blocked in Recv once it observes the error.
func (c *Conn) Close() error { return c.uc.Close() }

// Send writes one message and returns the sequence number it carried. It does
// not take ownership of fds.
func (c *Conn) Send(id uint32, opcode uint8, payload []byte, fds []int) (uint32, error) {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()

	seq := c.seq
	pkt, err := AppendMessage(nil, Header{ID: id, Opcode: opcode, Seq: seq, NFds: uint32(len(fds))}, payload)
	if err != nil {
		return 0, err
	}
	if err := c.write(pkt, fds); err != nil {
		return 0, err
	}
	c.seq = nextSeq(c.seq)
	return seq, nil
}

// SendWith is Send for payloads that embed their own sequence number. build
// runs with the number the message will carry and returns the payload and fds.
func (c *Conn) SendWith(id uint32, opcode uint8, build func(seq uint32) ([]byte, []int, error)) (uint32, error) {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()

	seq := c.seq
	payload, fds, err := build(seq)
	if err != nil {
		return 0, err
	}
	pkt, err := AppendMessage(nil, Header{ID: id, Opcode: opcode, Seq: seq, NFds: uint32(len(fds))}, payload)
	if err != nil {
		return 0, err
	}
	if err := c.write(pkt, fds); err != nil {
		return 0, err
	}
	c.seq = nextSeq(c.seq)
	return seq, nil
}

// write mirrors pw_protocol_native_connection_flush: more than MaxFDsPerSend
// fds are split over several sendmsg calls, the first carrying only four bytes
// of the header. Each call is bounded by sendTimeout, and a failed one closes
// the connection.
func (c *Conn) write(data []byte, fds []int) error {
	for len(data) > 0 {
		outfds, outsize := len(fds), len(data)
		if outfds > MaxFDsPerSend {
			outfds, outsize = MaxFDsPerSend, min(4, len(data))
		}
		var oob []byte
		if outfds > 0 {
			oob = unix.UnixRights(fds[:outfds]...)
		}
		if err := c.uc.SetWriteDeadline(time.Now().Add(sendTimeout)); err != nil {
			return fmt.Errorf("set write deadline: %w", err)
		}
		n, _, err := c.uc.WriteMsgUnix(data[:outsize], oob, nil)
		if err != nil {
			// Part of a message may have gone out, so nothing sent after it
			// could be framed correctly.
			_ = c.uc.Close()
			return err
		}
		data = data[n:]
		fds = fds[outfds:]
	}
	return nil
}

// Recv blocks until one complete message and its fds have arrived.
func (c *Conn) Recv() (*Message, error) {
	for {
		msg, ok, err := c.pop()
		if err == nil && !ok {
			err = c.fill()
		}
		if err != nil {
			c.dropFds()
			return nil, err
		}
		if ok {
			return msg, nil
		}
	}
}

func (c *Conn) dropFds() {
	for _, fd := range c.fds {
		_ = unix.Close(fd)
	}
	c.fds = nil
}

// pop returns the next complete message in the buffer, with ok false when more
// data has to arrive first.
func (c *Conn) pop() (msg *Message, ok bool, err error) {
	if len(c.in) < HeaderSize {
		return nil, false, nil
	}
	h, err := ParseHeader(c.in)
	if err != nil {
		return nil, false, err
	}
	total := HeaderSize + int(h.Size)
	if len(c.in) < total {
		return nil, false, nil
	}
	// The kernel delivers SCM_RIGHTS with the first byte of the sendmsg that
	// carried them, and fill buffers them before the bytes, so a complete
	// payload means every fd the sender attached has arrived.
	if len(c.fds) < int(h.NFds) {
		return nil, false, fmt.Errorf("%w: message announces %d fds, %d arrived", ErrProtocol, h.NFds, len(c.fds))
	}
	msg = &Message{
		ID:      h.ID,
		Opcode:  h.Opcode,
		Seq:     h.Seq,
		Payload: append([]byte(nil), c.in[HeaderSize:total]...),
	}
	if h.NFds > 0 {
		msg.FDs = append([]int(nil), c.fds[:h.NFds]...)
		c.fds = c.fds[h.NFds:]
	}
	c.in = c.in[total:]
	return msg, true, nil
}

func (c *Conn) fill() error {
	buf := make([]byte, 64*1024)
	oob := make([]byte, unix.CmsgSpace(MaxFDsPerSend*4))
	n, oobn, flags, _, err := c.uc.ReadMsgUnix(buf, oob)
	n, oobn = max(n, 0), max(oobn, 0)
	if oobn > 0 {
		if perr := c.takeFds(oob[:oobn]); perr != nil {
			return perr
		}
	}
	if flags&unix.MSG_CTRUNC != 0 {
		return fmt.Errorf("%w: control data truncated", ErrProtocol)
	}
	c.in = append(c.in, buf[:n]...)
	if len(c.fds) > MaxFDs {
		return fmt.Errorf("%w: too many buffered fds", ErrProtocol)
	}
	if err != nil {
		return err
	}
	if n == 0 && oobn == 0 {
		return io.EOF
	}
	return nil
}

func (c *Conn) takeFds(oob []byte) error {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return fmt.Errorf("%w: control message: %v", ErrProtocol, err)
	}
	for _, m := range msgs {
		fds, err := unix.ParseUnixRights(&m)
		if err != nil {
			continue
		}
		c.fds = append(c.fds, fds...)
	}
	return nil
}

var _ io.Closer = (*Conn)(nil)
