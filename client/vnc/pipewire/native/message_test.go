//go:build linux && !android && !(mips || mips64 || ppc64 || s390x)

package native

import (
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// Framing rules come from src/modules/module-protocol-native/connection.c:
// a 16 byte header of four native endian u32 words (id, opcode<<24|size, seq,
// n_fds), then size bytes of payload. Fds travel as SCM_RIGHTS ancillary data
// on the same stream and are matched to messages by their n_fds counts.

func TestAppendMessageHeaderLayout(t *testing.T) {
	payload := cat(le32(4, 4, 3, 0))
	got, err := AppendMessage(nil, Header{ID: 0, Opcode: 1, Seq: 7, NFds: 2}, payload)
	require.NoError(t, err)

	// word1 packs the opcode in the top 8 bits and the payload size in the
	// low 24.
	want := cat(le32(0, 1<<24|uint32(len(payload)), 7, 2), payload)
	assert.Equal(t, want, got)
}

func TestAppendMessageSizeLimit(t *testing.T) {
	_, err := AppendMessage(nil, Header{ID: 1, Opcode: 1}, make([]byte, 0x1000000))
	assert.Error(t, err, "payload of 2^24 bytes does not fit the 24 bit size field")

	_, err = AppendMessage(nil, Header{ID: 1, Opcode: 1}, make([]byte, 0xffffff))
	assert.NoError(t, err, "the largest representable payload is accepted")
}

func TestParseHeader(t *testing.T) {
	h, err := ParseHeader(le32(5, 0x03000010, 9, 1))
	require.NoError(t, err)
	assert.Equal(t, Header{ID: 5, Opcode: 3, Size: 0x10, Seq: 9, NFds: 1}, h)
}

func TestParseHeaderShort(t *testing.T) {
	_, err := ParseHeader(make([]byte, HeaderSize-1))
	assert.Error(t, err)
}

func TestParseHeaderRejectsTooManyFds(t *testing.T) {
	_, err := ParseHeader(le32(0, 0, 0, MaxFDs+1))
	assert.ErrorIs(t, err, ErrProtocol, "n_fds above MAX_FDS is EPROTO in prepare_packet")
}

func TestSeqWrapsAtAsyncMask(t *testing.T) {
	assert.Equal(t, uint32(1<<30-1), uint32(SeqMask))
	assert.Equal(t, uint32(0), nextSeq(SeqMask), "seq wraps to zero after SPA_ASYNC_SEQ_MASK")
	assert.Equal(t, uint32(6), nextSeq(5))
}

func TestMsgAddFdDeduplicates(t *testing.T) {
	var m Msg
	assert.Equal(t, int64(0), m.AddFd(10))
	assert.Equal(t, int64(1), m.AddFd(11))
	assert.Equal(t, int64(0), m.AddFd(10), "adding an fd already in the message returns its index")
	assert.Equal(t, int64(spaIDInvalid), m.AddFd(-1), "a negative fd maps to SPA_IDX_INVALID")
	assert.Equal(t, []int{10, 11}, m.FDs())
}

// Socket tests need AF_UNIX, which some sandboxes refuse.
func socketPair(t *testing.T) (*Conn, *Conn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Skipf("AF_UNIX not available: %v", err)
	}
	mk := func(fd int) *Conn {
		f := os.NewFile(uintptr(fd), "pair")
		c, err := net.FileConn(f)
		require.NoError(t, err)
		require.NoError(t, f.Close())
		uc, ok := c.(*net.UnixConn)
		require.True(t, ok)
		t.Cleanup(func() { _ = uc.Close() })
		return NewConn(uc)
	}
	return mk(fds[0]), mk(fds[1])
}

func pipeFds(t *testing.T) (r, w *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
	return r, w
}

func TestConnRoundTripWithoutFds(t *testing.T) {
	a, b := socketPair(t)

	var m Msg
	m.PushStruct()
	m.Int(3)
	m.Pop()
	require.NoError(t, m.Err())

	seq, err := a.Send(0, 1, m.Bytes(), nil)
	require.NoError(t, err)
	assert.Equal(t, uint32(0), seq)

	got, err := b.Recv()
	require.NoError(t, err)
	assert.Equal(t, uint32(0), got.ID)
	assert.Equal(t, uint8(1), got.Opcode)
	assert.Equal(t, uint32(0), got.Seq)
	assert.Equal(t, m.Bytes(), got.Payload)
	assert.Empty(t, got.FDs)
}

func TestConnSeqIncrementsPerMessage(t *testing.T) {
	a, b := socketPair(t)
	for want := uint32(0); want < 3; want++ {
		seq, err := a.Send(1, 2, le32(0, 1), nil)
		require.NoError(t, err)
		assert.Equal(t, want, seq)
		got, err := b.Recv()
		require.NoError(t, err)
		assert.Equal(t, want, got.Seq)
	}
}

func TestConnPassesFds(t *testing.T) {
	a, b := socketPair(t)
	r, w := pipeFds(t)

	_, err := a.Send(4, 1, le32(0, 1), []int{int(w.Fd())})
	require.NoError(t, err)

	got, err := b.Recv()
	require.NoError(t, err)
	require.Len(t, got.FDs, 1)
	rcv := os.NewFile(uintptr(got.FDs[0]), "rcv")
	t.Cleanup(func() { _ = rcv.Close() })

	_, err = rcv.Write([]byte("x"))
	require.NoError(t, err)
	buf := make([]byte, 1)
	_, err = r.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, []byte("x"), buf, "the received fd must be a live duplicate of the sent one")
}

func TestConnMatchesFdsToMessages(t *testing.T) {
	a, b := socketPair(t)
	r1, w1 := pipeFds(t)
	r2, w2 := pipeFds(t)
	r3, w3 := pipeFds(t)

	_, err := a.Send(1, 1, le32(0, 1), []int{int(w1.Fd()), int(w2.Fd())})
	require.NoError(t, err)
	_, err = a.Send(1, 2, le32(0, 1), nil)
	require.NoError(t, err)
	_, err = a.Send(1, 3, le32(0, 1), []int{int(w3.Fd())})
	require.NoError(t, err)

	m1, err := b.Recv()
	require.NoError(t, err)
	m2, err := b.Recv()
	require.NoError(t, err)
	m3, err := b.Recv()
	require.NoError(t, err)
	t.Cleanup(func() {
		for _, fd := range append(append(m1.FDs, m2.FDs...), m3.FDs...) {
			_ = unix.Close(fd)
		}
	})

	require.Len(t, m1.FDs, 2)
	assert.Empty(t, m2.FDs)
	require.Len(t, m3.FDs, 1)

	// Each received descriptor must be the pipe sent at that position.
	for i, tc := range []struct {
		fd int
		r  *os.File
	}{{m1.FDs[0], r1}, {m1.FDs[1], r2}, {m3.FDs[0], r3}} {
		mark := []byte{byte('a' + i)}
		_, err := unix.Write(tc.fd, mark)
		require.NoError(t, err)
		require.NoError(t, tc.r.SetReadDeadline(time.Now().Add(5*time.Second)))
		buf := make([]byte, 1)
		_, err = tc.r.Read(buf)
		require.NoError(t, err, "descriptor %d reaches the pipe sent with it", i)
		assert.Equal(t, mark, buf, "descriptor %d reaches the pipe sent with it", i)
	}
}

func TestConnManyFdsAreSplitAcrossSends(t *testing.T) {
	a, b := socketPair(t)
	// connection.c sends at most MAX_FDS_MSG (28) fds per sendmsg. A message
	// with more is split: the first chunk carries 4 bytes of the header and
	// 28 fds, so the receiver must reassemble across several recvmsg calls.
	const n = 40
	fds := make([]int, n)
	for i := range fds {
		_, w := pipeFds(t)
		fds[i] = int(w.Fd())
	}
	var m Msg
	m.PushStruct()
	for _, fd := range fds {
		m.Fd(m.AddFd(fd))
	}
	m.Pop()
	require.NoError(t, m.Err())

	_, err := a.Send(9, 5, m.Bytes(), m.FDs())
	require.NoError(t, err)

	got, err := b.Recv()
	require.NoError(t, err)
	assert.Len(t, got.FDs, n)
	assert.Equal(t, m.Bytes(), got.Payload)
	for _, fd := range got.FDs {
		_ = unix.Close(fd)
	}
}

func TestConnReassemblesPartialWrites(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Skipf("AF_UNIX not available: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fds[0]) })
	f := os.NewFile(uintptr(fds[1]), "rx")
	c, err := net.FileConn(f)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	rx := NewConn(c.(*net.UnixConn))
	t.Cleanup(func() { _ = c.Close() })

	msg, err := AppendMessage(nil, Header{ID: 3, Opcode: 2, Seq: 1}, cat(le32(4, 4, 8, 0)))
	require.NoError(t, err)

	// Deliver the message one byte at a time. A reader that assumes the
	// header arrives whole would fail here.
	done := make(chan *Message, 1)
	go func() {
		m, err := rx.Recv()
		if err != nil {
			done <- nil
			return
		}
		done <- m
	}()
	for i := range msg {
		_, err := unix.Write(fds[0], msg[i:i+1])
		require.NoError(t, err)
	}
	got := <-done
	require.NotNil(t, got)
	assert.Equal(t, uint32(3), got.ID)
	assert.Equal(t, uint8(2), got.Opcode)
}

func TestConnRejectsFdsExceedingHeaderCount(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Skipf("AF_UNIX not available: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fds[0]) })
	f := os.NewFile(uintptr(fds[1]), "rx")
	c, err := net.FileConn(f)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	rx := NewConn(c.(*net.UnixConn))
	t.Cleanup(func() { _ = c.Close() })

	// A header that claims one fd with none attached must not hand out a
	// bogus descriptor.
	msg, err := AppendMessage(nil, Header{ID: 1, Opcode: 1, NFds: 1}, le32(0, 1))
	require.NoError(t, err)
	_, err = unix.Write(fds[0], msg)
	require.NoError(t, err)
	require.NoError(t, unix.Shutdown(fds[0], unix.SHUT_WR))

	_, err = rx.Recv()
	assert.Error(t, err)
}

func TestConnRecvOnClosedPeer(t *testing.T) {
	a, b := socketPair(t)
	require.NoError(t, a.Close())
	_, err := b.Recv()
	assert.Error(t, err, "EOF is surfaced, not turned into an empty message")
}

func TestTakeFDInvalidIndexMeansNoFd(t *testing.T) {
	m := &Message{FDs: []int{9}}
	for _, idx := range []int64{-1, int64(spaIDInvalid)} {
		fd, err := m.TakeFD(idx)
		assert.NoError(t, err, "index %d", idx)
		assert.Equal(t, -1, fd, "index %d", idx)
	}
	_, err := m.TakeFD(5)
	assert.Error(t, err, "an index past the table is a protocol error")
}

// Fds travel with the first bytes of the sendmsg that carries them, so once a
// message's payload is complete every fd it announced has arrived. A header
// that claims more fds than that is a protocol error, as in prepare_packet,
// not a reason to wait for data that never comes.
func TestConnRejectsMissingFdsOnceThePayloadIsComplete(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Skipf("AF_UNIX not available: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fds[0]) })
	f := os.NewFile(uintptr(fds[1]), "rx")
	c, err := net.FileConn(f)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	rx := NewConn(c.(*net.UnixConn))
	t.Cleanup(func() { _ = c.Close() })

	msg, err := AppendMessage(nil, Header{ID: 1, Opcode: 1, NFds: 1}, le32(0, 1))
	require.NoError(t, err)
	_, err = unix.Write(fds[0], msg)
	require.NoError(t, err)

	errCh := make(chan error, 1)
	go func() {
		_, err := rx.Recv()
		errCh <- err
	}()
	select {
	case err := <-errCh:
		assert.ErrorIs(t, err, ErrProtocol)
	case <-time.After(2 * time.Second):
		_ = c.Close()
		t.Logf("Recv after close: %v", <-errCh)
		t.Fatal("Recv waited for fds that can no longer arrive")
	}
}

func TestTakeFDRefusesAnIndexTakenTwice(t *testing.T) {
	m := &Message{FDs: []int{9, 10}}
	fd, err := m.TakeFD(0)
	require.NoError(t, err)
	assert.Equal(t, 9, fd)
	_, err = m.TakeFD(0)
	assert.ErrorIs(t, err, ErrProtocol, "one fd must not get two owners")
	fd, err = m.TakeFD(1)
	assert.NoError(t, err)
	assert.Equal(t, 10, fd)
}

// A peer that stops reading must not hold a sender forever: the write gives
// up, and the connection is closed so no later message follows a partial one.
func TestConnSendGivesUpOnAPeerThatStopsReading(t *testing.T) {
	prev := sendTimeout
	sendTimeout = 200 * time.Millisecond
	t.Cleanup(func() { sendTimeout = prev })

	a, _ := socketPair(t)
	payload := make([]byte, 1<<20)
	done := make(chan error, 1)
	go func() {
		for {
			if _, err := a.Send(1, 1, payload, nil); err != nil {
				done <- err
				return
			}
		}
	}()
	select {
	case err := <-done:
		assert.Error(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("send to a peer that stopped reading never returned")
	}
	_, err := a.Send(1, 1, []byte{0, 0, 0, 0}, nil)
	assert.Error(t, err, "the connection is closed after a failed write")
}
