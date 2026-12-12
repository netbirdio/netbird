//go:build linux && !android && !(mips || mips64 || ppc64 || s390x)

package pipewire

import (
	"encoding/binary"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/netbirdio/netbird/client/vnc/pipewire/native"
)

func TestOpenRejectsAFdThatIsNotASocket(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Close() })
	fd, err := unix.Dup(int(w.Fd()))
	require.NoError(t, err)
	require.NoError(t, w.Close())

	s, err := Open(fd, 1, func(Frame) {})
	assert.Error(t, err)
	assert.Nil(t, s)
	assert.Error(t, unix.Fstat(fd, &unix.Stat_t{}), "Open owns the descriptor and must close it when it fails")
}

func TestStreamEndsWhenThePeerHangsUp(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Skipf("AF_UNIX not available: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fds[1]) })

	s, err := Open(fds[0], 1, func(Frame) {})
	require.NoError(t, err)
	t.Cleanup(s.Close)

	require.NoError(t, unix.Close(fds[1]))
	fds[1] = -1
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("stream did not notice the closed socket")
	}
	assert.Error(t, s.Err())
	s.Close()
	s.Close()
}

func TestAvailable(t *testing.T) {
	assert.True(t, Available())
}

// A compositor sends a buffer flagged SPA_CHUNK_FLAG_CORRUPTED (bit 0) when only
// the pointer moved. Its pixels are stale, so only the cursor must come through.
func TestOnFrameCorruptedChunkCarriesOnlyTheCursor(t *testing.T) {
	s := &Stream{format: videoFormat{width: 1, height: 1, pixel: FormatBGRx}}
	meta := make([]byte, metaCursorSize)
	meta[0] = 7  // id
	meta[8] = 5  // x
	meta[12] = 6 // y

	var got []Frame
	handler := func(f Frame) { got = append(got, f) }
	stale := []byte{1, 2, 3, 4}

	s.onFrame(native.Frame{Metas: []native.Meta{{Type: native.MetaCursor, Data: meta}}, Data: stale, Stride: 4, Flags: 1}, handler)
	require.Len(t, got, 1)
	assert.Nil(t, got[0].Data, "a corrupted chunk must not deliver its stale pixels")
	require.NotNil(t, got[0].Cursor, "the cursor update in a corrupted chunk must still arrive")
	assert.Equal(t, [3]int{7, 5, 6}, [3]int{int(got[0].Cursor.ID), got[0].Cursor.X, got[0].Cursor.Y})

	s.onFrame(native.Frame{Data: stale, Stride: 4}, handler)
	require.Len(t, got, 2)
	assert.Equal(t, stale, got[1].Data, "an intact chunk delivers the picture")
}

// The client maps only memfd buffers. Offering MemPtr would let PipeWire pick
// it when it allocates the buffers itself, and every use_buffers would fail.
func TestBuffersParamOffersOnlyMemFd(t *testing.T) {
	raw, err := buildBuffersParam(formatPod(spaFormatBGRx, 64, 32, true))
	require.NoError(t, err)

	props := raw[podHeaderLen+8:]
	var dataType []byte
	for len(props) >= 8+podHeaderLen {
		key := binary.LittleEndian.Uint32(props[0:4])
		_, val, used, err := readValue(props[8:])
		require.NoError(t, err)
		if key == keyBuffersDataType {
			dataType = val
		}
		props = props[8+used:]
	}
	require.Len(t, dataType, 4, "the Buffers param must carry a data type")
	assert.Equal(t, uint32(1<<dataMemFd), binary.LittleEndian.Uint32(dataType), "only memfd buffers can be mapped")
}

// A format the client cannot use leaves the PipeWire node open with no frames
// to come, so the stream must report itself ended with the reason.
func TestStreamEndsWhenTheFormatIsRejected(t *testing.T) {
	s := newStream(nil)
	go s.watch(make(chan struct{}))

	require.Error(t, s.onFormat([]byte{0, 0, 0, 0}))
	require.Error(t, s.onFormat([]byte{0, 0, 0, 0}), "a second rejection must not panic")
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("stream did not end after the format was rejected")
	}
	s.mu.Lock()
	failed := s.failed
	s.mu.Unlock()
	assert.ErrorContains(t, failed, "negotiated format")
}

func TestOpenRejectsANegativeDescriptor(t *testing.T) {
	var s *Stream
	var err error
	assert.NotPanics(t, func() { s, err = Open(-1, 1, func(Frame) {}) })
	assert.Error(t, err)
	assert.Nil(t, s)
}

// A chunk holds every visible pixel without the stride padding after the last
// row. That is a complete frame.
func TestOnFrameAcceptsAFrameWithoutPaddingAfterTheLastRow(t *testing.T) {
	s := &Stream{format: videoFormat{width: 3, height: 2, pixel: FormatBGRx}}
	var got []Frame
	data := make([]byte, 16+12)
	s.onFrame(native.Frame{Data: data, Stride: 16}, func(f Frame) { got = append(got, f) })
	require.Len(t, got, 1)
	assert.Len(t, got[0].Data, 28, "the frame carries both rows")

	got = nil
	s.onFrame(native.Frame{Data: data[:27], Stride: 16}, func(f Frame) { got = append(got, f) })
	require.Len(t, got, 1)
	assert.Nil(t, got[0].Data, "a chunk ending inside the last row is dropped")
}
