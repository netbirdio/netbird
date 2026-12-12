//go:build linux && !android && !(mips || mips64 || ppc64 || s390x)

package pipewire

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/vnc/pipewire/native"
)

// Stream reads frames from a PipeWire node through the pure Go protocol client
// in the native package. It needs no PipeWire library on the host, only the
// daemon's socket.
type Stream struct {
	core   *native.Core
	stream *native.Stream

	mu     sync.Mutex
	format videoFormat
	failed error

	// failedCh closes when a negotiated format is rejected, done when the
	// stream ended for any reason.
	failedCh chan struct{}
	done     chan struct{}
}

func newStream(core *native.Core) *Stream {
	return &Stream{core: core, failedCh: make(chan struct{}), done: make(chan struct{})}
}

// watch closes done once the native stream ends or a format was rejected. A
// rejected format leaves the native stream open with no frames to come.
func (s *Stream) watch(streamDone <-chan struct{}) {
	select {
	case <-streamDone:
	case <-s.failedCh:
	}
	close(s.done)
}

// Available reports whether this build can read PipeWire streams.
func Available() bool { return true }

// Open connects to the PipeWire socket on fd and delivers every frame of
// node nodeID to handler. It takes ownership of fd, which is closed on failure.
// Data aliases shared memory and is valid only until handler returns: copy what
// has to outlive the call.
func Open(fd int, nodeID uint32, handler func(Frame)) (*Stream, error) {
	if fd < 0 {
		return nil, fmt.Errorf("pipewire: invalid socket descriptor %d", fd)
	}
	f := os.NewFile(uintptr(fd), "pipewire")
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("pipewire: wrap socket: %w", err)
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return nil, errors.New("pipewire: not a unix socket")
	}

	core, err := native.NewCore(uc, native.Props{
		{Key: "application.name", Value: "netbird-vnc"},
	})
	if err != nil {
		return nil, fmt.Errorf("pipewire: connect: %w", err)
	}

	s := newStream(core)
	cfg := native.Config{
		Props: native.Props{
			{Key: "media.type", Value: "Video"},
			{Key: "media.category", Value: "Capture"},
			{Key: "media.role", Value: "Screen"},
			{Key: "media.name", Value: "netbird-vnc"},
			{Key: "stream.is-live", Value: "true"},
			{Key: "node.name", Value: "netbird-vnc"},
			{Key: "node.want-driver", Value: "true"},
			{Key: "node.target", Value: strconv.FormatUint(uint64(nodeID), 10)},
			{Key: "node.autoconnect", Value: "true"},
			{Key: "node.dont-reconnect", Value: "true"},
			{Key: "media.class", Value: "Stream/Input/Video"},
			{Key: "port.group", Value: "stream.0"},
		},
		EnumFormats:  [][]byte{buildEnumFormat(maxDim, maxDim)},
		MetaParams:   [][]byte{buildCursorMetaParam()},
		BuffersParam: buildBuffersParam,
		OnFormat:     s.onFormat,
		OnFrame:      func(fr native.Frame) { s.onFrame(fr, handler) },
	}
	st, err := native.NewStream(core, cfg)
	if err != nil {
		_ = core.Close()
		return nil, fmt.Errorf("pipewire: create stream: %w", err)
	}
	s.stream = st
	go s.watch(st.Done())
	return s, nil
}

// Done is closed when the stream has ended, including when the format the
// server negotiated was rejected.
func (s *Stream) Done() <-chan struct{} { return s.done }

// Err returns why the stream ended, or nil if it has not.
func (s *Stream) Err() error {
	s.mu.Lock()
	failed := s.failed
	s.mu.Unlock()
	if failed != nil {
		return failed
	}
	return s.stream.Err()
}

// Close ends the stream and the connection.
func (s *Stream) Close() {
	_ = s.stream.Close()
	_ = s.core.Close()
}

func (s *Stream) onFormat(raw []byte) error {
	f, err := parseFormat(raw)
	if err != nil {
		s.mu.Lock()
		if s.failed == nil {
			s.failed = fmt.Errorf("pipewire: negotiated format: %w", err)
			close(s.failedCh)
		}
		s.mu.Unlock()
		return err
	}
	s.mu.Lock()
	s.format = f
	s.mu.Unlock()
	log.Infof("PipeWire stream negotiated %dx%d, pixel format %d", f.width, f.height, f.pixel)
	return nil
}

func (s *Stream) onFrame(fr native.Frame, handler func(Frame)) {
	s.mu.Lock()
	f := s.format
	s.mu.Unlock()
	cursor := frameCursor(fr.Metas)
	// A corrupted chunk carries no valid picture: compositors send one when only
	// the pointer moved, and its pixels are whatever the buffer last held.
	if fr.Flags&chunkFlagCorrupt != 0 {
		handler(Frame{Cursor: cursor})
		return
	}
	if f.width == 0 {
		return
	}
	// The last row needs only its pixels, not the stride padding after them.
	need := uint64(fr.Stride)*uint64(f.height-1) + uint64(f.width)*4
	if fr.Stride < int32(f.width*4) || uint64(len(fr.Data)) < need {
		log.Debugf("PipeWire frame dropped: stride %d size %d for %dx%d", fr.Stride, len(fr.Data), f.width, f.height)
		handler(Frame{Cursor: cursor})
		return
	}
	handler(Frame{
		Cursor: cursor,
		Width:  f.width,
		Height: f.height,
		Stride: int(fr.Stride),
		Format: f.pixel,
		Data:   fr.Data[:need],
	})
}

// buildBuffersParam returns the Buffers param offered once a format is set:
// memfd memory, the only kind the native client maps, in one block per buffer.
func buildBuffersParam(format []byte) ([]byte, error) {
	f, err := parseFormat(format)
	if err != nil {
		return nil, err
	}
	size := uint32(f.width * f.height * 4)

	w := &podWriter{}
	w.u32(0, podTypeObject, objectParamBuffers, paramBuffers)
	w.choiceProp(keyBuffersCount, choiceRange, 4, podTypeInt, 4, 2, 16)
	w.intProp(keyBuffersBlocks, 1)
	w.choiceProp(keyBuffersSize, choiceRange, 4, podTypeInt, size, size, 0x7fffffff)
	w.intProp(keyBuffersAlign, 16)
	w.intProp(keyBuffersDataType, 1<<dataMemFd)
	putBodySize(w)
	return w.b, nil
}

// frameCursor returns the cursor reported in the buffer's metas, if any.
func frameCursor(metas []native.Meta) *Cursor {
	for _, m := range metas {
		if m.Type != native.MetaCursor {
			continue
		}
		if c, ok := parseCursorMeta(m.Data); ok {
			return &c
		}
	}
	return nil
}
