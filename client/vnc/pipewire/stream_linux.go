//go:build pipewire && linux && !android && (amd64 || arm64)

package pipewire

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
	log "github.com/sirupsen/logrus"
)

const (
	libName     = "libpipewire-0.3.so.0"
	openTimeout = 10 * time.Second
	quitRetry   = 50 * time.Millisecond
	maxDim      = 16384

	// pw_stream_state values (pipewire/stream.h).
	stateError = -1

	// pw_stream_flags: AUTOCONNECT | MAP_BUFFERS.
	streamFlags = 1<<0 | 1<<2
	// pw_direction input: the stream consumes the node's output.
	directionInput = 0

	// spa_data_type values (spa/buffer/buffer.h) and chunk flag.
	dataMemPtr       = 1
	dataMemFd        = 2
	chunkFlagCorrupt = 1 << 1

	// Byte offsets into the C structs this file reads. They follow the layout
	// of struct spa_buffer, spa_data and spa_chunk on LP64.
	bufNDatas  = 4
	bufDatas   = 16
	dataType   = 0
	dataMax    = 20
	dataPtr    = 24
	dataChunk  = 32
	chunkOff   = 0
	chunkSize  = 4
	chunkStrd  = 8
	chunkFlags = 12
	pwBuffer   = 0

	// Slots in struct pw_stream_events, in pointer-sized units: the version
	// field takes the first.
	eventsVersion = 2
	slotState     = 2
	slotParam     = 5
	slotProcess   = 8
	eventsSlots   = 12
	hookSlots     = 6
)

type libpipewire struct {
	init           func(argc, argv uintptr)
	loopNew        func(props uintptr) uintptr
	loopGetLoop    func(l uintptr) uintptr
	loopRun        func(l uintptr) int32
	loopQuit       func(l uintptr) int32
	loopDestroy    func(l uintptr)
	contextNew     func(loop, props, userData uintptr) uintptr
	contextConnect func(ctx uintptr, fd int32, props, userData uintptr) uintptr
	contextDestroy func(ctx uintptr)
	coreDisconnect func(core uintptr) int32
	propertiesNew  func(key uintptr) uintptr
	propertiesSet  func(props uintptr, key, val *byte) int32
	streamNew      func(core uintptr, name *byte, props uintptr) uintptr
	streamDestroy  func(stream uintptr)
	streamListener func(stream, hook, events, data uintptr)
	streamConnect  func(stream uintptr, dir, target, flags uint32, params uintptr, n uint32) int32
	streamDequeue  func(stream uintptr) uintptr
	streamQueue    func(stream, buf uintptr) int32
	cbState        uintptr
	cbParam        uintptr
	cbProcess      uintptr
}

var (
	libOnce sync.Once
	libErr  error
	pw      libpipewire

	streamsMu sync.Mutex
	streams   = map[uintptr]*Stream{}
	nextID    uintptr
)

// Available reports whether libpipewire can be loaded on this host.
func Available() bool {
	return loadLibrary() == nil
}

func loadLibrary() error {
	libOnce.Do(func() {
		libErr = bindLibrary()
	})
	return libErr
}

func bindLibrary() error {
	lib, err := purego.Dlopen(libName, purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return fmt.Errorf("load %s: %w", libName, err)
	}
	symbols := []struct {
		name string
		fn   any
	}{
		{"pw_init", &pw.init},
		{"pw_main_loop_new", &pw.loopNew},
		{"pw_main_loop_get_loop", &pw.loopGetLoop},
		{"pw_main_loop_run", &pw.loopRun},
		{"pw_main_loop_quit", &pw.loopQuit},
		{"pw_main_loop_destroy", &pw.loopDestroy},
		{"pw_context_new", &pw.contextNew},
		{"pw_context_connect_fd", &pw.contextConnect},
		{"pw_context_destroy", &pw.contextDestroy},
		{"pw_core_disconnect", &pw.coreDisconnect},
		{"pw_properties_new", &pw.propertiesNew},
		{"pw_properties_set", &pw.propertiesSet},
		{"pw_stream_new", &pw.streamNew},
		{"pw_stream_destroy", &pw.streamDestroy},
		{"pw_stream_add_listener", &pw.streamListener},
		{"pw_stream_connect", &pw.streamConnect},
		{"pw_stream_dequeue_buffer", &pw.streamDequeue},
		{"pw_stream_queue_buffer", &pw.streamQueue},
	}
	for _, s := range symbols {
		addr, err := purego.Dlsym(lib, s.name)
		if err != nil {
			return fmt.Errorf("find %s in %s: %w", s.name, libName, err)
		}
		purego.RegisterFunc(s.fn, addr)
	}

	// Callbacks are never freed by purego, so they are made once, not per stream.
	pw.cbState = purego.NewCallback(onStateChanged)
	pw.cbParam = purego.NewCallback(onParamChanged)
	pw.cbProcess = purego.NewCallback(onProcess)

	pw.init(0, 0)
	return nil
}

// Stream is a running capture stream.
type Stream struct {
	id      uintptr
	handler func(Frame)
	ready   chan error
	done    chan struct{}

	closing   atomic.Bool
	closeOnce sync.Once

	// loopMu guards loop against being quit while it is being destroyed.
	loopMu sync.Mutex
	loop   uintptr

	errMu sync.Mutex
	err   error

	// Everything below is touched only by the loop goroutine, and the C side
	// keeps pointers into it, so it must stay reachable until teardown.
	context    uintptr
	core       uintptr
	stream     uintptr
	events     [eventsSlots]uintptr
	hook       [hookSlots]uintptr
	enumFormat []byte
	params     []uintptr
	format     videoFormat
	dmaWarned  bool
}

// Open connects to the PipeWire socket fd, reads video from node nodeID and
// calls handler for every frame, on a thread of the stream's own. Open takes
// ownership of fd and closes it on failure. It returns once the stream is
// connected, not once the first frame arrives.
func Open(fd int, nodeID uint32, handler func(Frame)) (*Stream, error) {
	if handler == nil {
		closeFD(fd)
		return nil, errors.New("pipewire: nil frame handler")
	}
	if err := loadLibrary(); err != nil {
		closeFD(fd)
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}

	s := &Stream{handler: handler, ready: make(chan error, 1), done: make(chan struct{})}
	streamsMu.Lock()
	nextID++
	s.id = nextID
	streams[s.id] = s
	streamsMu.Unlock()

	go s.run(fd, nodeID)

	select {
	case err := <-s.ready:
		if err != nil {
			<-s.done
			return nil, err
		}
		return s, nil
	case <-time.After(openTimeout):
		s.Close()
		return nil, errors.New("pipewire: timed out connecting the stream")
	}
}

// Done is closed once the stream has stopped, whether by Close or by an error.
func (s *Stream) Done() <-chan struct{} { return s.done }

// Err returns why the stream stopped, or nil after a normal Close.
func (s *Stream) Err() error {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.err
}

// Close stops the stream and waits for it to finish. Safe to call repeatedly.
func (s *Stream) Close() {
	s.closeOnce.Do(func() {
		s.closing.Store(true)
	})
	// A quit sent before the loop starts running is lost, so keep asking until
	// the loop goroutine has actually finished.
	for {
		s.quitLoop()
		select {
		case <-s.done:
			return
		case <-time.After(quitRetry):
		}
	}
}

func (s *Stream) quitLoop() {
	s.loopMu.Lock()
	defer s.loopMu.Unlock()
	if s.loop != 0 {
		pw.loopQuit(s.loop)
	}
}

func (s *Stream) fail(err error) {
	s.errMu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.errMu.Unlock()
	s.quitLoop()
}

func (s *Stream) run(fd int, nodeID uint32) {
	defer close(s.done)
	defer func() {
		streamsMu.Lock()
		delete(streams, s.id)
		streamsMu.Unlock()
	}()
	runtime.LockOSThread()

	if err := s.setup(fd, nodeID); err != nil {
		s.teardown()
		s.ready <- err
		return
	}
	s.ready <- nil
	if !s.closing.Load() {
		pw.loopRun(s.loop)
	}
	s.teardown()
}

func (s *Stream) setup(fd int, nodeID uint32) error {
	loop := pw.loopNew(0)
	if loop == 0 {
		closeFD(fd)
		return errors.New("pipewire: create main loop")
	}
	s.loopMu.Lock()
	s.loop = loop
	s.loopMu.Unlock()

	s.context = pw.contextNew(pw.loopGetLoop(loop), 0, 0)
	if s.context == 0 {
		closeFD(fd)
		return errors.New("pipewire: create context")
	}
	// The core owns fd from here on, success or not.
	s.core = pw.contextConnect(s.context, int32(fd), 0, 0)
	if s.core == 0 {
		return errors.New("pipewire: connect to the portal's socket")
	}

	props := pw.propertiesNew(0)
	for _, kv := range [][2]string{{"media.type", "Video"}, {"media.category", "Capture"}, {"media.role", "Screen"}} {
		pw.propertiesSet(props, cstr(kv[0]), cstr(kv[1]))
	}
	s.stream = pw.streamNew(s.core, cstr("netbird-vnc"), props)
	if s.stream == 0 {
		return errors.New("pipewire: create stream")
	}

	*(*uint32)(unsafe.Pointer(&s.events[0])) = eventsVersion
	s.events[slotState] = pw.cbState
	s.events[slotParam] = pw.cbParam
	s.events[slotProcess] = pw.cbProcess
	pw.streamListener(s.stream, uintptr(unsafe.Pointer(&s.hook)), uintptr(unsafe.Pointer(&s.events)), s.id)

	s.enumFormat = buildEnumFormat(maxDim, maxDim)
	s.params = []uintptr{uintptr(unsafe.Pointer(&s.enumFormat[0]))}
	if rc := pw.streamConnect(s.stream, directionInput, nodeID, streamFlags, uintptr(unsafe.Pointer(&s.params[0])), 1); rc < 0 {
		return fmt.Errorf("pipewire: connect stream to node %d: error %d", nodeID, rc)
	}
	return nil
}

func (s *Stream) teardown() {
	if s.stream != 0 {
		pw.streamDestroy(s.stream)
		s.stream = 0
	}
	if s.core != 0 {
		pw.coreDisconnect(s.core)
		s.core = 0
	}
	if s.context != 0 {
		pw.contextDestroy(s.context)
		s.context = 0
	}
	s.loopMu.Lock()
	if s.loop != 0 {
		pw.loopDestroy(s.loop)
		s.loop = 0
	}
	s.loopMu.Unlock()
}

func lookup(id uintptr) *Stream {
	streamsMu.Lock()
	defer streamsMu.Unlock()
	return streams[id]
}

func onStateChanged(data uintptr, _ int32, state int32, errMsg uintptr) {
	s := lookup(data)
	if s == nil || state != stateError {
		return
	}
	msg := "unknown error"
	if errMsg != 0 {
		msg = goString(errMsg)
	}
	s.fail(fmt.Errorf("pipewire: stream error: %s", msg))
}

func onParamChanged(data uintptr, id uint32, param uintptr) {
	s := lookup(data)
	if s == nil || id != paramFormat || param == 0 {
		return
	}
	size := *(*uint32)(unsafe.Pointer(param))
	if size > maxPodLen {
		s.fail(fmt.Errorf("pipewire: format pod of %d bytes", size))
		return
	}
	pod := unsafe.Slice((*byte)(unsafe.Pointer(param)), podHeaderLen+int(size))
	f, err := parseFormat(pod)
	if err != nil {
		s.fail(fmt.Errorf("pipewire: negotiated format: %w", err))
		return
	}
	s.format = f
	log.Infof("PipeWire stream negotiated %dx%d, pixel format %d", f.width, f.height, f.pixel)
}

func onProcess(data uintptr) {
	if s := lookup(data); s != nil {
		s.process()
	}
}

// process hands the newest buffer to the handler and returns it to PipeWire.
func (s *Stream) process() {
	b := pw.streamDequeue(s.stream)
	if b == 0 {
		return
	}
	defer pw.streamQueue(s.stream, b)
	if s.format.width == 0 {
		return
	}

	buf := *(*uintptr)(unsafe.Pointer(b + pwBuffer))
	if buf == 0 || *(*uint32)(unsafe.Pointer(buf + bufNDatas)) == 0 {
		return
	}
	d := *(*uintptr)(unsafe.Pointer(buf + bufDatas))
	typ := *(*uint32)(unsafe.Pointer(d + dataType))
	ptr := *(*uintptr)(unsafe.Pointer(d + dataPtr))
	chunk := *(*uintptr)(unsafe.Pointer(d + dataChunk))
	if ptr == 0 || chunk == 0 || (typ != dataMemFd && typ != dataMemPtr) {
		if !s.dmaWarned {
			s.dmaWarned = true
			log.Warnf("PipeWire buffer of type %d cannot be read from the CPU, frames are dropped", typ)
		}
		return
	}

	offset := *(*uint32)(unsafe.Pointer(chunk + chunkOff))
	size := *(*uint32)(unsafe.Pointer(chunk + chunkSize))
	stride := *(*int32)(unsafe.Pointer(chunk + chunkStrd))
	flags := *(*int32)(unsafe.Pointer(chunk + chunkFlags))
	maxSize := *(*uint32)(unsafe.Pointer(d + dataMax))
	if flags&chunkFlagCorrupt != 0 {
		return
	}
	need := uint64(stride) * uint64(s.format.height)
	if stride < int32(s.format.width*4) || uint64(offset)+need > uint64(maxSize) || uint64(size) < need {
		log.Debugf("PipeWire frame dropped: stride %d size %d offset %d max %d for %dx%d", stride, size, offset, maxSize, s.format.width, s.format.height)
		return
	}

	s.handler(Frame{
		Width:  s.format.width,
		Height: s.format.height,
		Stride: int(stride),
		Format: s.format.pixel,
		Data:   unsafe.Slice((*byte)(unsafe.Pointer(ptr+uintptr(offset))), int(need)),
	})
}

func cstr(s string) *byte {
	b := append([]byte(s), 0)
	return &b[0]
}

func goString(p uintptr) string {
	var out []byte
	for ; *(*byte)(unsafe.Pointer(p)) != 0 && len(out) < 1024; p++ {
		out = append(out, *(*byte)(unsafe.Pointer(p)))
	}
	return string(out)
}
