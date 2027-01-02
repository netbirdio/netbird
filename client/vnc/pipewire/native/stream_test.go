//go:build linux && !android && !(mips || mips64 || ppc64 || s390x)

package native

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// The fake daemon below replays the conversation a real PipeWire 1.6 server
// holds with a pw_stream capture client. Message layouts follow
// src/modules/module-client-node/protocol-native.c; the order and field values
// were taken from a protocol dump of libpipewire capturing a portal stream.

type memfd struct {
	fd   int
	data []byte
}

func newMemfd(t *testing.T, size int) *memfd {
	t.Helper()
	fd, err := unix.MemfdCreate("nbtest", unix.MFD_CLOEXEC)
	require.NoError(t, err)
	require.NoError(t, unix.Ftruncate(fd, int64(size)))
	data, err := unix.Mmap(fd, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	require.NoError(t, err)
	t.Cleanup(func() { _ = unix.Munmap(data); _ = unix.Close(fd) })
	return &memfd{fd: fd, data: data}
}

func (m *memfd) activation() *Activation { return (*Activation)(unsafe.Pointer(&m.data[0])) }

func newEventfd(t *testing.T) int {
	t.Helper()
	fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	require.NoError(t, err)
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}

func readEventfd(fd int) (uint64, bool) {
	var b [8]byte
	n, err := unix.Read(fd, b[:])
	if err != nil || n != 8 {
		return 0, false
	}
	return binary.LittleEndian.Uint64(b[:]), true
}

// eventfdReadable reports whether fd has a wakeup nobody has read yet. It runs
// inside waitFor predicates, which require.Eventually calls on another
// goroutine, so a poll failure is reported with assert rather than require.
func eventfdReadable(t *testing.T, fd int) bool {
	t.Helper()
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(fds, 0)
		if err == unix.EINTR {
			continue
		}
		assert.NoError(t, err, "poll eventfd")
		return err == nil && n > 0
	}
}

func writeEventfd(t *testing.T, fd int) {
	t.Helper()
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], 1)
	_, err := unix.Write(fd, b[:])
	require.NoError(t, err)
}

// nodeServer is the daemon half of a client-node conversation.
type nodeServer struct {
	*fakeServer
	nodeProxy uint32
	nodeID    int32

	act     *memfd
	readfd  int // we write here to wake the client
	writefd int
}

// barrier returns once the client has handled everything sent before it:
// events are processed in order, so its answer to a Ping proves it. Other
// client messages that arrive meanwhile are discarded.
func (s *nodeServer) barrier(t *testing.T) {
	t.Helper()
	var ping Msg
	ping.PushStruct()
	ping.Int(77)
	ping.Int(1234)
	ping.Pop()
	s.send(coreProxyID, coreEventPing, &ping)
	for {
		m := s.recv()
		if m.ID == coreProxyID && m.Opcode == coreMethodPong {
			return
		}
	}
}

func (s *nodeServer) sendCore(op uint8, m *Msg) { s.send(coreProxyID, op, m) }

func (s *nodeServer) sendNode(op uint8, m *Msg) { s.send(s.nodeProxy, op, m) }

func (s *nodeServer) addMem(id int32, fd int, flags int32) {
	var m Msg
	m.PushStruct()
	m.Int(id)
	m.ID(memTypeMemFd)
	m.Fd(m.AddFd(fd))
	m.Int(flags)
	m.Pop()
	s.sendCore(coreEventAddMem, &m)
}

func (s *nodeServer) setActivation(nodeID int32, signalfd int, memid, off, size int32) {
	var m Msg
	m.PushStruct()
	m.Int(nodeID)
	m.Fd(m.AddFd(signalfd))
	m.Int(memid)
	m.Int(off)
	m.Int(size)
	m.Pop()
	s.sendNode(nodeEvSetActivation, &m)
}

func (s *nodeServer) boundProps(id, global int32) {
	var m Msg
	m.PushStruct()
	m.Int(id)
	m.Int(global)
	writeProps(&m.Builder, Props{{"node.name", "nbtest"}})
	m.Pop()
	s.sendCore(coreEventBoundProps, &m)
}

func (s *nodeServer) transport(readfd, writefd int, memid, off, size int32) {
	var m Msg
	m.PushStruct()
	// The real server sends the write end first in the fd table; the order
	// of the Fd pods, not of the table, decides which is which.
	w := m.AddFd(writefd)
	r := m.AddFd(readfd)
	m.Fd(r)
	m.Fd(w)
	m.Int(memid)
	m.Int(off)
	m.Int(size)
	m.Pop()
	s.sendNode(nodeEvTransport, &m)
}

func (s *nodeServer) setIO(id uint32, memid, off, size int32) {
	var m Msg
	m.PushStruct()
	m.ID(id)
	m.Int(memid)
	m.Int(off)
	m.Int(size)
	m.Pop()
	s.sendNode(nodeEvSetIO, &m)
}

func (s *nodeServer) portSetMixInfo(mixID, peerID int32) {
	var m Msg
	m.PushStruct()
	m.Int(0)
	m.Int(0)
	m.Int(mixID)
	m.Int(peerID)
	writeProps(&m.Builder, nil)
	m.Pop()
	s.sendNode(nodeEvPortSetMixInfo, &m)
}

func (s *nodeServer) portSetParam(id uint32, param []byte) {
	var m Msg
	m.PushStruct()
	m.Int(0)
	m.Int(0)
	m.ID(id)
	m.Int(0)
	m.Pod(param)
	m.Pop()
	s.sendNode(nodeEvPortSetParam, &m)
}

func (s *nodeServer) portSetIO(mixID int32, id uint32, memid, off, size int32) {
	var m Msg
	m.PushStruct()
	m.Int(0)
	m.Int(0)
	m.Int(mixID)
	m.ID(id)
	m.Int(memid)
	m.Int(off)
	m.Int(size)
	m.Pop()
	s.sendNode(nodeEvPortSetIO, &m)
}

type metaSpec struct {
	typ  uint32
	size int32
}

type bufSpec struct {
	metaMem  int32
	metaOff  int32
	dataMem  int32
	dataSize int32
	// metas defaults to one 8 byte Busy meta.
	metas []metaSpec
}

func (s *nodeServer) portUseBuffers(mixID int32, bufs []bufSpec) {
	var m Msg
	m.PushStruct()
	m.Int(0)
	m.Int(0)
	m.Int(mixID)
	m.Int(0) // flags: the server allocated, the client does not
	m.Int(int32(len(bufs)))
	for _, b := range bufs {
		metas := b.metas
		if metas == nil {
			metas = []metaSpec{{7, 8}} // Busy
		}
		size := int32(16) // one chunk
		for _, ms := range metas {
			size += (ms.size + 7) &^ 7
		}
		m.Int(b.metaMem)
		m.Int(b.metaOff)
		m.Int(size)
		m.Int(int32(len(metas)))
		for _, ms := range metas {
			m.ID(ms.typ)
			m.Int(ms.size)
		}
		m.Int(1) // one data block
		m.ID(4)  // SPA_DATA_MemId
		m.Int(b.dataMem)
		m.Int(0xb)
		m.Int(0)
		m.Int(b.dataSize)
	}
	m.Pop()
	s.sendNode(nodeEvPortUseBuffers, &m)
}

func (s *nodeServer) startCommand() { s.nodeCommand(commandStart) }

func (s *nodeServer) nodeCommand(id uint32) {
	var m Msg
	m.PushStruct()
	m.PushObject(196610, id) // Spa:Pod:Object:Command:Node
	m.Pop()
	m.Pop()
	s.sendNode(nodeEvCommand, &m)
}

func formatPod(w, h uint32) []byte {
	var b Builder
	b.PushObject(0x40003, paramFormat)
	b.Prop(1, 0)
	b.ID(2) // video
	b.Prop(2, 0)
	b.ID(1) // raw
	b.Prop(0x20001, 0)
	b.ID(8) // BGRx
	b.Prop(0x20003, 0)
	b.Rectangle(w, h)
	b.Prop(0x20004, 0)
	b.Fraction(30, 1)
	b.Pop()
	return b.Bytes()
}

func enumFormatPod() []byte {
	var b Builder
	b.PushObject(0x40003, paramEnumFormat)
	b.Prop(1, 0)
	b.ID(2)
	b.Prop(2, 0)
	b.ID(1)
	b.Prop(0x20001, 0)
	b.PushChoice(choiceEnum, 0)
	b.ID(8)
	b.ID(8)
	b.ID(7)
	b.Pop()
	b.Prop(0x20003, 0)
	b.PushChoice(choiceRange, 0)
	b.Rectangle(1920, 1080)
	b.Rectangle(1, 1)
	b.Rectangle(8192, 8192)
	b.Pop()
	b.Pop()
	return b.Bytes()
}

func buffersPod(size int32) []byte {
	var b Builder
	b.PushObject(0x40004, paramBuffers)
	b.Prop(1, 0)
	b.Int(4)
	b.Prop(2, 0)
	b.Int(1)
	b.Prop(3, 0)
	b.Int(size)
	b.Pop()
	return b.Bytes()
}

// startStream builds a Core and a Stream against a fake daemon and consumes
// the CreateObject request; handshakeNode completes the transport and the
// SetActive exchange.
func startStream(t *testing.T, cfg Config) (*Stream, *nodeServer, *[]Frame, *sync.Mutex) {
	t.Helper()
	uc, srv := newPair(t)
	core, err := NewCore(uc, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = core.Close() })
	srv.handshake()

	var mu sync.Mutex
	var frames []Frame
	cfg.OnFrame = func(f Frame) {
		mu.Lock()
		defer mu.Unlock()
		f.Data = append([]byte(nil), f.Data...)
		frames = append(frames, f)
	}
	if cfg.EnumFormats == nil {
		cfg.EnumFormats = [][]byte{enumFormatPod()}
	}
	if cfg.BuffersParam == nil {
		cfg.BuffersParam = func([]byte) ([]byte, error) { return buffersPod(4096), nil }
	}
	if cfg.OnFormat == nil {
		cfg.OnFormat = func([]byte) error { return nil }
	}

	st, err := NewStream(core, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	ns := &nodeServer{fakeServer: srv, nodeID: 61}
	create := srv.recv()
	require.Equal(t, uint32(coreProxyID), create.ID)
	require.Equal(t, uint8(coreMethodCreateObject), create.Opcode)
	r, err := NewReader(create.Payload)
	require.NoError(t, err)
	factory, _ := r.String()
	typ, _ := r.String()
	require.Equal(t, "client-node", factory)
	require.Equal(t, TypeClientNode, typ)
	ns.nodeProxy = 2
	return st, ns, &frames, &mu
}

// handshakeNode plays the server's activation setup and waits for SetActive.
func (s *nodeServer) handshakeNode(t *testing.T) {
	t.Helper()
	s.prepareTransport(t)
	s.transport(s.readfd, s.writefd, 0, 0, int32(unsafe.Sizeof(Activation{})))

	act := s.recv()
	require.Equal(t, s.nodeProxy, act.ID)
	require.Equal(t, uint8(nodeMethodSetActive), act.Opcode)
	r, err := NewReader(act.Payload)
	require.NoError(t, err)
	active, err := r.Bool()
	require.NoError(t, err)
	assert.True(t, active)

	s.setIO(ioTypeClock, 0, int32(unsafe.Offsetof(Activation{}.Position)), int32(unsafe.Sizeof(IOClock{})))
	s.setIO(ioTypePosition, 0, int32(unsafe.Offsetof(Activation{}.Position)), int32(unsafe.Sizeof(IOPosition{})))
	s.barrier(t)
}

// prepareTransport plays everything the server sends before Transport: it
// consumes the node and port updates, shares the activation block as mem 0 and
// sends the node's own activation.
func (s *nodeServer) prepareTransport(t *testing.T) {
	t.Helper()
	upd := s.recv()
	require.Equal(t, s.nodeProxy, upd.ID)
	require.Equal(t, uint8(nodeMethodUpdate), upd.Opcode)
	pu := s.recv()
	require.Equal(t, s.nodeProxy, pu.ID)
	require.Equal(t, uint8(nodeMethodPortUpdate), pu.Opcode)

	s.act = newMemfd(t, int(unsafe.Sizeof(Activation{})))
	// A node starts out INACTIVE until its owner adds it to the graph.
	s.act.activation().Status = ActivationInactive
	s.readfd = newEventfd(t)
	s.writefd = newEventfd(t)

	s.addMem(0, s.act.fd, 3)
	s.setActivation(s.nodeID, newEventfd(t), 0, 0, int32(unsafe.Sizeof(Activation{})))
	s.boundProps(int32(s.nodeProxy), s.nodeID)
}

// proxyErrors sends a barrier and returns the proxy ids named by the Core
// Errors the client sent before answering it, which is how the client reports
// an event it rejected.
func (s *nodeServer) proxyErrors(t *testing.T) []uint32 {
	t.Helper()
	var ping Msg
	ping.PushStruct()
	ping.Int(77)
	ping.Int(1234)
	ping.Pop()
	s.send(coreProxyID, coreEventPing, &ping)
	var ids []uint32
	for {
		m := s.recv()
		if m.ID != coreProxyID {
			continue
		}
		switch m.Opcode {
		case coreMethodPong:
			return ids
		case coreMethodError:
			r, err := NewReader(m.Payload)
			require.NoError(t, err)
			id, err := r.Int()
			require.NoError(t, err)
			ids = append(ids, uint32(id))
		}
	}
}

func TestStreamExportsNodeAndPort(t *testing.T) {
	cfg := Config{Props: Props{{"media.type", "Video"}, {"node.name", "nbtest"}}}
	_, ns, _, _ := startStream(t, cfg)

	upd := ns.recv()
	assert.Equal(t, uint32(2), upd.ID)
	assert.Equal(t, uint8(nodeMethodUpdate), upd.Opcode)
	r, err := NewReader(upd.Payload)
	require.NoError(t, err)
	mask, err := r.Int()
	require.NoError(t, err)
	assert.Equal(t, int32(3), mask, "PW_CLIENT_NODE_UPDATE_PARAMS|INFO")
	n, err := r.Int()
	require.NoError(t, err)
	assert.Equal(t, int32(1), n, "one EnumFormat param")
	_, err = r.Pod()
	require.NoError(t, err)
	info, err := r.Struct()
	require.NoError(t, err)
	maxIn, _ := info.Int()
	maxOut, _ := info.Int()
	assert.Equal(t, [2]int32{1, 0}, [2]int32{maxIn, maxOut}, "a capture node has one input port and no outputs")
	changeMask, _ := info.Long()
	assert.Equal(t, int64(7), changeMask, "FLAGS|PROPS|PARAMS")
	_, _ = info.Long()
	props, err := readProps(info)
	require.NoError(t, err)
	assert.Equal(t, "Video", props.Get("media.type"))

	pu := ns.recv()
	assert.Equal(t, uint8(nodeMethodPortUpdate), pu.Opcode)
	pr, err := NewReader(pu.Payload)
	require.NoError(t, err)
	dir, _ := pr.Int()
	port, _ := pr.Int()
	pmask, _ := pr.Int()
	np, _ := pr.Int()
	assert.Equal(t, [4]int32{0, 0, 3, 2}, [4]int32{dir, port, pmask, np},
		"input port 0, params EnumFormat and IO(Buffers)")
}

func TestStreamAnswersTransportWithSetActive(t *testing.T) {
	_, ns, _, _ := startStream(t, Config{})
	ns.handshakeNode(t)
}

func TestStreamNegotiatesFormatAndBuffers(t *testing.T) {
	formats := make(chan []byte, 1)
	st, ns, _, _ := startStream(t, Config{OnFormat: func(f []byte) error {
		formats <- append([]byte(nil), f...)
		return nil
	}})
	ns.handshakeNode(t)
	ns.portSetMixInfo(0, 60)

	ns.portSetParam(paramFormat, formatPod(1280, 800))
	pu := ns.recv()
	require.Equal(t, uint8(nodeMethodPortUpdate), pu.Opcode, "a Format change is reported back with a PortUpdate")
	assert.Equal(t, formatPod(1280, 800), <-formats, "OnFormat sees the Format pod unchanged")

	r, err := NewReader(pu.Payload)
	require.NoError(t, err)
	for range 3 {
		_, _ = r.Int()
	}
	n, err := r.Int()
	require.NoError(t, err)
	var ids []uint32
	for range n {
		raw, err := r.Pod()
		require.NoError(t, err)
		ids = append(ids, parseObjectID(t, raw))
	}
	assert.Contains(t, ids, uint32(paramFormat), "the port now offers its Format")
	assert.Contains(t, ids, uint32(paramBuffers), "and the Buffers it can take")
	_ = st
}

func parseObjectID(t *testing.T, raw []byte) uint32 {
	t.Helper()
	require.GreaterOrEqual(t, len(raw), 16)
	return binary.LittleEndian.Uint32(raw[12:])
}

func TestStreamRejectedFormatIsReported(t *testing.T) {
	_, ns, _, _ := startStream(t, Config{OnFormat: func([]byte) error { return assert.AnError }})
	ns.handshakeNode(t)

	ns.portSetParam(paramFormat, formatPod(640, 480))
	// A Format the application refuses is answered with a protocol Error on
	// the node proxy, as pw_proxy_errorf does for a failed set_param.
	msg := ns.recv()
	assert.Equal(t, uint32(coreProxyID), msg.ID)
	assert.Equal(t, uint8(coreMethodError), msg.Opcode)
}

// deliver runs the data path: the server publishes a buffer in the IO area and
// wakes the client through the transport eventfd.
type pipeline struct {
	ns     *nodeServer
	io     *memfd
	bufs   []*memfd
	metas  *memfd
	target *memfd
	tfd    int
}

func setupPipeline(t *testing.T, ns *nodeServer, nBufs int, dataSize int) *pipeline {
	t.Helper()
	p := &pipeline{ns: ns, io: newMemfd(t, 4096), metas: newMemfd(t, 4096)}

	ns.portSetMixInfo(0, 60)
	ns.portSetParam(paramFormat, formatPod(32, 32))
	ns.recv() // PortUpdate answering the Format

	ns.addMem(1, p.metas.fd, 3)
	specs := make([]bufSpec, nBufs)
	for i := range nBufs {
		d := newMemfd(t, dataSize)
		p.bufs = append(p.bufs, d)
		ns.addMem(int32(2+i), d.fd, 3)
		specs[i] = bufSpec{metaMem: 1, metaOff: int32(i * 32), dataMem: int32(2 + i), dataSize: int32(dataSize)}
	}
	ns.portUseBuffers(0, specs)

	ns.addMem(int32(2+nBufs), p.io.fd, 3)
	ns.portSetIO(0, ioTypeBuffers, int32(2+nBufs), 0, int32(unsafe.Sizeof(IOBuffers{})))
	(*IOBuffers)(unsafe.Pointer(&p.io.data[0])).BufferID = spaIDInvalid

	// The driver is a peer the client must wake once it is done.
	p.target = newMemfd(t, int(unsafe.Sizeof(Activation{})))
	p.tfd = newEventfd(t)
	p.target.activation().State[0].Required = 1
	p.target.activation().State[0].Pending = 1
	p.target.activation().ServerVersion = 1
	ns.addMem(int32(3+nBufs), p.target.fd, 3)
	ns.setActivation(60, p.tfd, int32(3+nBufs), 0, int32(unsafe.Sizeof(Activation{})))

	ns.startCommand()
	ns.barrier(t)
	return p
}

func (p *pipeline) publish(t *testing.T, bufID uint32, payload []byte, stride int32) {
	t.Helper()
	d := p.bufs[bufID]
	copy(d.data, payload)
	// The chunk follows the metas in the buffer's meta block (one 8 byte Busy
	// meta here): offset, size, stride, flags.
	chunk := p.metas.data[int(bufID)*32+8:]
	binary.LittleEndian.PutUint32(chunk[0:], 0)
	binary.LittleEndian.PutUint32(chunk[4:], uint32(len(payload)))
	binary.LittleEndian.PutUint32(chunk[8:], uint32(stride))
	binary.LittleEndian.PutUint32(chunk[12:], 0)

	io := (*IOBuffers)(unsafe.Pointer(&p.io.data[0]))
	atomic.StoreInt32(&io.Status, StatusHaveData)
	io.BufferID = bufID

	act := p.ns.act.activation()
	atomic.StoreUint32(&act.Status, ActivationTriggered)
	writeEventfd(t, p.ns.readfd)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	require.Eventually(t, cond, 5*time.Second, 5*time.Millisecond, what)
}

func TestStreamDeliversFramesAndTriggersPeers(t *testing.T) {
	_, ns, frames, mu := startStream(t, Config{})
	ns.handshakeNode(t)
	p := setupPipeline(t, ns, 3, 4096)

	payload := []byte("frame payload bytes")
	p.publish(t, 1, payload, 128)

	waitFor(t, "frame delivered", func() bool { mu.Lock(); defer mu.Unlock(); return len(*frames) == 1 })
	mu.Lock()
	f := (*frames)[0]
	mu.Unlock()
	assert.Equal(t, payload, f.Data, "frame data is the chunk window of the buffer's data block")
	assert.Equal(t, int32(128), f.Stride)

	// Waking the peer is the last step of the cycle, so once its eventfd is
	// readable every field the cycle writes has been written.
	waitFor(t, "peer woken", func() bool { return eventfdReadable(t, p.tfd) })

	io := (*IOBuffers)(unsafe.Pointer(&p.io.data[0]))
	assert.Equal(t, StatusNeedData, atomic.LoadInt32(&io.Status), "the io area asks for more data")
	assert.Equal(t, uint32(1), io.BufferID, "the consumed buffer is handed back for reuse, as pw_stream_queue_buffer does")

	act := ns.act.activation()
	assert.Equal(t, ActivationFinished, atomic.LoadUint32(&act.Status), "process_node ends with AWAKE -> FINISHED")
	assert.NotZero(t, act.AwakeTime)
	assert.GreaterOrEqual(t, act.FinishTime, act.AwakeTime)

	// trigger_target_v1: the driver's pending count dropped to zero, so its
	// status became TRIGGERED and its eventfd was written.
	ta := p.target.activation()
	assert.Equal(t, int32(0), atomic.LoadInt32(&ta.State[0].Pending))
	assert.Equal(t, ActivationTriggered, atomic.LoadUint32(&ta.Status))
	n, ok := readEventfd(p.tfd)
	assert.True(t, ok)
	assert.Equal(t, uint64(1), n)
}

func TestStreamIgnoresWakeupWithoutTrigger(t *testing.T) {
	_, ns, frames, mu := startStream(t, Config{})
	ns.handshakeNode(t)
	p := setupPipeline(t, ns, 2, 4096)

	// The activation status is not TRIGGERED, so process_node's CAS fails and
	// the wakeup is ignored: no frame and no peer trigger.
	atomic.StoreUint32(&ns.act.activation().Status, ActivationNotTriggered)
	writeEventfd(t, ns.readfd)
	waitFor(t, "first wakeup read", func() bool { return !eventfdReadable(t, ns.readfd) })
	// The loop reads the next wakeup only once it has finished with the first,
	// so once the second is read the first has been fully handled.
	writeEventfd(t, ns.readfd)
	waitFor(t, "second wakeup read", func() bool { return !eventfdReadable(t, ns.readfd) })

	mu.Lock()
	assert.Empty(t, *frames)
	mu.Unlock()
	assert.Equal(t, int32(1), atomic.LoadInt32(&p.target.activation().State[0].Pending))
}

func TestStreamSkipsIOStatusThatIsNotHaveData(t *testing.T) {
	_, ns, frames, mu := startStream(t, Config{})
	ns.handshakeNode(t)
	p := setupPipeline(t, ns, 2, 4096)

	io := (*IOBuffers)(unsafe.Pointer(&p.io.data[0]))
	atomic.StoreInt32(&io.Status, StatusOK)
	atomic.StoreUint32(&ns.act.activation().Status, ActivationTriggered)
	writeEventfd(t, ns.readfd)

	waitFor(t, "peers triggered", func() bool {
		return atomic.LoadInt32(&p.target.activation().State[0].Pending) == 0
	})
	mu.Lock()
	assert.Empty(t, *frames, "no data means no frame, but the graph must still advance")
	mu.Unlock()
}

func TestStreamRejectsBufferIDOutOfRange(t *testing.T) {
	_, ns, frames, mu := startStream(t, Config{})
	ns.handshakeNode(t)
	p := setupPipeline(t, ns, 2, 4096)

	p.publish(t, 0, []byte("x"), 1)
	waitFor(t, "first frame", func() bool { mu.Lock(); defer mu.Unlock(); return len(*frames) == 1 })
	// The first cycle hands the io area back before it wakes the peer, so
	// once the peer is woken the area is free to publish the next id in.
	waitFor(t, "first cycle finished", func() bool { return eventfdReadable(t, p.tfd) })
	_, _ = readEventfd(p.tfd)

	io := (*IOBuffers)(unsafe.Pointer(&p.io.data[0]))
	io.BufferID = 99
	atomic.StoreInt32(&io.Status, StatusHaveData)
	atomic.StoreUint32(&ns.act.activation().Status, ActivationTriggered)
	atomic.StoreInt32(&p.target.activation().State[0].Pending, 1)
	writeEventfd(t, ns.readfd)

	waitFor(t, "second cycle finished", func() bool {
		return atomic.LoadInt32(&p.target.activation().State[0].Pending) == 0
	})
	mu.Lock()
	assert.Len(t, *frames, 1, "a buffer id the server never announced must not be dereferenced")
	mu.Unlock()
	assert.Equal(t, spaIDInvalid, io.BufferID, "the cycle saw id 99 and handed back no buffer")
}

func TestStreamRejectsChunkOutsideTheBuffer(t *testing.T) {
	_, ns, frames, mu := startStream(t, Config{})
	ns.handshakeNode(t)
	p := setupPipeline(t, ns, 1, 256)

	// A chunk claiming more bytes than the data block holds: a hostile or
	// broken peer must not make the client read out of bounds.
	chunk := p.metas.data[8:]
	binary.LittleEndian.PutUint32(chunk[0:], 200)
	binary.LittleEndian.PutUint32(chunk[4:], 4096)
	io := (*IOBuffers)(unsafe.Pointer(&p.io.data[0]))
	io.BufferID = 0
	atomic.StoreInt32(&io.Status, StatusHaveData)
	atomic.StoreUint32(&ns.act.activation().Status, ActivationTriggered)
	writeEventfd(t, ns.readfd)

	waitFor(t, "cycle finished", func() bool {
		return atomic.LoadInt32(&p.target.activation().State[0].Pending) == 0
	})
	mu.Lock()
	assert.Empty(t, *frames)
	mu.Unlock()
}

// spa_chunk takes its offset modulo the plane size and clamps its size to the
// plane: offset 256 of a 256 byte plane is offset 0.
func TestStreamNormalizesChunkOffsetAndSize(t *testing.T) {
	_, ns, frames, mu := startStream(t, Config{})
	ns.handshakeNode(t)
	p := setupPipeline(t, ns, 1, 256)

	copy(p.bufs[0].data, "abcd")
	chunk := p.metas.data[8:]
	binary.LittleEndian.PutUint32(chunk[0:], 256)
	binary.LittleEndian.PutUint32(chunk[4:], 1000)
	binary.LittleEndian.PutUint32(chunk[8:], 4)
	io := (*IOBuffers)(unsafe.Pointer(&p.io.data[0]))
	atomic.StoreInt32(&io.Status, StatusHaveData)
	io.BufferID = 0
	atomic.StoreUint32(&ns.act.activation().Status, ActivationTriggered)
	writeEventfd(t, ns.readfd)

	waitFor(t, "cycle finished", func() bool {
		return atomic.LoadInt32(&p.target.activation().State[0].Pending) == 0
	})
	mu.Lock()
	defer mu.Unlock()
	require.Len(t, *frames, 1)
	assert.Len(t, (*frames)[0].Data, 256, "the whole plane, read from its start")
	assert.Equal(t, []byte("abcd"), (*frames)[0].Data[:4])
}

func TestStreamCloseStopsTheDataLoop(t *testing.T) {
	st, ns, _, _ := startStream(t, Config{})
	ns.handshakeNode(t)

	require.NoError(t, st.Close())
	select {
	case <-st.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Done not closed after Close")
	}
	assert.NoError(t, st.Close(), "Close is idempotent")
}

func TestStreamEndsWhenTheCoreDies(t *testing.T) {
	st, ns, _, _ := startStream(t, Config{})
	ns.handshakeNode(t)

	require.NoError(t, ns.conn.Close())
	select {
	case <-st.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("stream outlived its connection")
	}
	assert.Error(t, st.Err())
}

func TestActivationSizeMatchesServerSetActivation(t *testing.T) {
	// The real daemon announces activation blocks of 2312 bytes; a client
	// whose struct disagrees would read other nodes' fields.
	assert.Equal(t, 2312, int(unsafe.Sizeof(Activation{})))
}

func TestStreamKeepsTargetsSentBeforeTransport(t *testing.T) {
	// A real daemon sends SetActivation for the node's own activation record
	// ahead of the Transport event. The target must still be there to be
	// removed again later, as the server does when relinking.
	_, ns, _, _ := startStream(t, Config{})
	ns.handshakeNode(t)

	ns.setActivation(ns.nodeID, -1, -1, 0, 0)

	var ping Msg
	ping.PushStruct()
	ping.Int(1)
	ping.Int(2)
	ping.Pop()
	ns.send(coreProxyID, coreEventPing, &ping)
	for {
		m := ns.recv()
		require.NotEqual(t, uint8(coreMethodError), m.Opcode,
			"removing the own target failed: it was dropped when the transport arrived")
		if m.Opcode == coreMethodPong {
			return
		}
	}
}

func TestStreamStartAddsTheNodeToTheGraph(t *testing.T) {
	// do_node_prepare: when the node starts running it marks its activation
	// FINISHED, the state the driver needs before it will schedule it. A node
	// left INACTIVE is skipped by every cycle.
	_, ns, _, _ := startStream(t, Config{})
	ns.handshakeNode(t)
	act := ns.act.activation()
	require.Equal(t, ActivationInactive, atomic.LoadUint32(&act.Status), "precondition")

	// Wakeups queued while the node was stopped are discarded on start.
	writeEventfd(t, ns.readfd)
	ns.startCommand()
	ns.barrier(t)

	assert.Equal(t, ActivationFinished, atomic.LoadUint32(&act.Status))
	_, stale := readEventfd(ns.readfd)
	assert.False(t, stale, "the eventfd is cleared when the node is added to the graph")
}

func TestStreamPauseTakesTheNodeOutOfTheGraph(t *testing.T) {
	// do_node_unprepare: status goes INACTIVE and, when a trigger was
	// pending, the peers are triggered so the graph is not left waiting for a
	// node that stopped.
	_, ns, _, _ := startStream(t, Config{})
	ns.handshakeNode(t)
	p := setupPipeline(t, ns, 2, 4096)
	act := ns.act.activation()
	atomic.StoreUint32(&act.Status, ActivationNotTriggered)

	ns.nodeCommand(1) // Pause
	ns.barrier(t)

	assert.Equal(t, ActivationInactive, atomic.LoadUint32(&act.Status))
	assert.Equal(t, int32(0), atomic.LoadInt32(&p.target.activation().State[0].Pending),
		"a pending trigger is passed on to the peers")
}

func TestStreamWakeupBeforeStartIsIgnored(t *testing.T) {
	_, ns, frames, mu := startStream(t, Config{})
	ns.handshakeNode(t)
	atomic.StoreUint32(&ns.act.activation().Status, ActivationTriggered)
	writeEventfd(t, ns.readfd)
	waitFor(t, "first wakeup read", func() bool { return !eventfdReadable(t, ns.readfd) })
	// The loop reads the next wakeup only once it has finished with the first,
	// so once the second is read the first has been fully handled.
	writeEventfd(t, ns.readfd)
	waitFor(t, "second wakeup read", func() bool { return !eventfdReadable(t, ns.readfd) })

	mu.Lock()
	assert.Empty(t, *frames)
	mu.Unlock()
	assert.Equal(t, ActivationTriggered, atomic.LoadUint32(&ns.act.activation().Status),
		"a node that is not in the graph must not consume the trigger")
}

func TestStreamDeliversBufferMetasWithTheFrame(t *testing.T) {
	// A compositor in cursor metadata mode attaches the cursor to each buffer
	// as a meta. The frame callback must see it, with the type, in the order
	// the server declared them and with each meta aligned to 8 bytes.
	_, ns, frames, mu := startStream(t, Config{})
	ns.handshakeNode(t)

	p := &pipeline{ns: ns, io: newMemfd(t, 4096), metas: newMemfd(t, 4096)}
	ns.portSetMixInfo(0, 60)
	ns.portSetParam(paramFormat, formatPod(32, 32))
	ns.recv()
	ns.addMem(1, p.metas.fd, 3)
	d := newMemfd(t, 4096)
	p.bufs = append(p.bufs, d)
	ns.addMem(2, d.fd, 3)
	ns.portUseBuffers(0, []bufSpec{{metaMem: 1, metaOff: 0, dataMem: 2, dataSize: 4096,
		metas: []metaSpec{{7, 8}, {5, 28}}}})
	ns.addMem(3, p.io.fd, 3)
	ns.portSetIO(0, ioTypeBuffers, 3, 0, int32(unsafe.Sizeof(IOBuffers{})))
	(*IOBuffers)(unsafe.Pointer(&p.io.data[0])).BufferID = spaIDInvalid
	ns.startCommand()
	ns.barrier(t)

	// Busy at 0..8, Cursor at 8..36 (padded to 40), chunk after at 40.
	copy(p.metas.data[8:], []byte("cursor-meta-bytes-0123456789"))
	binary.LittleEndian.PutUint32(p.metas.data[40:], 0)
	binary.LittleEndian.PutUint32(p.metas.data[44:], 4)
	binary.LittleEndian.PutUint32(p.metas.data[48:], 16)
	copy(d.data, "data")
	io := (*IOBuffers)(unsafe.Pointer(&p.io.data[0]))
	io.BufferID = 0
	atomic.StoreInt32(&io.Status, StatusHaveData)
	atomic.StoreUint32(&ns.act.activation().Status, ActivationTriggered)
	writeEventfd(t, ns.readfd)

	waitFor(t, "frame", func() bool { mu.Lock(); defer mu.Unlock(); return len(*frames) == 1 })
	mu.Lock()
	f := (*frames)[0]
	mu.Unlock()
	assert.Equal(t, []byte("data"), f.Data)
	require.Len(t, f.Metas, 2)
	assert.Equal(t, uint32(7), f.Metas[0].Type)
	assert.Equal(t, uint32(5), f.Metas[1].Type)
	assert.Equal(t, []byte("cursor-meta-bytes-0123456789"), f.Metas[1].Data)
}

func TestStreamOffersMetaParams(t *testing.T) {
	meta := func() []byte {
		var b Builder
		b.PushObject(0x40005, paramMeta)
		b.Prop(1, 0)
		b.ID(5)
		b.Prop(2, 0)
		b.Int(1000)
		b.Pop()
		return b.Bytes()
	}()
	_, ns, _, _ := startStream(t, Config{MetaParams: [][]byte{meta}})
	upd := ns.recv()
	require.Equal(t, uint8(nodeMethodUpdate), upd.Opcode)
	pu := ns.recv()
	r, err := NewReader(pu.Payload)
	require.NoError(t, err)
	for range 3 {
		_, _ = r.Int()
	}
	n, err := r.Int()
	require.NoError(t, err)
	var ids []uint32
	for range n {
		raw, err := r.Pod()
		require.NoError(t, err)
		ids = append(ids, parseObjectID(t, raw))
	}
	assert.Contains(t, ids, uint32(paramMeta), "the port advertises the Meta param, so the producer allocates the cursor meta")
}

// The server may answer CreateObject before the request call has returned in
// the client. An event dispatched in that window must already address the
// node by its proxy id: a reply on id 0 would be a Core Error instead.
func TestStreamEventsRightAfterCreateUseTheNodeID(t *testing.T) {
	uc, srv := newPair(t)
	core, err := NewCore(uc, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = core.Close() })
	srv.handshake()

	// Holding the send lock parks NewStream inside CreateObject, after the
	// handler is registered but before the request has gone out.
	core.conn.sendMu.Lock()
	locked := true
	unlock := func() {
		if locked {
			locked = false
			core.conn.sendMu.Unlock()
		}
	}
	t.Cleanup(unlock)

	created := make(chan *Stream, 1)
	go func() {
		st, err := NewStream(core, Config{
			EnumFormats:  [][]byte{enumFormatPod()},
			BuffersParam: func([]byte) ([]byte, error) { return buffersPod(4096), nil },
			OnFormat:     func([]byte) error { return nil },
			OnFrame:      func(Frame) {},
		})
		if err != nil {
			created <- nil
			return
		}
		created <- st
	}()
	ns := &nodeServer{fakeServer: srv, nodeProxy: 2}
	waitFor(t, "handler registered", func() bool {
		core.mu.Lock()
		defer core.mu.Unlock()
		return core.handlers[ns.nodeProxy] != nil
	})

	// AddPort is refused, and the refusal names the proxy it came from.
	var m Msg
	m.PushStruct()
	m.Int(0)
	m.Int(0)
	m.Pop()
	seq, err := srv.conn.Send(ns.nodeProxy, nodeEvAddPort, m.Bytes(), nil)
	require.NoError(t, err)
	waitFor(t, "event dispatched", func() bool {
		core.mu.Lock()
		defer core.mu.Unlock()
		return core.recvSeq == seq
	})
	// The handler builds its refusal right after dispatch and then waits for
	// the send lock; give it time to get there.
	time.Sleep(50 * time.Millisecond)
	unlock()

	var errIDs []uint32
	for len(errIDs) == 0 {
		msg := srv.recv()
		if msg.ID != coreProxyID || msg.Opcode != coreMethodError {
			continue
		}
		r, err := NewReader(msg.Payload)
		require.NoError(t, err)
		id, err := r.Int()
		require.NoError(t, err)
		errIDs = append(errIDs, uint32(id))
	}
	assert.Equal(t, []uint32{ns.nodeProxy}, errIDs, "the refusal must name the node proxy")
	st := <-created
	require.NotNil(t, st)
	t.Cleanup(func() { _ = st.Close() })
}

// nonblockingPipe returns a pipe whose read end reports EOF once every copy of
// the write end, including any the client received, is closed.
func nonblockingPipe(t *testing.T) (r, w int) {
	t.Helper()
	var p [2]int
	require.NoError(t, unix.Pipe2(p[:], unix.O_CLOEXEC|unix.O_NONBLOCK))
	t.Cleanup(func() { _ = unix.Close(p[0]) })
	return p[0], p[1]
}

// assertAllWritersClosed closes the test's write end and checks that no other
// copy of it is still open in the process.
func assertAllWritersClosed(t *testing.T, r, w int, what string) {
	t.Helper()
	require.NoError(t, unix.Close(w))
	var b [1]byte
	n, err := unix.Read(r, b[:])
	assert.NoError(t, err, "%s: the client still holds the fd it was sent", what)
	assert.Equal(t, 0, n, "%s: expected EOF", what)
}

func (s *nodeServer) transportIdx(fds []int, ridx, widx int64, memid, off, size int32) {
	var m Msg
	m.PushStruct()
	for _, fd := range fds {
		m.AddFd(fd)
	}
	m.Fd(ridx)
	m.Fd(widx)
	m.Int(memid)
	m.Int(off)
	m.Int(size)
	m.Pop()
	s.sendNode(nodeEvTransport, &m)
}

// A Transport the client rejects must not keep the fds it claimed, and the
// same fd table entry must not serve as both ends: releasing the transport
// would close that number twice.
func TestStreamRejectedTransportReleasesItsFds(t *testing.T) {
	actSize := int32(unsafe.Sizeof(Activation{}))
	tests := []struct {
		name  string
		send  func(ns *nodeServer, w1, w2 int)
		pipes int
	}{
		{
			name:  "activation window too small",
			pipes: 2,
			send:  func(ns *nodeServer, w1, w2 int) { ns.transport(w1, w2, 0, 0, 8) },
		},
		{
			name:  "activation window unaligned",
			pipes: 2,
			// A full-size window in a block with room for it, so only the
			// offset's alignment is wrong.
			send: func(ns *nodeServer, w1, w2 int) { ns.transport(w1, w2, 7, 4, actSize) },
		},
		{
			name:  "unknown activation memory",
			pipes: 2,
			send:  func(ns *nodeServer, w1, w2 int) { ns.transport(w1, w2, 42, 0, actSize) },
		},
		{
			name:  "no write fd",
			pipes: 1,
			send: func(ns *nodeServer, w1, _ int) {
				ns.transportIdx([]int{w1}, 0, int64(spaIDInvalid), 0, 0, actSize)
			},
		},
		{
			name:  "one fd for both ends",
			pipes: 1,
			send: func(ns *nodeServer, w1, _ int) {
				ns.transportIdx([]int{w1}, 0, 0, 0, 0, actSize)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ns, _, _ := startStream(t, Config{})
			ns.prepareTransport(t)
			ns.addMem(7, newMemfd(t, int(actSize)+8).fd, 3)

			r1, w1 := nonblockingPipe(t)
			r2, w2 := -1, -1
			if tt.pipes == 2 {
				r2, w2 = nonblockingPipe(t)
			}
			tt.send(ns, w1, w2)

			assert.Equal(t, []uint32{ns.nodeProxy}, ns.proxyErrors(t), "the transport must be refused")
			assertAllWritersClosed(t, r1, w1, "first fd")
			if r2 >= 0 {
				assertAllWritersClosed(t, r2, w2, "second fd")
			}
		})
	}
}

// Shared io areas are read with atomics through the struct they hold, so a
// window whose offset breaks that struct's alignment is refused.
func TestStreamRejectsUnalignedIOWindows(t *testing.T) {
	_, ns, _, _ := startStream(t, Config{})
	ns.handshakeNode(t)

	area := newMemfd(t, 8192)
	ns.addMem(5, area.fd, 3)

	// Offset 2 breaks the alignment on every target, including 386 where these
	// structs align to 4.
	ns.setIO(ioTypePosition, 5, 2, int32(unsafe.Sizeof(IOPosition{})))
	assert.Equal(t, []uint32{ns.nodeProxy}, ns.proxyErrors(t), "unaligned position window")

	ns.setIO(ioTypeClock, 5, 2, int32(unsafe.Sizeof(IOClock{})))
	assert.Equal(t, []uint32{ns.nodeProxy}, ns.proxyErrors(t), "unaligned clock window")

	ns.portSetMixInfo(0, 60)
	ns.portSetIO(0, ioTypeBuffers, 5, 2, int32(unsafe.Sizeof(IOBuffers{})))
	assert.Equal(t, []uint32{ns.nodeProxy}, ns.proxyErrors(t), "unaligned io buffers window")

	ns.setIO(ioTypePosition, 5, 8, int32(unsafe.Sizeof(IOPosition{})))
	ns.portSetIO(0, ioTypeBuffers, 5, 4, int32(unsafe.Sizeof(IOBuffers{})))
	assert.Empty(t, ns.proxyErrors(t), "aligned windows are accepted")
}

// rawBuffer is one buffer descriptor of port_use_buffers, sent as given.
type rawBuffer struct {
	off, size int32
	nMetas    int32
	metas     []metaSpec
	nDatas    int32
}

func (s *nodeServer) portUseRawBuffer(b rawBuffer) {
	var m Msg
	m.PushStruct()
	m.Int(0)
	m.Int(0)
	m.Int(0) // mix
	m.Int(0) // flags
	m.Int(1)
	m.Int(1) // meta memory
	m.Int(b.off)
	m.Int(b.size)
	m.Int(b.nMetas)
	for _, ms := range b.metas {
		m.ID(ms.typ)
		m.Int(ms.size)
	}
	m.Int(b.nDatas)
	for range b.nDatas {
		m.ID(4)
		m.Int(2)
		m.Int(0xb)
		m.Int(0)
		m.Int(4096)
	}
	m.Pop()
	s.sendNode(nodeEvPortUseBuffers, &m)
}

// Buffer descriptors come from the server and are checked before anything is
// mapped or sliced: each malformed one is refused with a proxy error.
func TestStreamRejectsMalformedBufferDescriptors(t *testing.T) {
	busy := []metaSpec{{7, 8}}
	tests := []struct {
		name string
		buf  rawBuffer
	}{
		{"negative meta count", rawBuffer{off: 0, size: 64, nMetas: -1, nDatas: 1}},
		{"too many metas", rawBuffer{off: 0, size: 64, nMetas: maxMetas + 1, nDatas: 1}},
		{"negative offset", rawBuffer{off: -8, size: 64, nMetas: 1, metas: busy, nDatas: 1}},
		{"empty block", rawBuffer{off: 0, size: 0, nMetas: 1, metas: busy, nDatas: 1}},
		{"negative meta size", rawBuffer{off: 0, size: 64, nMetas: 1, metas: []metaSpec{{7, -8}}, nDatas: 1}},
		{"negative data count", rawBuffer{off: 0, size: 64, nMetas: 1, metas: busy, nDatas: -1}},
		{"too many data planes", rawBuffer{off: 0, size: 64, nMetas: 1, metas: busy, nDatas: maxDatas + 1}},
		{"metas overflow the block", rawBuffer{off: 0, size: 16, nMetas: 1, metas: []metaSpec{{7, 24}}, nDatas: 1}},
		{"chunks overflow the block", rawBuffer{off: 0, size: 24, nMetas: 1, metas: busy, nDatas: 2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ns, _, _ := startStream(t, Config{})
			ns.handshakeNode(t)
			ns.portSetMixInfo(0, 60)
			ns.portSetParam(paramFormat, formatPod(32, 32))
			ns.recv()
			ns.addMem(1, newMemfd(t, 4096).fd, 3)
			ns.addMem(2, newMemfd(t, 4096).fd, 3)

			ns.portUseRawBuffer(tt.buf)
			assert.Equal(t, []uint32{ns.nodeProxy}, ns.proxyErrors(t), "the descriptor must be refused")
		})
	}

	t.Run("well formed", func(t *testing.T) {
		_, ns, _, _ := startStream(t, Config{})
		ns.handshakeNode(t)
		ns.portSetMixInfo(0, 60)
		ns.portSetParam(paramFormat, formatPod(32, 32))
		ns.recv()
		ns.addMem(1, newMemfd(t, 4096).fd, 3)
		ns.addMem(2, newMemfd(t, 4096).fd, 3)

		ns.portUseRawBuffer(rawBuffer{off: 0, size: 24, nMetas: 1, metas: busy, nDatas: 1})
		assert.Empty(t, ns.proxyErrors(t), "a descriptor within its block is accepted")
	})
}

func (s *nodeServer) coreError(id int32, text string) {
	var m Msg
	m.PushStruct()
	m.Int(id)
	m.Int(0)
	m.Int(-int32(unix.EPERM))
	m.String(text)
	m.Pop()
	s.send(coreProxyID, coreEventError, &m)
}

// libpipewire puts a stream into its error state when the server reports an
// error on the stream's node, so the stream must end with the server's reason
// rather than wait for frames that will not come.
func TestStreamEndsOnServerErrorForItsNode(t *testing.T) {
	st, ns, _, _ := startStream(t, Config{})
	ns.handshakeNode(t)

	// An error on the core proxy itself, such as a failed ping, is not fatal.
	ns.coreError(coreProxyID, "unrelated")
	ns.barrier(t)
	select {
	case <-st.Done():
		t.Fatal("an error on the core proxy ended the stream")
	default:
	}

	ns.coreError(int32(ns.nodeProxy), "target node not found")
	select {
	case <-st.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("stream did not end after a server error on its node")
	}
	assert.ErrorContains(t, st.Err(), "target node not found")
}

// A wakeup descriptor that hangs up leaves the node with no way to run a
// cycle. The stream must end and say why instead of going quiet.
func TestStreamEndsWhenItsWakeupDescriptorHangsUp(t *testing.T) {
	st, ns, _, _ := startStream(t, Config{})
	ns.prepareTransport(t)
	r, w := nonblockingPipe(t)
	ns.transport(r, ns.writefd, 0, 0, int32(unsafe.Sizeof(Activation{})))
	act := ns.recv()
	require.Equal(t, uint8(nodeMethodSetActive), act.Opcode)

	require.NoError(t, unix.Close(w))
	select {
	case <-st.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("stream did not end after its wakeup descriptor hung up")
	}
	assert.ErrorContains(t, st.Err(), "wakeup")
}

// Close called while another Close is still releasing the stream must not
// return before that cleanup has finished.
func TestStreamConcurrentCloseWaitsForCleanup(t *testing.T) {
	st, ns, _, _ := startStream(t, Config{})
	ns.handshakeNode(t)

	// An extra count stands in for a data loop that has not exited yet, so the
	// first Close stays inside its cleanup until the test lets it go.
	st.loopWG.Add(1)
	var release sync.Once
	releaseLoop := func() { release.Do(st.loopWG.Done) }
	t.Cleanup(releaseLoop)

	first := make(chan struct{})
	go func() {
		_ = st.Close()
		close(first)
	}()
	waitFor(t, "first Close marked the stream closed", func() bool {
		st.mu.Lock()
		defer st.mu.Unlock()
		return st.closed
	})

	second := make(chan struct{})
	go func() {
		_ = st.Close()
		close(second)
	}()
	select {
	case <-second:
		t.Error("second Close returned while the first was still cleaning up")
	case <-first:
		t.Error("first Close returned before its data loop exited")
	case <-time.After(100 * time.Millisecond):
	}

	releaseLoop()
	for _, ch := range []chan struct{}{first, second} {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatal("Close did not return after cleanup could finish")
		}
	}
	select {
	case <-st.Done():
	default:
		t.Error("Close returned before the stream finished closing")
	}
}

// A node the server destroys without reporting an error ends the stream, or the
// last frame would stay up for good.
func TestStreamEndsWhenTheServerRemovesItsNode(t *testing.T) {
	st, ns, _, _ := startStream(t, Config{})
	ns.handshakeNode(t)

	var m Msg
	m.PushStruct()
	m.Int(int32(ns.nodeProxy))
	m.Pop()
	ns.send(coreProxyID, coreEventRemoveID, &m)

	select {
	case <-st.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("stream stayed open after its node was removed")
	}
	assert.ErrorIs(t, st.Err(), errNodeRemoved)
}

// A removal that arrives while Close is still waiting for the data loop must
// stop Close from destroying an id the server already freed.
func TestStreamRemovalDuringCloseSkipsDestroy(t *testing.T) {
	st, ns, _, _ := startStream(t, Config{})
	ns.handshakeNode(t)

	st.loopWG.Add(1)
	release := sync.OnceFunc(st.loopWG.Done)
	t.Cleanup(release)
	closed := make(chan error, 1)
	go func() { closed <- st.Close() }()
	require.Eventually(t, func() bool {
		st.mu.Lock()
		defer st.mu.Unlock()
		return st.closed
	}, 5*time.Second, time.Millisecond)

	st.removedByServer()
	release()
	require.NoError(t, <-closed)

	st.mu.Lock()
	defer st.mu.Unlock()
	assert.True(t, st.nodeRemoved, "the removal must be recorded so Close skips DestroyObject")
	assert.NoError(t, st.closeErr, "a closed stream reports no error")
}
