//go:build linux && !android && !(mips || mips64 || ppc64 || s390x)

package native

import (
	"fmt"
	"sync/atomic"
	"unsafe"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

// handle dispatches the events of the exported ClientNode proxy. Failures are
// reported to the server with a proxy error, as remote-node.c does, and
// returned so the core logs them.
func (s *Stream) handle(msg *Message) error {
	r, err := NewReader(msg.Payload)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	log.Tracef("pipewire: node event %d", msg.Opcode)

	switch msg.Opcode {
	case nodeEvTransport:
		err = s.onTransport(msg, r)
	case nodeEvSetParam, nodeEvEvent:
		return nil
	case nodeEvSetIO:
		err = s.onSetIO(r)
	case nodeEvCommand:
		err = s.onCommand(r)
	case nodeEvAddPort, nodeEvRemovePort:
		err = fmt.Errorf("adding or removing ports is not supported")
	case nodeEvPortSetParam:
		err = s.onPortSetParam(r)
	case nodeEvPortUseBuffers:
		err = s.onPortUseBuffers(r)
	case nodeEvPortSetIO:
		err = s.onPortSetIO(r)
	case nodeEvSetActivation:
		err = s.onSetActivation(msg, r)
	case nodeEvPortSetMixInfo:
		err = s.onPortSetMixInfo(r)
	default:
		return fmt.Errorf("unknown node event %d", msg.Opcode)
	}
	if err != nil {
		if perr := s.core.ProxyError(s.id, -int32(unix.EINVAL), err.Error()); perr != nil {
			log.Debugf("pipewire: report proxy error: %v", perr)
		}
	}
	return err
}

// releaseTransport tears down everything the server handed out for the node.
// The caller holds mu.
func (s *Stream) releaseTransport() {
	for id, t := range s.targets {
		_ = t.mem.Close()
		_ = unix.Close(t.fd)
		delete(s.targets, id)
	}
	for id, m := range s.mixes {
		s.clearMix(m)
		delete(s.mixes, id)
	}
	for id, m := range s.maps {
		_ = m.Close()
		delete(s.maps, id)
	}
	if s.act != nil {
		_ = s.act.Close()
		s.act = nil
	}
	s.retireLoopLocked()
	for _, fd := range []*int{&s.readfd, &s.writefd} {
		if *fd >= 0 {
			_ = unix.Close(*fd)
			*fd = -1
		}
	}
}

// retireLoopLocked stops the running data loop, if any, without waiting for
// it: the loop may need mu to finish its cycle. The loop closes the read fd it
// owns, so readfd is only forgotten here. The caller holds mu.
func (s *Stream) retireLoopLocked() {
	if s.loopStop < 0 {
		return
	}
	signalFD(s.loopStop)
	s.loopStop = -1
	s.readfd = -1
}

func (s *Stream) onTransport(msg *Message, r *Reader) error {
	ridx, err := r.Fd()
	if err != nil {
		return err
	}
	widx, err := r.Fd()
	if err != nil {
		return err
	}
	memid, err := r.Int()
	if err != nil {
		return err
	}
	off, err := r.Int()
	if err != nil {
		return err
	}
	size, err := r.Int()
	if err != nil {
		return err
	}
	readfd, writefd, err := takeTransportFDs(msg, ridx, widx)
	if err != nil {
		return err
	}
	act, err := mapActivation(s.core, memid, off, size)
	if err != nil {
		_ = unix.Close(readfd)
		_ = unix.Close(writefd)
		return err
	}
	// The stop eventfd comes before the transport is replaced, so a failure
	// leaves no new transport without a loop to own it.
	stop, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		_ = act.Close()
		_ = unix.Close(readfd)
		_ = unix.Close(writefd)
		return fmt.Errorf("create stop eventfd: %w", err)
	}

	// clean_transport: only a transport that was already set up is torn down.
	// The server sends the node's own activation before the first Transport,
	// and that target must survive it.
	if s.act != nil {
		s.releaseTransport()
	}
	s.prepared = false
	s.act = act
	s.readfd, s.writefd = readfd, writefd
	atomic.StoreUint32(&s.activation().ClientVersion, ActivationVersion)

	s.startLoop(stop)
	var m Msg
	m.PushStruct()
	m.Bool(true)
	m.Pop()
	return s.core.SendOn(s.id, nodeMethodSetActive, &m)
}

func (s *Stream) activation() *Activation {
	return (*Activation)(unsafe.Pointer(&s.act.Data[0]))
}

func (s *Stream) onSetIO(r *Reader) error {
	id, err := r.ID()
	if err != nil {
		return err
	}
	memid, err := r.Int()
	if err != nil {
		return err
	}
	off, err := r.Int()
	if err != nil {
		return err
	}
	size, err := r.Int()
	if err != nil {
		return err
	}
	if old := s.maps[id]; old != nil {
		_ = old.Close()
		delete(s.maps, id)
	}
	if uint32(memid) == spaIDInvalid {
		return nil
	}
	if id != ioTypeClock && id != ioTypePosition {
		return nil
	}
	// The window is read with atomics through the struct it holds, so its
	// offset must keep that struct's alignment.
	align := int32(unsafe.Alignof(IOClock{}))
	if id == ioTypePosition {
		align = int32(unsafe.Alignof(IOPosition{}))
	}
	if off < 0 || size <= 0 || off%align != 0 {
		return fmt.Errorf("io window %d+%d", off, size)
	}
	m, err := s.core.MapMem(uint32(memid), uint32(off), uint32(size))
	if err != nil {
		return err
	}
	s.maps[id] = m

	// impl_node_set_io publishes the driver the node follows in its own
	// activation record, so the driver schedules the node.
	if id == ioTypePosition && s.act != nil && int(size) >= int(unsafe.Sizeof(IOPosition{})) {
		pos := (*IOPosition)(unsafe.Pointer(&m.Data[0]))
		atomic.StoreUint32(&s.activation().ActiveDriverID, atomic.LoadUint32(&pos.Clock.ID))
	}
	return nil
}

func (s *Stream) onCommand(r *Reader) error {
	obj, err := r.Object()
	if err != nil {
		return err
	}
	if obj.Type != objectTypeCommandNode {
		return fmt.Errorf("unexpected command object type %d", obj.Type)
	}
	switch obj.ID {
	case commandStart:
		s.prepare()
		return s.sendNodeInfoUpdate()
	case commandPause, commandSuspend:
		s.unprepare()
	}
	return nil
}

// prepare is do_node_prepare: clear wakeups queued while the node was stopped,
// mark the node FINISHED, which tells the driver it can be scheduled, and
// start honouring its eventfd. The caller holds mu.
func (s *Stream) prepare() {
	if s.prepared || s.act == nil {
		return
	}
	drainEventfd(s.readfd)
	atomic.StoreUint32(&s.activation().Status, ActivationFinished)
	s.prepared = true
	log.Debugf("pipewire: node added to the graph")
}

// unprepare is do_node_unprepare: mark the node INACTIVE and, if a trigger was
// still pending for it, pass that on to the peers so the graph does not wait
// for a node that stopped. The caller holds mu.
func (s *Stream) unprepare() {
	if !s.prepared || s.act == nil {
		return
	}
	old := atomic.SwapUint32(&s.activation().Status, ActivationInactive)
	if old <= ActivationAwake {
		now := monotonicNS()
		for _, t := range s.targets {
			triggerTarget(t, now)
		}
	}
	s.prepared = false
	log.Debugf("pipewire: node removed from the graph")
}

func drainEventfd(fd int) {
	var b [8]byte
	for {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		if n, err := unix.Poll(fds, 0); err != nil || n == 0 {
			return
		}
		if n, err := unix.Read(fd, b[:]); err != nil || n != 8 {
			return
		}
	}
}

func (s *Stream) onPortSetMixInfo(r *Reader) error {
	if _, err := r.Int(); err != nil {
		return err
	}
	if _, err := r.Int(); err != nil {
		return err
	}
	mixID, err := r.Int()
	if err != nil {
		return err
	}
	peer, err := r.Int()
	if err != nil {
		return err
	}
	if uint32(peer) == spaIDInvalid {
		m, ok := s.mixes[mixID]
		if !ok {
			return fmt.Errorf("unknown mix %d", mixID)
		}
		s.clearMix(m)
		delete(s.mixes, mixID)
		return nil
	}
	if _, ok := s.mixes[mixID]; ok {
		return fmt.Errorf("mix %d exists", mixID)
	}
	s.mixes[mixID] = &mix{}
	return nil
}

func (s *Stream) mix(id int32) *mix {
	m := s.mixes[id]
	if m == nil && uint32(id) == spaIDInvalid {
		m = &mix{}
		s.mixes[id] = m
	}
	return m
}

func (s *Stream) clearMix(m *mix) {
	m.clearBuffers()
	if m.io != nil {
		_ = m.io.Close()
		m.io = nil
	}
}

func (m *mix) clearBuffers() {
	for _, b := range m.buffers {
		_ = b.meta.Close()
		for _, d := range b.planes {
			if d != nil {
				_ = d.Close()
			}
		}
	}
	m.buffers = nil
}

func (s *Stream) onPortSetParam(r *Reader) error {
	if _, err := r.Int(); err != nil {
		return err
	}
	if _, err := r.Int(); err != nil {
		return err
	}
	id, err := r.ID()
	if err != nil {
		return err
	}
	if _, err := r.Int(); err != nil {
		return err
	}
	raw, err := r.Pod()
	if err != nil {
		return err
	}
	if id != paramFormat {
		return nil
	}

	for _, m := range s.mixes {
		m.clearBuffers()
	}
	if isNonePod(raw) {
		s.format = nil
		return s.sendPortUpdate(nil)
	}
	if err := s.cfg.OnFormat(raw); err != nil {
		return fmt.Errorf("format rejected: %w", err)
	}
	bufParam, err := s.cfg.BuffersParam(raw)
	if err != nil {
		return fmt.Errorf("buffers param: %w", err)
	}
	s.format = append([]byte(nil), raw...)
	return s.sendPortUpdate([][]byte{raw, bufParam})
}

func isNonePod(raw []byte) bool {
	return len(raw) >= podHeader && le32At(raw, 4) == typeNone
}

func (s *Stream) onPortSetIO(r *Reader) error {
	if _, err := r.Int(); err != nil {
		return err
	}
	if _, err := r.Int(); err != nil {
		return err
	}
	mixID, err := r.Int()
	if err != nil {
		return err
	}
	id, err := r.ID()
	if err != nil {
		return err
	}
	memid, err := r.Int()
	if err != nil {
		return err
	}
	off, err := r.Int()
	if err != nil {
		return err
	}
	size, err := r.Int()
	if err != nil {
		return err
	}
	if id != ioTypeBuffers {
		return nil
	}
	m := s.mix(mixID)
	if m == nil {
		return fmt.Errorf("io for unknown mix %d", mixID)
	}
	if m.io != nil {
		_ = m.io.Close()
		m.io = nil
	}
	if uint32(memid) == spaIDInvalid {
		return nil
	}
	if off < 0 || off%int32(unsafe.Alignof(IOBuffers{})) != 0 || int(size) < int(unsafe.Sizeof(IOBuffers{})) {
		return fmt.Errorf("io buffers window %d+%d", off, size)
	}
	m.io, err = s.core.MapMem(uint32(memid), uint32(off), uint32(size))
	return err
}

func (s *Stream) onSetActivation(msg *Message, r *Reader) error {
	nodeID, err := r.Int()
	if err != nil {
		return err
	}
	sig, err := r.Fd()
	if err != nil {
		return err
	}
	memid, err := r.Int()
	if err != nil {
		return err
	}
	off, err := r.Int()
	if err != nil {
		return err
	}
	size, err := r.Int()
	if err != nil {
		return err
	}
	fd, err := msg.TakeFD(sig)
	if err != nil {
		return err
	}

	if uint32(memid) == spaIDInvalid {
		t, ok := s.targets[uint32(nodeID)]
		if !ok {
			if fd >= 0 {
				_ = unix.Close(fd)
			}
			return fmt.Errorf("no activation for node %d", nodeID)
		}
		_ = t.mem.Close()
		_ = unix.Close(t.fd)
		delete(s.targets, uint32(nodeID))
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		return nil
	}
	closeFD := func() {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}
	if fd < 0 || off < 0 || off%8 != 0 || int(size) < int(unsafe.Sizeof(Activation{})) {
		closeFD()
		return fmt.Errorf("bad activation for node %d", nodeID)
	}
	mem, err := s.core.MapMem(uint32(memid), uint32(off), uint32(size))
	if err != nil {
		closeFD()
		return err
	}
	if old, ok := s.targets[uint32(nodeID)]; ok {
		_ = old.mem.Close()
		_ = unix.Close(old.fd)
	}
	s.targets[uint32(nodeID)] = &target{id: uint32(nodeID), mem: mem, fd: fd}
	return nil
}

// takeTransportFDs claims the read and write eventfds of a Transport. Both
// must be present; on error neither stays claimed.
func takeTransportFDs(msg *Message, ridx, widx int64) (readfd, writefd int, err error) {
	readfd, err = msg.TakeFD(ridx)
	if err != nil {
		return -1, -1, err
	}
	writefd, err = msg.TakeFD(widx)
	if err != nil {
		if readfd >= 0 {
			_ = unix.Close(readfd)
		}
		return -1, -1, err
	}
	if readfd < 0 || writefd < 0 {
		for _, fd := range []int{readfd, writefd} {
			if fd >= 0 {
				_ = unix.Close(fd)
			}
		}
		return -1, -1, fmt.Errorf("transport without fds")
	}
	return readfd, writefd, nil
}

// mapActivation maps the node's activation record announced by a Transport.
func mapActivation(core *Core, memid, off, size int32) (*Mapping, error) {
	if int(size) < int(unsafe.Sizeof(Activation{})) || off < 0 || off%8 != 0 {
		return nil, fmt.Errorf("activation window %d+%d is not an activation record", off, size)
	}
	act, err := core.MapMem(uint32(memid), uint32(off), uint32(size))
	if err != nil {
		return nil, fmt.Errorf("map activation: %w", err)
	}
	return act, nil
}
