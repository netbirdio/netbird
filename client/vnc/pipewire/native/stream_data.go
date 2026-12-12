//go:build linux && !android && !(mips || mips64 || ppc64 || s390x)

package native

import (
	"encoding/binary"
	"fmt"
	"sync/atomic"
	"time"
	"unsafe"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

func le32At(b []byte, off int) uint32 { return binary.LittleEndian.Uint32(b[off:]) }

func alignUp8(n uint32) uint32 { return (n + 7) &^ 7 }

// onPortUseBuffers maps the buffers the server allocated, following
// client_node_port_use_buffers in remote-node.c. Each buffer has one block
// holding its metas followed by one spa_chunk per data plane; the data
// planes themselves are separate blocks referenced by id.
func (s *Stream) onPortUseBuffers(r *Reader) error {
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
	flags, err := r.Int()
	if err != nil {
		return err
	}
	n, err := r.Int()
	if err != nil {
		return err
	}
	if n < 0 || n > maxBuffers {
		return fmt.Errorf("%d buffers", n)
	}
	m := s.mix(mixID)
	if m == nil {
		return fmt.Errorf("buffers for unknown mix %d", mixID)
	}
	m.clearBuffers()
	if flags&1 != 0 {
		return fmt.Errorf("the server asked this client to allocate buffers")
	}

	bufs := make([]*buffer, 0, n)
	cleanup := func() {
		tmp := &mix{buffers: bufs}
		tmp.clearBuffers()
	}
	for range n {
		b, err := s.readBuffer(r)
		if err != nil {
			cleanup()
			return err
		}
		bufs = append(bufs, b)
	}
	m.buffers = bufs
	if len(bufs) > 0 {
		metas := make([]string, 0, len(bufs[0].metas))
		for _, mt := range bufs[0].metas {
			metas = append(metas, fmt.Sprintf("%d:%d", mt.Type, len(mt.Data)))
		}
		log.Debugf("pipewire: %d buffers on mix %d, metas (type:size) %v", len(bufs), mixID, metas)
	}
	return nil
}

func (s *Stream) readBuffer(r *Reader) (*buffer, error) {
	memid, err := r.Int()
	if err != nil {
		return nil, err
	}
	off, err := r.Int()
	if err != nil {
		return nil, err
	}
	size, err := r.Int()
	if err != nil {
		return nil, err
	}
	nMetas, err := r.Int()
	if err != nil {
		return nil, err
	}
	if nMetas < 0 || nMetas > maxMetas || off < 0 || size <= 0 {
		return nil, fmt.Errorf("buffer window %d+%d with %d metas", off, size, nMetas)
	}
	metaSizes := make([]uint32, nMetas)
	metaTypes := make([]uint32, nMetas)
	for i := range metaSizes {
		typ, err := r.ID()
		if err != nil {
			return nil, err
		}
		metaTypes[i] = typ
		sz, err := r.Int()
		if err != nil {
			return nil, err
		}
		if sz < 0 {
			return nil, fmt.Errorf("meta size %d", sz)
		}
		metaSizes[i] = uint32(sz)
	}
	nDatas, err := r.Int()
	if err != nil {
		return nil, err
	}
	if nDatas < 0 || nDatas > maxDatas {
		return nil, fmt.Errorf("%d data planes", nDatas)
	}

	meta, err := s.core.MapMem(uint32(memid), uint32(off), uint32(size))
	if err != nil {
		return nil, err
	}
	b := &buffer{meta: meta}

	var used uint32
	for i, sz := range metaSizes {
		if uint64(used)+uint64(sz) > uint64(size) {
			_ = meta.Close()
			return nil, fmt.Errorf("metas overflow the %d byte buffer block", size)
		}
		b.metas = append(b.metas, Meta{Type: metaTypes[i], Data: meta.Data[used : used+sz : used+sz]})
		used += alignUp8(sz)
		if uint64(used) > uint64(size) {
			_ = meta.Close()
			return nil, fmt.Errorf("metas overflow the %d byte buffer block", size)
		}
	}
	if uint64(used)+uint64(chunkSize)*uint64(nDatas) > uint64(size) {
		_ = meta.Close()
		return nil, fmt.Errorf("chunks overflow the %d byte buffer block", size)
	}
	b.chunks = meta.Data[used : used+chunkSize*uint32(nDatas)]

	for range nDatas {
		d, err := s.readData(r)
		if err != nil {
			_ = meta.Close()
			for _, m := range b.planes {
				_ = m.Close()
			}
			return nil, err
		}
		b.planes = append(b.planes, d)
	}
	return b, nil
}

func (s *Stream) readData(r *Reader) (*Mapping, error) {
	typ, err := r.ID()
	if err != nil {
		return nil, err
	}
	ref, err := r.Int()
	if err != nil {
		return nil, err
	}
	if _, err := r.Int(); err != nil { // flags
		return nil, err
	}
	mapoff, err := r.Int()
	if err != nil {
		return nil, err
	}
	maxsize, err := r.Int()
	if err != nil {
		return nil, err
	}
	if typ != dataMemID {
		return nil, fmt.Errorf("data plane of type %d is not supported", typ)
	}
	if mapoff < 0 || maxsize <= 0 {
		return nil, fmt.Errorf("data window %d+%d", mapoff, maxsize)
	}
	blk, ok := s.core.Mem(uint32(ref))
	if !ok {
		return nil, fmt.Errorf("unknown buffer memory %d", ref)
	}
	if blk.Type != memTypeMemFd {
		return nil, fmt.Errorf("buffer memory %d has type %d", ref, blk.Type)
	}
	return s.core.MapMem(uint32(ref), uint32(mapoff), uint32(maxsize))
}

// signalFD writes 1 to an eventfd.
func signalFD(fd int) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], 1)
	if _, err := unix.Write(fd, b[:]); err != nil {
		log.Debugf("pipewire: eventfd write: %v", err)
	}
}

func monotonicNS() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Sec)*uint64(time.Second) + uint64(ts.Nsec)
}

// startLoop launches the data goroutine for the current transport. The caller
// holds mu.
func (s *Stream) startLoop() error {
	stop, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		return fmt.Errorf("create stop eventfd: %w", err)
	}
	s.loopStop = stop
	s.loopWG.Add(1)
	go s.dataLoop(s.readfd, stop)
	return nil
}

// dataLoop is node_on_fd_events: block on the node's eventfd and run one
// graph cycle per wakeup.
// The loop owns readfd and stopfd and closes them when it returns.
func (s *Stream) dataLoop(readfd, stopfd int) {
	defer s.loopWG.Done()
	defer s.endLoop(readfd, stopfd)
	for {
		fds := []unix.PollFd{
			{Fd: int32(readfd), Events: unix.POLLIN},
			{Fd: int32(stopfd), Events: unix.POLLIN},
		}
		if _, err := unix.Poll(fds, -1); err != nil {
			if err == unix.EINTR {
				continue
			}
			s.loopFailed(readfd, fmt.Errorf("poll wakeup descriptor: %w", err))
			return
		}
		if fds[1].Revents != 0 {
			return
		}
		if ev := fds[0].Revents; ev&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			s.loopFailed(readfd, fmt.Errorf("wakeup descriptor reported events %#x", ev))
			return
		}
		if fds[0].Revents&unix.POLLIN == 0 {
			continue
		}
		var b [8]byte
		if n, err := unix.Read(readfd, b[:]); err != nil || n != 8 {
			continue
		}
		nsec := monotonicNS()
		if n := binary.LittleEndian.Uint64(b[:]); n > 1 {
			log.Debugf("pipewire: stream missed %d wakeups", n-1)
		}
		s.process(nsec, readfd)
	}
}

// endLoop releases what a data loop owned. Taking mu first means a retiring
// caller, which signals stopfd under mu, never writes to a closed fd.
func (s *Stream) endLoop(readfd, stopfd int) {
	s.mu.Lock()
	if s.loopStop == stopfd {
		s.loopStop = -1
		s.readfd = -1
	}
	s.mu.Unlock()
	_ = unix.Close(readfd)
	_ = unix.Close(stopfd)
}

// loopFailed ends the stream with err when the loop that stopped on readfd is
// the active one. A loop whose Transport was replaced, or that stops because
// the stream is closing, ends quietly.
func (s *Stream) loopFailed(readfd int, err error) {
	s.mu.Lock()
	if s.closed || s.readfd != readfd {
		s.mu.Unlock()
		return
	}
	if s.closeErr == nil {
		s.closeErr = fmt.Errorf("pipewire: data loop: %w", err)
	}
	s.mu.Unlock()
	// Close waits for this loop to return, so it runs on its own goroutine.
	go func() { _ = s.Close() }()
}

// process is process_node for an exported node with one input port.
func (s *Stream) process(nsec uint64, readfd int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.act == nil || s.readfd != readfd || !s.prepared {
		return
	}
	a := s.activation()
	if !atomic.CompareAndSwapUint32(&a.Status, ActivationTriggered, ActivationAwake) {
		return
	}
	a.AwakeTime = nsec

	for _, m := range s.mixes {
		s.processMix(m)
	}
	atomic.StoreInt32(&a.State[0].Status, StatusNeedData|StatusHaveData)

	end := monotonicNS()
	wasAwake := atomic.CompareAndSwapUint32(&a.Status, ActivationAwake, ActivationFinished)
	a.FinishTime = end
	if !wasAwake {
		return
	}
	for _, t := range s.targets {
		triggerTarget(t, end)
	}
}

// processMix is impl_node_process_input: consume a buffer the producer
// published, then hand the io area back asking for more data. The consumed
// buffer's id goes back in the io area, which is how the producer gets the
// buffer for reuse; without it the pool drains and the producer ends up
// rewriting buffers it still believes are in flight.
func (s *Stream) processMix(m *mix) {
	if m.io == nil {
		return
	}
	io := (*IOBuffers)(unsafe.Pointer(&m.io.Data[0]))
	status := atomic.LoadInt32(&io.Status)
	recycle := spaIDInvalid
	if status == StatusHaveData {
		if id := io.BufferID; int64(id) < int64(len(m.buffers)) {
			s.deliver(m.buffers[id])
			recycle = id
		}
	}
	if status != StatusNeedData || io.BufferID == spaIDInvalid {
		io.BufferID = recycle
		atomic.StoreInt32(&io.Status, StatusNeedData)
	}
}

func (s *Stream) deliver(b *buffer) {
	if len(b.planes) == 0 || len(b.chunks) < chunkSize {
		return
	}
	data := b.planes[0].Data
	if len(data) == 0 {
		return
	}
	// spa_chunk: the offset is taken modulo the plane size and the size is
	// clamped to it. What remains must still fit after the offset.
	off := uint64(le32At(b.chunks, 0)) % uint64(len(data))
	size := min(uint64(le32At(b.chunks, 4)), uint64(len(data)))
	if size > uint64(len(data))-off {
		log.Debugf("pipewire: chunk %d+%d outside a %d byte buffer", off, size, len(data))
		return
	}
	s.cfg.OnFrame(Frame{
		Metas:  b.metas,
		Data:   data[off : off+size],
		Stride: int32(le32At(b.chunks, 8)),
		Flags:  int32(le32At(b.chunks, 12)),
	})
}

// triggerTarget is trigger_target_v1 and _v0 from private.h: drop the peer's
// pending count and, when it reaches zero, mark it triggered and wake it.
func triggerTarget(t *target, nsec uint64) {
	a := (*Activation)(unsafe.Pointer(&t.mem.Data[0]))
	pending := atomic.AddInt32(&a.State[0].Pending, -1)
	if pending != 0 {
		return
	}
	if atomic.LoadUint32(&a.ServerVersion) < 1 {
		atomic.StoreUint32(&a.Status, ActivationTriggered)
	} else if !atomic.CompareAndSwapUint32(&a.Status, ActivationNotTriggered, ActivationTriggered) {
		return
	}
	a.SignalTime = nsec
	signalFD(t.fd)
}
