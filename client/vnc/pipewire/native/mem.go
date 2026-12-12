//go:build linux && !android && !(mips || mips64 || ppc64 || s390x)

package native

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// Shared memory handed out by the server with Core AddMem, translated from
// src/pipewire/mem.c (PipeWire, MIT licensed).

// memTypeMemFd is SPA_DATA_MemFd, the only block type this client maps.
const memTypeMemFd = 2

// MemBlock is a block of shared memory announced by the server.
type MemBlock struct {
	ID    uint32
	Type  uint32
	Flags uint32

	fd int
}

func (b *MemBlock) closeFD() {
	if b.fd >= 0 {
		_ = unix.Close(b.fd)
		b.fd = -1
	}
}

func (c *Core) onAddMem(msg *Message, r *Reader) error {
	id, err := r.Int()
	if err != nil {
		return err
	}
	typ, err := r.ID()
	if err != nil {
		return err
	}
	idx, err := r.Fd()
	if err != nil {
		return err
	}
	flags, err := r.Int()
	if err != nil {
		return err
	}
	fd, err := msg.TakeFD(idx)
	if err != nil {
		return err
	}
	if fd < 0 {
		return fmt.Errorf("%w: AddMem without an fd", ErrProtocol)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if old, ok := c.mem[uint32(id)]; ok {
		old.closeFD()
	}
	c.mem[uint32(id)] = &MemBlock{ID: uint32(id), Type: typ, Flags: uint32(flags), fd: fd}
	return nil
}

func (c *Core) onRemoveMem(r *Reader) error {
	id, err := r.Int()
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if b, ok := c.mem[uint32(id)]; ok {
		b.closeFD()
		delete(c.mem, uint32(id))
	}
	return nil
}

// Mem returns the block the server announced under id.
func (c *Core) Mem(id uint32) (*MemBlock, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b, ok := c.mem[id]
	return b, ok
}

// Mapping is a mapped window of a MemBlock.
type Mapping struct {
	// Data is the requested window.
	Data []byte

	raw []byte
}

// MapMem maps size bytes at offset of block id read-write, as
// pw_mempool_map_id does. The window may start at any offset; the mapping
// itself is page aligned. The block's descriptor is used under mu, so a
// concurrent RemoveMem or teardown cannot close it, and the number be reused,
// while it is mapped.
func (c *Core) MapMem(id, offset, size uint32) (*Mapping, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b, ok := c.mem[id]
	if !ok {
		return nil, fmt.Errorf("unknown memory block %d", id)
	}
	if b.Type != memTypeMemFd {
		return nil, fmt.Errorf("memory block %d has unsupported type %d", id, b.Type)
	}
	if size == 0 {
		return nil, fmt.Errorf("empty mapping of block %d", id)
	}

	var st unix.Stat_t
	if err := unix.Fstat(b.fd, &st); err != nil {
		return nil, fmt.Errorf("stat block %d: %w", id, err)
	}
	// Mapping past the end of the file would fault on first access.
	if int64(offset)+int64(size) > st.Size {
		return nil, fmt.Errorf("window %d+%d outside block %d of %d bytes", offset, size, id, st.Size)
	}

	page := uint32(os.Getpagesize())
	aligned := offset &^ (page - 1)
	delta := offset - aligned
	raw, err := unix.Mmap(b.fd, int64(aligned), int(size+delta), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("map block %d: %w", id, err)
	}
	return &Mapping{Data: raw[delta : delta+size : delta+size], raw: raw}, nil
}

// Close unmaps the window.
func (m *Mapping) Close() error {
	if m.raw == nil {
		return nil
	}
	err := unix.Munmap(m.raw)
	m.raw, m.Data = nil, nil
	return err
}
