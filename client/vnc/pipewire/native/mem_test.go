//go:build linux && !android && !(mips || mips64 || ppc64 || s390x)

package native

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func addMemBlock(t *testing.T, srv *fakeServer, core *Core, id int32, size int64) *os.File {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "mem")
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	require.NoError(t, f.Truncate(size))

	var m Msg
	m.PushStruct()
	m.Int(id)
	m.ID(memTypeMemFd)
	m.Fd(m.AddFd(int(f.Fd())))
	m.Int(0)
	m.Pop()
	srv.send(0, coreEventAddMem, &m)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, core.Sync(ctx2(t, srv, ctx)))
	return f
}

func newMemCore(t *testing.T) (*Core, *fakeServer) {
	t.Helper()
	uc, srv := newPair(t)
	core, err := NewCore(uc, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = core.Close() })
	srv.handshake()
	return core, srv
}

func TestMapMemSharesWritesWithTheBackingFile(t *testing.T) {
	core, srv := newMemCore(t)
	f := addMemBlock(t, srv, core, 3, 8192)

	m, err := core.MapMem(3, 0, 8192)
	require.NoError(t, err)
	t.Cleanup(func() { _ = m.Close() })
	copy(m.Data, "hello")

	got := make([]byte, 5)
	_, err = f.ReadAt(got, 0)
	require.NoError(t, err)
	assert.Equal(t, "hello", string(got), "the mapping must be MAP_SHARED so the peer sees our writes")
}

func TestMapMemHandlesUnalignedOffsets(t *testing.T) {
	core, srv := newMemCore(t)
	f := addMemBlock(t, srv, core, 3, 3*4096)
	_, err := f.WriteAt([]byte("marker"), 4096+100)
	require.NoError(t, err)

	m, err := core.MapMem(3, 4096+100, 64)
	require.NoError(t, err)
	t.Cleanup(func() { _ = m.Close() })
	assert.Len(t, m.Data, 64)
	assert.Equal(t, "marker", string(m.Data[:6]), "Data starts exactly at the requested offset")
}

func TestMapMemRejectsWindowPastTheBlock(t *testing.T) {
	core, srv := newMemCore(t)
	addMemBlock(t, srv, core, 3, 4096)

	_, err := core.MapMem(3, 4000, 200)
	assert.Error(t, err, "mapping beyond the file would SIGBUS on first touch")
	_, err = core.MapMem(3, 0, 0)
	assert.Error(t, err)
}

func TestMapMemUnknownBlock(t *testing.T) {
	core, _ := newMemCore(t)
	_, err := core.MapMem(9, 0, 16)
	assert.Error(t, err)
}

func TestMappingSurvivesRemoveMem(t *testing.T) {
	core, srv := newMemCore(t)
	addMemBlock(t, srv, core, 3, 4096)
	m, err := core.MapMem(3, 0, 4096)
	require.NoError(t, err)
	t.Cleanup(func() { _ = m.Close() })

	var rm Msg
	rm.PushStruct()
	rm.Int(3)
	rm.Pop()
	srv.send(0, coreEventRemoveMem, &rm)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, core.Sync(ctx2(t, srv, ctx)))

	m.Data[0] = 1 // must not fault: the mapping outlives the fd
	assert.Equal(t, byte(1), m.Data[0])
}
