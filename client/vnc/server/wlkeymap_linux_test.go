//go:build linux && !android

package server

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// fakeCompositor answers the requests wlClient makes: one seat with a
// keyboard that reports the keymaps it is given.
type fakeCompositor struct {
	t    *testing.T
	conn *net.UnixConn
}

func (f *fakeCompositor) read() (id uint32, op uint16, args []byte) {
	f.t.Helper()
	hdr := make([]byte, 8)
	_, err := readFull(f.conn, hdr)
	require.NoError(f.t, err)
	id = binary.NativeEndian.Uint32(hdr[0:4])
	word := binary.NativeEndian.Uint32(hdr[4:8])
	args = make([]byte, int(word>>16)-8)
	_, err = readFull(f.conn, args)
	require.NoError(f.t, err)
	return id, uint16(word & 0xffff), args
}

func readFull(c *net.UnixConn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func (f *fakeCompositor) event(id uint32, op uint16, fd int, args ...wlArg) {
	f.t.Helper()
	msg := binary.NativeEndian.AppendUint32(nil, id)
	msg = binary.NativeEndian.AppendUint32(msg, 0)
	for _, a := range args {
		msg = append(msg, a...)
	}
	binary.NativeEndian.PutUint32(msg[4:8], uint32(len(msg))<<16|uint32(op))
	var oob []byte
	if fd >= 0 {
		oob = unix.UnixRights(fd)
	}
	_, _, err := f.conn.WriteMsgUnix(msg, oob, nil)
	require.NoError(f.t, err)
}

func (f *fakeCompositor) sendKeymap(keyboardID uint32, text string) {
	f.t.Helper()
	file, err := os.CreateTemp(f.t.TempDir(), "keymap")
	require.NoError(f.t, err)
	defer file.Close()
	_, err = file.WriteString(text + "\x00")
	require.NoError(f.t, err)
	f.event(keyboardID, wlKeyboardKeymap, int(file.Fd()), wlUint(wlKeymapFormatV1), wlUint(uint32(len(text)+1)))
}

// startFakeCompositor returns the client end of a connection to a fake
// compositor that sends the given keymaps, one after the other.
func startFakeCompositor(t *testing.T, layouts ...string) (client *net.UnixConn, done chan struct{}) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	require.NoError(t, err)
	server := fdConn(t, fds[0])
	client = fdConn(t, fds[1])

	done = make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		f := &fakeCompositor{t: t, conn: server}

		// A compositor refuses client object ids that skip a number.
		lastID := uint32(1)
		newID := func(args []byte) {
			id := binary.NativeEndian.Uint32(args[len(args)-4:])
			assert.Equal(t, lastID+1, id, "object ids are allocated in order")
			lastID = id
		}
		id, op, args := f.read()
		assert.Equal(t, uint32(wlDisplayID), id)
		assert.Equal(t, uint16(wlDisplayGetRegistry), op)
		newID(args)
		_, _, args = f.read() // sync
		newID(args)
		f.event(wlRegistryID, wlRegistryGlobal, -1, wlUint(1), wlStr("wl_compositor"), wlUint(4))
		f.event(wlRegistryID, wlRegistryGlobal, -1, wlUint(2), wlStr("wl_seat"), wlUint(7))

		id, op, args = f.read() // bind
		assert.Equal(t, uint32(wlRegistryID), id)
		assert.Equal(t, uint16(wlRegistryBind), op)
		newID(args)
		seat := lastID
		f.event(seat, wlSeatCapabilities, -1, wlUint(wlSeatCapKeyboard|1))

		id, op, args = f.read() // get_keyboard
		assert.Equal(t, seat, id)
		assert.Equal(t, uint16(wlSeatGetKeyboard), op)
		newID(args)
		keyboard := lastID
		for _, text := range layouts {
			f.sendKeymap(keyboard, text)
		}
		// Hold the connection until the client goes away.
		_, _ = server.Read(make([]byte, 1))
	}()
	return client, done
}

func fdConn(t *testing.T, fd int) *net.UnixConn {
	t.Helper()
	file := os.NewFile(uintptr(fd), "socketpair")
	c, err := net.FileConn(file)
	require.NoError(t, err)
	require.NoError(t, file.Close())
	return c.(*net.UnixConn)
}

// followFake runs a keymap source over a fake compositor connection.
func followFake(t *testing.T, layouts ...string) (*wlKeymapSource, chan struct{}) {
	t.Helper()
	client, done := startFakeCompositor(t, layouts...)
	ctx, cancel := context.WithCancel(context.Background())
	src := &wlKeymapSource{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(src.done)
		_ = src.follow(ctx, client)
		src.current.Store(nil)
	}()
	return src, done
}

func readFixture(t *testing.T, layout string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", layout+".xkb"))
	require.NoError(t, err)
	return string(data)
}

func waitForKeymap(t *testing.T, s *wlKeymapSource, want func(*xkbKeymap) bool) {
	t.Helper()
	require.Eventually(t, func() bool {
		km := s.keymap()
		return km != nil && want(km)
	}, 5*time.Second, 10*time.Millisecond)
}

func TestWaylandKeymapSourceFollowsTheCompositor(t *testing.T) {
	src, done := followFake(t, readFixture(t, "de"), readFixture(t, "fr"))

	// The compositor sends German and then French, as when the layout
	// switches, so the last one stays.
	waitForKeymap(t, src, func(km *xkbKeymap) bool {
		c, ok := km.lookup('a')
		return ok && c.code == kcQ
	})

	src.Close()
	src.Close()
	assert.Nil(t, src.keymap(), "the keymap is dropped with the connection")
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection to the compositor was not closed")
	}
}

func TestWaylandKeymapSourceWithoutCompositor(t *testing.T) {
	dir, err := os.MkdirTemp("", "wl")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("XDG_RUNTIME_DIR", dir)
	t.Setenv("WAYLAND_DISPLAY", "")

	src := startWaylandKeymap()
	select {
	case <-src.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the source did not give up")
	}
	assert.Nil(t, src.keymap())
	src.Close()
}

func TestWaylandKeymapSourceIgnoresAnUnparseableKeymap(t *testing.T) {
	src, _ := followFake(t, "garbage", readFixture(t, "us"))
	defer src.Close()

	waitForKeymap(t, src, func(km *xkbKeymap) bool {
		c, ok := km.lookup('z')
		return ok && c.code == kcZ
	})
}

func TestNilKeymapSourceIsSafe(t *testing.T) {
	var s *wlKeymapSource
	assert.Nil(t, s.keymap())
	s.Close()
}
