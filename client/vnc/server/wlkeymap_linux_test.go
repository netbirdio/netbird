//go:build linux && !android

package server

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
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

// check ends the compositor goroutine on an error. It is what require does,
// which only the test goroutine may call.
func (f *fakeCompositor) check(err error) {
	f.t.Helper()
	if !assert.NoError(f.t, err) {
		runtime.Goexit()
	}
}

func (f *fakeCompositor) read() (id uint32, op uint16, args []byte) {
	f.t.Helper()
	hdr := make([]byte, 8)
	_, err := readFull(f.conn, hdr)
	f.check(err)
	id = binary.NativeEndian.Uint32(hdr[0:4])
	word := binary.NativeEndian.Uint32(hdr[4:8])
	args = make([]byte, int(word>>16)-8)
	_, err = readFull(f.conn, args)
	f.check(err)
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
	f.check(err)
}

func (f *fakeCompositor) sendKeymap(keyboardID uint32, text string) {
	f.t.Helper()
	file, err := os.CreateTemp(f.t.TempDir(), "keymap")
	f.check(err)
	defer file.Close()
	_, err = file.WriteString(text + "\x00")
	f.check(err)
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
	t.Cleanup(src.Close)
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

// keymapFD returns a descriptor for a keymap file and the size to announce.
func keymapFD(t *testing.T, layout string) (fd int, size uint32) {
	t.Helper()
	path := filepath.Join("testdata", layout+".xkb")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	f, err := os.Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	dup, err := unix.Dup(int(f.Fd()))
	require.NoError(t, err)
	return dup, uint32(len(data))
}

func keymapArgs(format, size uint32) []byte {
	return binary.NativeEndian.AppendUint32(binary.NativeEndian.AppendUint32(nil, format), size)
}

func descriptorClosed(fd int) bool {
	_, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	return errors.Is(err, unix.EBADF)
}

// A keymap event too short to read still has its descriptor closed.
func TestWaylandKeymapEventClosesDescriptorOnShortBody(t *testing.T) {
	fd, _ := keymapFD(t, "us")
	c := &wlClient{src: &wlKeymapSource{}, fds: []int{fd}}

	c.onKeymap([]byte{1, 0, 0})

	assert.True(t, descriptorClosed(fd), "the descriptor is not leaked")
	assert.Nil(t, c.src.current.Load())
}

// A format the client cannot read means the compositor no longer advertises
// the layout it had before, so the cached one must not stay in use.
func TestWaylandNoKeymapClearsTheCachedLayout(t *testing.T) {
	c := &wlClient{src: &wlKeymapSource{}}
	fd, size := keymapFD(t, "de")
	c.fds = []int{fd}
	c.onKeymap(keymapArgs(wlKeymapFormatV1, size))
	require.NotNil(t, c.src.current.Load(), "the German layout is loaded")

	fd, _ = keymapFD(t, "de")
	c.fds = []int{fd}
	c.onKeymap(keymapArgs(0, 0)) // no_keymap

	assert.Nil(t, c.src.current.Load(), "the stale layout is dropped")
	assert.True(t, descriptorClosed(fd), "the descriptor is closed")
}

// A read can end on a message boundary with a descriptor whose keymap event is
// still in the socket, so the descriptor must stay queued.
func TestWaylandKeymapDescriptorSurvivesAMessageBoundary(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	require.NoError(t, err)
	server := fdConn(t, fds[0])
	defer server.Close()
	client := fdConn(t, fds[1])
	f := &fakeCompositor{t: t, conn: server}

	const keyboard = 9
	fd, size := keymapFD(t, "de")
	defer func() { _ = unix.Close(fd) }()
	// The descriptor arrives with an unrelated message, which ends the read.
	f.event(99, 0, fd)
	f.event(keyboard, wlKeyboardKeymap, -1, wlUint(wlKeymapFormatV1), wlUint(size))

	src := &wlKeymapSource{}
	c := &wlClient{conn: client, src: src, nextID: 100, keyboardID: keyboard}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = c.run()
		c.closeFDs()
	}()
	waitForKeymap(t, src, func(*xkbKeymap) bool { return true })
	require.NoError(t, client.Close())
	<-done
}

func TestWaylandKeymapRejectsMalformedInput(t *testing.T) {
	file := func(content string) *os.File {
		f, err := os.CreateTemp(t.TempDir(), "keymap")
		require.NoError(t, err)
		t.Cleanup(func() { _ = f.Close() })
		_, err = f.WriteString(content)
		require.NoError(t, err)
		return f
	}

	_, err := readKeymap(file(""), 0)
	assert.Error(t, err, "a zero size is refused")
	_, err = readKeymap(file(""), wlMaxKeymap+1)
	assert.Error(t, err, "an oversized keymap is refused")

	text := readFixture(t, "us") + "\x00}}} garbage"
	_, err = readKeymap(file(text), uint32(len(text)))
	assert.NoError(t, err, "text after the NUL is ignored")

	s, rest := wlReadString(append(wlUint(64), "wl_seat"...))
	assert.Empty(t, s, "a truncated string is not read")
	assert.Nil(t, rest, "nothing follows a truncated string")

	for _, size := range []uint32{4, wlMaxMessage + 4} {
		buf := []byte(append(wlUint(1), wlUint(size<<16)...))
		assert.Error(t, (&wlClient{}).dispatch(&buf), "frame size %d", size)
	}
}
