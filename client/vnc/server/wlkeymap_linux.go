//go:build linux && !android

package server

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

const (
	wlDisplayID  = 1
	wlRegistryID = 2

	wlDisplaySync        = 0
	wlDisplayGetRegistry = 1
	wlRegistryBind       = 0
	wlSeatGetKeyboard    = 1

	wlDisplayError     = 0
	wlRegistryGlobal   = 0
	wlSeatCapabilities = 0
	wlKeyboardKeymap   = 0
	wlCallbackDone     = 0

	wlSeatCapKeyboard = 2
	wlKeymapFormatV1  = 1

	wlMaxMessage = 1 << 16
	wlMaxKeymap  = 4 << 20
)

// wlKeymapSource follows the keyboard layout the compositor reports to its
// clients. It holds a Wayland connection open and parses each keymap the
// compositor sends, so a layout switch is picked up.
type wlKeymapSource struct {
	current atomic.Pointer[xkbKeymap]

	cancel    context.CancelFunc
	done      chan struct{}
	closeOnce sync.Once
}

// startWaylandKeymap starts following the compositor's keymap. It never
// blocks: keymap returns nil until the first one arrives, and for good when
// none can be obtained.
func startWaylandKeymap() *wlKeymapSource {
	ctx, cancel := context.WithCancel(context.Background())
	s := &wlKeymapSource{cancel: cancel, done: make(chan struct{})}
	go s.run(ctx)
	return s
}

// keymap returns the latest keymap, or nil when there is none.
func (s *wlKeymapSource) keymap() *xkbKeymap {
	if s == nil {
		return nil
	}
	return s.current.Load()
}

// Close stops following the keymap and waits for the connection to end. It is
// safe to call more than once.
func (s *wlKeymapSource) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(s.cancel)
	<-s.done
}

func (s *wlKeymapSource) run(ctx context.Context) {
	defer close(s.done)
	err := s.watch(ctx)
	s.current.Store(nil)
	if err != nil && ctx.Err() == nil {
		log.Infof("portal: host keyboard layout unavailable (%v), typing by key position", err)
	}
}

// waylandSocketPath returns the compositor socket for this process.
func waylandSocketPath() (string, error) {
	runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
	if runtimeDir == "" {
		runtimeDir = "/run/user/" + strconv.Itoa(os.Getuid())
	}
	display := os.Getenv("WAYLAND_DISPLAY")
	if display == "" {
		display = findWaylandSocket(runtimeDir)
	}
	if display == "" {
		return "", errors.New("no Wayland socket")
	}
	if filepath.IsAbs(display) {
		return display, nil
	}
	return filepath.Join(runtimeDir, display), nil
}

func (s *wlKeymapSource) watch(ctx context.Context) error {
	path, err := waylandSocketPath()
	if err != nil {
		return err
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return fmt.Errorf("connect to compositor: %w", err)
	}
	return s.follow(ctx, conn)
}

// follow reads keymaps from the compositor over conn until ctx ends or the
// connection fails, and closes conn.
func (s *wlKeymapSource) follow(ctx context.Context, conn *net.UnixConn) error {
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
		case <-stop:
		}
		_ = conn.Close()
	}()

	c := &wlClient{conn: conn, src: s, nextID: wlRegistryID + 1}
	defer c.closeFDs()
	return c.run()
}

// wlClient is the part of the Wayland protocol needed to learn the keymap:
// the registry, one seat and its keyboard.
type wlClient struct {
	conn *net.UnixConn
	src  *wlKeymapSource

	nextID     uint32
	seatID     uint32
	keyboardID uint32
	fds        []int
	// syncID is the callback of the pending round trip and syncStage counts
	// the round trips sent.
	syncID    uint32
	syncStage int
}

func (c *wlClient) run() error {
	if err := c.send(wlDisplayID, wlDisplayGetRegistry, wlUint(wlRegistryID)); err != nil {
		return err
	}
	if err := c.sync(); err != nil {
		return err
	}

	var buf []byte
	tmp := make([]byte, 4096)
	oob := make([]byte, unix.CmsgSpace(4*16))
	for {
		n, oobn, _, _, err := c.conn.ReadMsgUnix(tmp, oob)
		if oobn > 0 {
			c.queueFDs(oob[:oobn])
		}
		buf = append(buf, tmp[:max(n, 0)]...)
		if perr := c.dispatch(&buf); perr != nil {
			return perr
		}
		if len(buf) == 0 {
			c.closeFDs()
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return errors.New("compositor closed the connection")
			}
			return err
		}
	}
}

func (c *wlClient) queueFDs(oob []byte) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return
	}
	for i := range msgs {
		fds, err := unix.ParseUnixRights(&msgs[i])
		if err != nil {
			continue
		}
		c.fds = append(c.fds, fds...)
	}
}

func (c *wlClient) closeFDs() {
	for _, fd := range c.fds {
		_ = unix.Close(fd)
	}
	c.fds = nil
}

func (c *wlClient) popFD() (int, bool) {
	if len(c.fds) == 0 {
		return 0, false
	}
	fd := c.fds[0]
	c.fds = c.fds[1:]
	return fd, true
}

// dispatch handles every complete message in buf and leaves the rest.
func (c *wlClient) dispatch(buf *[]byte) error {
	for len(*buf) >= 8 {
		b := *buf
		id := binary.NativeEndian.Uint32(b[0:4])
		word := binary.NativeEndian.Uint32(b[4:8])
		size, op := int(word>>16), uint16(word&0xffff)
		if size < 8 || size > wlMaxMessage {
			return fmt.Errorf("bad message size %d", size)
		}
		if len(b) < size {
			return nil
		}
		if err := c.handle(id, op, b[8:size]); err != nil {
			return err
		}
		*buf = b[size:]
	}
	return nil
}

func (c *wlClient) handle(id uint32, op uint16, args []byte) error {
	switch {
	case id == wlDisplayID && op == wlDisplayError:
		return fmt.Errorf("compositor protocol error: %s", wlErrorText(args))
	case id == wlRegistryID && op == wlRegistryGlobal:
		return c.onGlobal(args)
	case id == c.syncID && op == wlCallbackDone:
		return c.onSync()
	case id == c.seatID && op == wlSeatCapabilities:
		return c.onCapabilities(args)
	case id == c.keyboardID && op == wlKeyboardKeymap:
		c.onKeymap(args)
	}
	return nil
}

func wlErrorText(args []byte) string {
	if len(args) < 12 {
		return "unreadable"
	}
	s, _ := wlReadString(args[8:])
	return s
}

func (c *wlClient) onGlobal(args []byte) error {
	if c.seatID != 0 || len(args) < 4 {
		return nil
	}
	name := binary.NativeEndian.Uint32(args[0:4])
	iface, rest := wlReadString(args[4:])
	if iface != "wl_seat" || len(rest) < 4 {
		return nil
	}
	c.seatID = c.nextID
	c.nextID++
	return c.send(wlRegistryID, wlRegistryBind, wlUint(name), wlStr("wl_seat"), wlUint(1), wlUint(c.seatID))
}

func (c *wlClient) onCapabilities(args []byte) error {
	if len(args) < 4 || c.keyboardID != 0 {
		return nil
	}
	if binary.NativeEndian.Uint32(args)&wlSeatCapKeyboard == 0 {
		return nil
	}
	c.keyboardID = c.nextID
	c.nextID++
	return c.send(c.seatID, wlSeatGetKeyboard, wlUint(c.keyboardID))
}

// sync asks for a round trip, so a missing seat or keyboard is noticed once
// the compositor has answered everything sent so far.
func (c *wlClient) sync() error {
	c.syncID = c.nextID
	c.nextID++
	c.syncStage++
	return c.send(wlDisplayID, wlDisplaySync, wlUint(c.syncID))
}

func (c *wlClient) onSync() error {
	switch {
	case c.seatID == 0:
		return errors.New("compositor has no seat")
	case c.keyboardID == 0 && c.syncStage == 1:
		return c.sync()
	case c.keyboardID == 0:
		return errors.New("seat has no keyboard")
	}
	return nil
}

func (c *wlClient) onKeymap(args []byte) {
	fd, ok := c.popFD()
	if !ok {
		log.Debugf("portal: keymap event without a descriptor")
		return
	}
	f := os.NewFile(uintptr(fd), "wl-keymap")
	defer f.Close()
	if len(args) < 8 {
		log.Debugf("portal: keymap event too short")
		return
	}
	format := binary.NativeEndian.Uint32(args[0:4])
	size := binary.NativeEndian.Uint32(args[4:8])
	if format != wlKeymapFormatV1 {
		// The compositor no longer advertises a layout this client can
		// read, so the one it had before is stale.
		log.Debugf("portal: compositor keymap format %d is not xkb_v1", format)
		c.src.current.Store(nil)
		return
	}
	km, err := readKeymap(f, size)
	if err != nil {
		log.Infof("portal: host keyboard layout not usable (%v), typing by key position", err)
		c.src.current.Store(nil)
		return
	}
	c.src.current.Store(km)
	log.Debugf("portal: host keymap loaded, %d characters", len(km.keys)+len(km.dead))
}

func readKeymap(f *os.File, size uint32) (*xkbKeymap, error) {
	if size == 0 || size > wlMaxKeymap {
		return nil, fmt.Errorf("keymap size %d", size)
	}
	data := make([]byte, size)
	if _, err := f.ReadAt(data, 0); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("read keymap: %w", err)
	}
	text := string(data)
	if i := strings.IndexByte(text, 0); i >= 0 {
		text = text[:i]
	}
	km, err := parseXKBKeymap(text)
	if err != nil {
		return nil, fmt.Errorf("parse keymap: %w", err)
	}
	return km, nil
}

// wlArg is one request argument in wire form.
type wlArg []byte

func wlUint(v uint32) wlArg {
	return binary.NativeEndian.AppendUint32(nil, v)
}

func wlStr(s string) wlArg {
	b := binary.NativeEndian.AppendUint32(nil, uint32(len(s)+1))
	b = append(b, s...)
	b = append(b, 0)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// wlReadString reads a string argument and returns it with what follows.
func wlReadString(b []byte) (string, []byte) {
	if len(b) < 4 {
		return "", nil
	}
	n := int(binary.NativeEndian.Uint32(b))
	padded := (n + 3) &^ 3
	if n == 0 || 4+padded > len(b) {
		return "", nil
	}
	return string(b[4 : 4+n-1]), b[4+padded:]
}

func (c *wlClient) send(object uint32, op uint16, args ...wlArg) error {
	msg := binary.NativeEndian.AppendUint32(nil, object)
	msg = binary.NativeEndian.AppendUint32(msg, 0)
	for _, a := range args {
		msg = append(msg, a...)
	}
	binary.NativeEndian.PutUint32(msg[4:8], uint32(len(msg))<<16|uint32(op))
	if _, err := c.conn.Write(msg); err != nil {
		return fmt.Errorf("send to compositor: %w", err)
	}
	return nil
}
