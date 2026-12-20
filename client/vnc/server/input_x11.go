//go:build (linux && !android) || freebsd

package server

import (
	"fmt"
	"os"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
	"github.com/jezek/xgb/xtest"
)

// X11InputInjector injects keyboard and mouse events via the XTest extension.
type X11InputInjector struct {
	// inputMu serializes event emission. Attach mode shares one injector
	// between every session, so without it two clients interleave their button
	// transitions, and a keystroke can land between another session's
	// Shift-down and Shift-up and come out as the wrong character.
	inputMu sync.Mutex
	conn    *xgb.Conn
	root    xproto.Window
	screen  *xproto.ScreenInfo
	display string
	// cookieHex is kept so the connection can be re-established the same way
	// it was first made.
	cookieHex string
	// lastLiveCheck paces the liveness probe in ensureConnLocked.
	lastLiveCheck time.Time
	keysymMap     map[uint32]byte
	// locs, shiftKeys, level3Keys and shortcutKeys describe the keymap for
	// typing characters with the modifiers the host layout needs.
	locs         map[uint32]keyLoc
	shiftKeys    []byte
	level3Keys   []byte
	shortcutKeys []byte
	// down holds the keys down on the host, viewerHeld the ones the viewer
	// holds, and chars the characters pressed through the host layout.
	down       map[byte]bool
	viewerHeld map[byte]bool
	chars      map[uint32]x11CharPress
	// keysymsPerKeycode is the width of the server's keymap rows, which a
	// dynamic binding has to match.
	keysymsPerKeycode int
	// dyn binds spare keycodes to keysyms the server's keymap lacks.
	dyn         *dynamicKeys
	lastButtons uint16
	// clipboard owns and reads the CLIPBOARD selection on a connection of its
	// own, so its event loop never sees the XTest connection's traffic.
	clipboard *x11Clipboard
}

// NewX11InputInjector connects to the X11 display and initializes XTest.
// An empty cookieHex falls back to XAUTHORITY env lookup. authFile is the
// file backing cookieHex; every connection authenticates with the cookie
// itself, so it is not read.
func NewX11InputInjector(display, cookieHex, authFile string) (*X11InputInjector, error) {
	// Only probe for a display when the caller named none: detection writes
	// DISPLAY and XAUTHORITY into this process's environment, which has no
	// business changing when the caller already knows which display to use.
	if display == "" {
		detectX11Display()
		display = os.Getenv(envDisplay)
	}
	if display == "" {
		return nil, fmt.Errorf("DISPLAY not set and no Xorg process found")
	}

	conn, screen, err := dialX11Input(display, cookieHex)
	if err != nil {
		return nil, err
	}

	inj := &X11InputInjector{
		conn:          conn,
		root:          screen.Root,
		screen:        &screen,
		display:       display,
		cookieHex:     cookieHex,
		lastLiveCheck: time.Now(),
		down:          make(map[byte]bool),
		clipboard: newX11Clipboard(func() (*xgb.Conn, error) {
			return dialX11(display, cookieHex)
		}),
	}
	inj.cacheKeyboardMapping()

	log.Infof("X11 input injector ready (display=%s)", display)
	return inj, nil
}

// x11InjectorLiveCheck is how often the injector confirms its X connection is
// still alive before injecting. A restarted X server leaves the old connection
// dead, and XTest requests on it fail silently, so without a probe input never
// comes back even after capture has recovered on its own.
const x11InjectorLiveCheck = 2 * time.Second

// dialX11Input opens an X connection for input injection and initialises XTest
// on it, returning the first screen.
func dialX11Input(display, cookieHex string) (*xgb.Conn, xproto.ScreenInfo, error) {
	conn, err := dialX11(display, cookieHex)
	if err != nil {
		return nil, xproto.ScreenInfo{}, err
	}

	if err := xtest.Init(conn); err != nil {
		conn.Close()
		return nil, xproto.ScreenInfo{}, fmt.Errorf("init XTest extension: %w", err)
	}

	setup := xproto.Setup(conn)
	if len(setup.Roots) == 0 {
		conn.Close()
		return nil, xproto.ScreenInfo{}, fmt.Errorf("no X11 screens")
	}
	return conn, setup.Roots[0], nil
}

// dialX11 opens an X connection to display, authenticating with cookieHex when
// set and through XAUTHORITY otherwise.
func dialX11(display, cookieHex string) (*xgb.Conn, error) {
	var conn *xgb.Conn
	var err error
	if cookieHex != "" {
		conn, err = dialXUnixWithCookie(display, cookieHex)
	} else {
		conn, err = xgb.NewConnDisplay(display)
	}
	if err != nil {
		return nil, fmt.Errorf("connect to X11 display %s: %w", display, err)
	}
	return conn, nil
}

// ensureConnLocked probes the X connection at most once per
// x11InjectorLiveCheck and reconnects when it has died, refreshing the screen
// and the keyboard mapping, both of which belong to the new server. A failed
// reconnect keeps the dead connection and tries again on the next interval.
// Caller must hold inputMu.
func (x *X11InputInjector) ensureConnLocked() {
	if time.Since(x.lastLiveCheck) < x11InjectorLiveCheck {
		return
	}
	x.lastLiveCheck = time.Now()
	if _, err := xproto.GetInputFocus(x.conn).Reply(); err == nil {
		return
	}

	conn, screen, err := dialX11Input(x.display, x.cookieHex)
	if err != nil {
		log.Debugf("X11 input connection lost, reconnect to %s: %v", x.display, err)
		return
	}
	x.conn.Close()
	x.conn = conn
	x.root = screen.Root
	x.screen = &screen
	// The new server has no buttons down. Keeping the old mask would make a
	// button still held across the restart look already pressed, so it would
	// never get the ButtonPress it now needs.
	x.lastButtons = 0
	x.cacheKeyboardMapping()
	log.Infof("X11 input injector reconnected (display=%s)", x.display)
}

// InjectKey simulates a key press or release. keysym is an X11 KeySym.
func (x *X11InputInjector) InjectKey(keysym uint32, down bool) {
	x.inputMu.Lock()
	defer x.inputMu.Unlock()
	x.ensureConnLocked()
	x.injectKeyLocked(keysym, down)
}

// injectKeyLocked is InjectKey with inputMu already held.
func (x *X11InputInjector) injectKeyLocked(keysym uint32, down bool) {
	if down && x.pressChar(keysym) {
		return
	}
	if !down && x.releaseChar(keysym) {
		return
	}
	var keycode byte
	if down {
		keycode = x.keycodeForLocked(keysym)
	} else {
		keycode = x.heldKeycodeLocked(keysym)
	}
	if keycode == 0 {
		return
	}
	if x.viewerHeld == nil {
		x.viewerHeld = make(map[byte]bool)
	}
	if down {
		x.viewerHeld[keycode] = true
	} else {
		delete(x.viewerHeld, keycode)
	}
	x.fakeKey(keycode, down)
}

// heldKeycodeLocked returns the keycode a release of keysym goes to: the one
// the keymap has for it, or the spare keycode bound to it. Caller holds inputMu.
func (x *X11InputInjector) heldKeycodeLocked(keysym uint32) byte {
	if keycode := x.keysymToKeycode(keysym); keycode != 0 {
		return keycode
	}
	keycode, _ := x.dyn.lookup(keysym)
	return keycode
}

// keycodeForLocked returns the keycode that types keysym. A keysym the server's
// keymap lacks, such as a character of another layout, is bound to a spare
// keycode first, so the character is typed whatever the host layout is. The
// binding stays until the keycode is recycled for another keysym: a client
// reads the keymap when it sees the change, and undoing it right after the
// press could leave the client looking the key up in the old map. Returns 0
// when the keysym cannot be typed. Caller holds inputMu.
func (x *X11InputInjector) keycodeForLocked(keysym uint32) byte {
	if keycode := x.keysymToKeycode(keysym); keycode != 0 {
		return keycode
	}
	if !typeableKeysym(keysym) {
		return 0
	}
	if keycode, ok := x.dyn.lookup(keysym); ok {
		return keycode
	}
	keycode, ok := x.dyn.assign(keysym)
	if !ok {
		log.Debugf("X11 input: no spare keycode to type keysym %#x", keysym)
		return 0
	}
	row := make([]xproto.Keysym, x.keysymsPerKeycode)
	for i := range row {
		row[i] = xproto.Keysym(keysym)
	}
	cookie := xproto.ChangeKeyboardMappingChecked(x.conn, 1, xproto.Keycode(keycode), byte(x.keysymsPerKeycode), row)
	if err := cookie.Check(); err != nil {
		log.Debugf("X11 input: bind keycode %d to keysym %#x: %v", keycode, keysym, err)
		x.dyn.unbind(keycode)
		return 0
	}
	// The server reports the change to this connection too; nothing reads
	// those events, so drop them.
	for {
		if ev, _ := x.conn.PollForEvent(); ev == nil {
			break
		}
	}
	return keycode
}

// InjectKeyScancode injects using the QEMU scancode by translating to a
// Linux KEY_ code and then to an X11 keycode (KEY_* + xkbKeycodeOffset).
// On a server running a standard XKB keymap this is layout-independent:
// the scancode names the physical key, the server's layout determines the
// resulting character. Falls back to the keysym path when the scancode
// has no Linux mapping.
func (x *X11InputInjector) InjectKeyScancode(scancode, keysym uint32, down bool) {
	x.inputMu.Lock()
	defer x.inputMu.Unlock()
	x.ensureConnLocked()

	linuxKey := qemuScancodeToLinuxKey(scancode)
	if linuxKey == 0 {
		x.injectKeyLocked(keysym, down)
		return
	}
	x.fakeKeyEvent(byte(linuxKey+xkbKeycodeOffset), down)
}

// xkbKeycodeOffset is the per-server constant offset between Linux KEY_*
// event codes and the X server's keycode space under XKB. The X protocol
// reserves keycodes 0..7 for internal use, so any normal XKB keymap
// starts at 8 (KEY_ESC=1 → X keycode 9, KEY_A=30 → X keycode 38, etc.).
const xkbKeycodeOffset = 8

// fakeKeyEvent sends an XTest FakeInput for a press or release.
func (x *X11InputInjector) fakeKeyEvent(keycode byte, down bool) {
	var eventType byte
	if down {
		eventType = xproto.KeyPress
	} else {
		eventType = xproto.KeyRelease
	}
	xtest.FakeInput(x.conn, eventType, keycode, 0, x.root, 0, 0, 0)
}

// InjectPointer simulates mouse movement and button events, scaling the
// framebuffer position over the whole root window.
func (x *X11InputInjector) InjectPointer(buttonMask uint16, px, py, serverW, serverH int) {
	x.InjectPointerOnDisplay(buttonMask, px, py, serverW, serverH, Display{})
}

// InjectPointerOnDisplay simulates mouse movement and button events for a
// framebuffer showing display d, in root window coordinates. A d without a
// size means the whole root window.
func (x *X11InputInjector) InjectPointerOnDisplay(buttonMask uint16, px, py, serverW, serverH int, d Display) {
	if serverW == 0 || serverH == 0 {
		return
	}

	// Held across the whole dispatch: each transition below is derived from
	// lastButtons and the write closes the sequence.
	x.inputMu.Lock()
	defer x.inputMu.Unlock()
	x.ensureConnLocked()

	if d.Width <= 0 || d.Height <= 0 {
		d = Display{Width: int(x.screen.WidthInPixels), Height: int(x.screen.HeightInPixels)}
	}
	absX, absY := mapPointerToDisplay(px, py, serverW, serverH, d)

	// Move pointer.
	xtest.FakeInput(x.conn, xproto.MotionNotify, 0, 0, x.root, int16(absX), int16(absY), 0)

	// Handle button events. RFB button mask: bit0=left, bit1=middle, bit2=right,
	// bit3=scrollUp, bit4=scrollDown. X11 buttons: 1=left, 2=middle, 3=right,
	// 4=scrollUp, 5=scrollDown.
	type btnMap struct {
		rfbBit uint16
		x11Btn byte
	}
	// X11 button numbers: 1=left, 2=middle, 3=right, 4/5=scroll up/down,
	// 6/7=scroll left/right (skipped), 8=back, 9=forward.
	buttons := [...]btnMap{
		{0x01, 1},
		{0x02, 2},
		{0x04, 3},
		{0x08, 4},
		{0x10, 5},
		{1 << 7, 8},
		{1 << 8, 9},
	}

	for _, b := range buttons {
		pressed := buttonMask&b.rfbBit != 0
		wasPressed := x.lastButtons&b.rfbBit != 0
		if b.x11Btn == 4 || b.x11Btn == 5 {
			// Scroll: send press+release on each scroll event.
			if pressed {
				xtest.FakeInput(x.conn, xproto.ButtonPress, b.x11Btn, 0, x.root, 0, 0, 0)
				xtest.FakeInput(x.conn, xproto.ButtonRelease, b.x11Btn, 0, x.root, 0, 0, 0)
			}
		} else {
			if pressed && !wasPressed {
				xtest.FakeInput(x.conn, xproto.ButtonPress, b.x11Btn, 0, x.root, 0, 0, 0)
			} else if !pressed && wasPressed {
				xtest.FakeInput(x.conn, xproto.ButtonRelease, b.x11Btn, 0, x.root, 0, 0, 0)
			}
		}
	}
	x.lastButtons = buttonMask
}

// cacheKeyboardMapping fetches the X11 keyboard mapping once and stores it
// as a keysym-to-keycode map, avoiding a round-trip per keystroke.
func (x *X11InputInjector) cacheKeyboardMapping() {
	setup := xproto.Setup(x.conn)
	minKeycode := setup.MinKeycode
	maxKeycode := setup.MaxKeycode

	reply, err := xproto.GetKeyboardMapping(x.conn, minKeycode,
		byte(maxKeycode-minKeycode+1)).Reply()
	if err != nil {
		log.Debugf("cache keyboard mapping: %v", err)
		x.keysymMap = make(map[uint32]byte)
		x.dyn = newDynamicKeys(nil)
		return
	}

	m := make(map[uint32]byte, int(maxKeycode-minKeycode+1)*int(reply.KeysymsPerKeycode))
	keysymsPerKeycode := int(reply.KeysymsPerKeycode)
	var spare []byte
	for i := int(maxKeycode); i >= int(minKeycode); i-- {
		offset := (i - int(minKeycode)) * keysymsPerKeycode
		used := false
		for j := 0; j < keysymsPerKeycode; j++ {
			if reply.Keysyms[offset+j] != 0 {
				used = true
				break
			}
		}
		if !used && len(spare) < maxDynamicKeycodes {
			spare = append(spare, byte(i))
		}
	}
	for i := int(minKeycode); i <= int(maxKeycode); i++ {
		offset := (i - int(minKeycode)) * keysymsPerKeycode
		for j := 0; j < keysymsPerKeycode; j++ {
			ks := uint32(reply.Keysyms[offset+j])
			if ks != 0 {
				if _, exists := m[ks]; !exists {
					m[ks] = byte(i)
				}
			}
		}
	}
	x.keysymMap = m
	x.keysymsPerKeycode = keysymsPerKeycode
	// Held keys and character presses belonged to the previous server.
	x.down = make(map[byte]bool)
	x.viewerHeld = nil
	x.chars = nil
	x.dyn = newDynamicKeys(spare)
	keysyms := make([]uint32, len(reply.Keysyms))
	for i, ks := range reply.Keysyms {
		keysyms[i] = uint32(ks)
	}
	x.locs = keyLocations(byte(minKeycode), keysymsPerKeycode, keysyms)
	x.shiftKeys = x.modKeycodes(0xffe1, 0xffe2)
	x.level3Keys = x.modKeycodes(0xfe03, 0xff7e)
	x.shortcutKeys = x.modKeycodes(0xffe3, 0xffe4, 0xffe9, 0xffea, 0xffe7, 0xffe8, 0xffeb, 0xffec)
	if x.down == nil {
		x.down = make(map[byte]bool)
	}
}

// keysymToKeycode looks up a cached keysym-to-keycode mapping.
// Returns 0 if the keysym is not mapped.
func (x *X11InputInjector) keysymToKeycode(keysym uint32) byte {
	return x.keysymMap[keysym]
}

// SetClipboard takes ownership of the X11 CLIPBOARD selection and serves text
// to clients that paste from it.
func (x *X11InputInjector) SetClipboard(text string) {
	x.clipboard.Set(text)
}

// TypeText synthesizes the given text as keystrokes via XTest. Used in
// places where the focused application isn't clipboard-aware (e.g. a TTY
// login in an X11 session, an SDDM/GDM password field that ignores
// XSelection, or a kiosk app), so stuffing the X clipboard and relying on
// Ctrl+V would not reach the input.
//
// A character the host layout lacks is typed through a spare keycode bound to
// it, as InjectKey does.
func (x *X11InputInjector) TypeText(text string) {
	x.inputMu.Lock()
	x.ensureConnLocked()
	restoreCaps := x.clearCapsLockLocked()
	x.inputMu.Unlock()
	if restoreCaps {
		defer func() {
			x.inputMu.Lock()
			defer x.inputMu.Unlock()
			x.toggleCapsLockLocked()
		}()
	}

	const maxChars = 4096
	count := 0
	for _, r := range text {
		if count >= maxChars {
			break
		}
		count++
		keysym, shift, ok := keysymForASCIIRune(r)
		if !ok {
			if r < 0xa0 || r == 0x7f {
				continue
			}
			keysym, shift = unicodeKeysym(r), false
		}
		x.typeRune(keysym, shift)
	}
}

// typeRune emits one rune, framed by Shift-down/up when the keysym needs it. It
// takes inputMu itself, per rune rather than for the whole string: the framing
// has to be atomic, but a long paste must not hold another session's pointer
// off for the length of it.
func (x *X11InputInjector) typeRune(keysym uint32, shift bool) {
	x.inputMu.Lock()
	defer x.inputMu.Unlock()

	keycode := x.keycodeForLocked(keysym)
	if keycode == 0 {
		return
	}
	var shiftCode byte
	if shift {
		shiftCode = x.keysymToKeycode(0xffe1) // Shift_L
		if shiftCode != 0 {
			xtest.FakeInput(x.conn, xproto.KeyPress, shiftCode, 0, x.root, 0, 0, 0)
		}
	}
	xtest.FakeInput(x.conn, xproto.KeyPress, keycode, 0, x.root, 0, 0, 0)
	xtest.FakeInput(x.conn, xproto.KeyRelease, keycode, 0, x.root, 0, 0, 0)
	if shift && shiftCode != 0 {
		xtest.FakeInput(x.conn, xproto.KeyRelease, shiftCode, 0, x.root, 0, 0, 0)
	}
}

// xLockMask is the core-protocol modifier bit for Lock, which is Caps Lock on
// every standard keymap.
const xLockMask = 1 << 1

// clearCapsLockLocked turns Caps Lock off when it is on and reports whether it
// did, so the caller can put it back. The typed runes carry their case in the
// Shift framing, and with Caps Lock engaged the server inverts it: pasted text
// comes out with every letter's case flipped. Caller must hold inputMu.
func (x *X11InputInjector) clearCapsLockLocked() bool {
	reply, err := xproto.QueryPointer(x.conn, x.root).Reply()
	if err != nil || reply.Mask&xLockMask == 0 {
		return false
	}
	return x.toggleCapsLockLocked()
}

// capsLockOn reports whether the server has Caps Lock engaged. Caller must hold
// inputMu.
func (x *X11InputInjector) capsLockOn() bool {
	reply, err := xproto.QueryPointer(x.conn, x.root).Reply()
	return err == nil && reply.Mask&xLockMask != 0
}

// toggleCapsLockLocked presses and releases Caps Lock, reporting whether the
// keymap has one to press. Caller must hold inputMu.
func (x *X11InputInjector) toggleCapsLockLocked() bool {
	keycode := x.keysymToKeycode(0xffe5) // Caps_Lock
	if keycode == 0 {
		return false
	}
	xtest.FakeInput(x.conn, xproto.KeyPress, keycode, 0, x.root, 0, 0, 0)
	xtest.FakeInput(x.conn, xproto.KeyRelease, keycode, 0, x.root, 0, 0, 0)
	return true
}

// GetClipboard returns the text of the X11 CLIPBOARD selection, or "" when it
// is empty or its owner offers no text.
func (x *X11InputInjector) GetClipboard() string {
	return x.clipboard.Get()
}

// Close releases X11 resources.
func (x *X11InputInjector) Close() {
	x.clipboard.Close()
	x.inputMu.Lock()
	defer x.inputMu.Unlock()
	x.releaseDynamicKeysLocked()
	x.conn.Close()
}

var _ InputInjector = (*X11InputInjector)(nil)
var _ displayPointerInjector = (*X11InputInjector)(nil)
var _ ScreenCapturer = (*X11Poller)(nil)
