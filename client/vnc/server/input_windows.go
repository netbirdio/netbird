//go:build windows

package server

import (
	"runtime"
	"slices"
	"sync"
	"unicode/utf16"
	"unsafe"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/windows"
)

var (
	procOpenEventW  = kernel32.NewProc("OpenEventW")
	procSendInput   = user32.NewProc("SendInput")
	procVkKeyScanA  = user32.NewProc("VkKeyScanA")
	procGetKeyState = user32.NewProc("GetKeyState")
)

const vkCapital = 0x14

// capsLockOn reports whether the host has Caps Lock toggled on.
func capsLockOn() bool {
	r, _, _ := procGetKeyState.Call(vkCapital)
	return r&1 != 0
}

const eventModifyState = 0x0002

const (
	inputMouse    = 0
	inputKeyboard = 1

	mouseeventfMove        = 0x0001
	mouseeventfLeftDown    = 0x0002
	mouseeventfLeftUp      = 0x0004
	mouseeventfRightDown   = 0x0008
	mouseeventfRightUp     = 0x0010
	mouseeventfMiddleDown  = 0x0020
	mouseeventfMiddleUp    = 0x0040
	mouseeventfXDown       = 0x0080
	mouseeventfXUp         = 0x0100
	mouseeventfWheel       = 0x0800
	mouseeventfVirtualDesk = 0x4000
	mouseeventfAbsolute    = 0x8000

	smXVirtualScreen  = 76
	smYVirtualScreen  = 77
	smCxVirtualScreen = 78
	smCyVirtualScreen = 79

	// X-button identifiers carried in the dwData field of MOUSEEVENTF_X*
	// events. XBUTTON1 is mouse-back, XBUTTON2 is mouse-forward.
	xButton1 = 0x0001
	xButton2 = 0x0002

	wheelDelta = 120

	keyeventfExtendedKey = 0x0001
	keyeventfKeyUp       = 0x0002
	keyeventfUnicode     = 0x0004
	keyeventfScanCode    = 0x0008
)

// maxTypedClipboardChars caps the number of characters we will synthesize as
// keystrokes when falling back on the Winlogon desktop. Passwords are short;
// a huge clipboard getting typed into the login screen would be surprising.
const maxTypedClipboardChars = 4096

type mouseInput struct {
	Dx          int32
	Dy          int32
	MouseData   uint32
	DwFlags     uint32
	Time        uint32
	DwExtraInfo uintptr
}

type keybdInput struct {
	WVk         uint16
	WScan       uint16
	DwFlags     uint32
	Time        uint32
	DwExtraInfo uintptr
	_           [8]byte
}

type inputUnion [32]byte

type winInput struct {
	Type uint32
	_    [4]byte
	Data inputUnion
}

func sendMouseInput(flags uint32, dx, dy int32, mouseData uint32) {
	mi := mouseInput{
		Dx:        dx,
		Dy:        dy,
		MouseData: mouseData,
		DwFlags:   flags,
	}
	inp := winInput{Type: inputMouse}
	copy(inp.Data[:], (*[unsafe.Sizeof(mi)]byte)(unsafe.Pointer(&mi))[:])
	r, _, err := procSendInput.Call(1, uintptr(unsafe.Pointer(&inp)), unsafe.Sizeof(inp))
	if r == 0 {
		log.Tracef("SendInput(mouse flags=0x%x): %v", flags, err)
	}
}

func sendKeyInput(vk uint16, scanCode uint16, flags uint32) {
	ki := keybdInput{
		WVk:     vk,
		WScan:   scanCode,
		DwFlags: flags,
	}
	inp := winInput{Type: inputKeyboard}
	copy(inp.Data[:], (*[unsafe.Sizeof(ki)]byte)(unsafe.Pointer(&ki))[:])
	r, _, err := procSendInput.Call(1, uintptr(unsafe.Pointer(&inp)), unsafe.Sizeof(inp))
	if r == 0 {
		log.Tracef("SendInput(key vk=0x%x): %v", vk, err)
	}
}

const sasEventName = `Global\NetBirdVNC_SAS`

type inputCmd struct {
	isKey       bool
	isScancode  bool
	isClipboard bool
	isType      bool
	isRelease   bool
	keysym      uint32
	scancode    uint32
	down        bool
	buttonMask  uint16
	x, y        int
	serverW     int
	serverH     int
	// display is the monitor the client's framebuffer showed when the
	// pointer event was queued; zero size means the primary monitor.
	display  Display
	clipText string
	// st is the input state of the client that sent this command.
	st *windowsInputState
}

// windowsInputState is what one client has pressed. The OS thread and queue are
// shared by every attach-mode session, but this is not: shared, one client's
// pointer sample releases a button another client is holding, and one client's
// Delete completes another client's Ctrl+Alt into a Secure Attention Sequence.
type windowsInputState struct {
	// prevButtonMask, ctrlDown and altDown are read and written only on the
	// input thread, in dispatch.
	prevButtonMask uint16
	ctrlDown       bool
	altDown        bool
	shiftDown      bool
	// shiftL and shiftR say which Shift keys the viewer holds, so a Shift that
	// was lifted for a character comes back as the side that is still held.
	shiftL, shiftR bool
	// chars records the character keys held, so a release goes to the key the
	// press used and undoes the modifiers changed for it.
	chars map[uint32]charPress
	// held records the other keys sent down, so a disconnect can lift them.
	held map[winKey]bool

	// queueMu guards the enqueue-side bookkeeping, written on the caller's
	// goroutine. lastQueuedButtonMask is the most recent buttonMask submitted
	// by InjectPointer, compared against the next sample to decide whether it
	// is move-only (lossy enqueue) or carries a button/wheel transition
	// (reliable enqueue).
	queueMu              sync.Mutex
	lastQueuedButtonMask uint16
	lastQueuedMaskValid  bool
}

// WindowsInputInjector delivers input events from a dedicated OS thread that
// calls switchToInputDesktop before each injection. SendInput targets the
// calling thread's desktop, so the injection thread must be on the same
// desktop the user sees.
type WindowsInputInjector struct {
	ch        chan inputCmd
	closed    chan struct{}
	done      chan struct{}
	closeOnce sync.Once
	// st is the input state used by callers that do not ask for a per-session
	// view through ForSession.
	st *windowsInputState
}

// windowsSessionInjector is one session's view of a shared
// WindowsInputInjector: the same input thread, its own input state. It does
// not implement Close, so a session cannot shut the shared injector down.
type windowsSessionInjector struct {
	w  *WindowsInputInjector
	st *windowsInputState
}

// NewWindowsInputInjector creates a desktop-aware input injector.
func NewWindowsInputInjector() *WindowsInputInjector {
	w := &WindowsInputInjector{
		ch:     make(chan inputCmd, 64),
		closed: make(chan struct{}),
		done:   make(chan struct{}),
		st:     &windowsInputState{},
	}
	go w.loop()
	return w
}

// Close stops the injector loop and waits for it to finish, including the
// commands already queued. Safe to call multiple times. Subsequent
// Inject*/SetClipboard/TypeText calls become no-ops; we use a separate signal
// channel rather than closing ch so late senders can't panic.
//
// The wait is what makes disconnect cleanup reliable: a session releases its
// held modifiers and mouse buttons by queueing key-ups on its way out, so a
// Close that returned while those were still queued would leave a key or a
// button held down on the host with nothing left to lift it.
func (w *WindowsInputInjector) Close() {
	w.closeOnce.Do(func() {
		close(w.closed)
	})
	<-w.done
}

// tryEnqueue posts a command unless the injector is closed or the channel is
// full. Non-blocking so callers (RFB read loop) never stall.
func (w *WindowsInputInjector) tryEnqueue(cmd inputCmd) {
	select {
	case <-w.closed:
	case w.ch <- cmd:
	default:
	}
}

// enqueueReliable posts a command and blocks until it's accepted or the
// injector closes. Used for edge-triggered events (button/wheel) where a
// drop would desynchronize the sender's prevButtonMask in dispatch().
func (w *WindowsInputInjector) enqueueReliable(cmd inputCmd) {
	select {
	case <-w.closed:
		return
	default:
	}
	select {
	case w.ch <- cmd:
	case <-w.closed:
	}
}

func (w *WindowsInputInjector) loop() {
	runtime.LockOSThread()
	defer close(w.done)

	for {
		select {
		case <-w.closed:
			w.drain()
			return
		case cmd := <-w.ch:
			w.dispatch(cmd)
		}
	}
}

// drain dispatches the commands already accepted into the queue. Both select
// arms above can be ready at once, and Go picks between them at random, so the
// close arm cannot assume the queue is empty.
func (w *WindowsInputInjector) drain() {
	for {
		select {
		case cmd := <-w.ch:
			w.dispatch(cmd)
		default:
			return
		}
	}
}

func (w *WindowsInputInjector) dispatch(cmd inputCmd) {
	// Switch to the current input desktop so SendInput and the clipboard API
	// target the desktop the user sees.
	//
	// A failed switch leaves this thread attached to whichever desktop it was
	// on last, which during a desktop or session transition is the previous
	// user's desktop or the secure Winlogon one. Injecting there delivers the
	// remote user's keystrokes to a desktop they were never authorized for, so
	// the command is dropped instead. Nothing is lost by dropping a key-up
	// either: the key is held on the desktop this thread can no longer reach.
	if ok, _ := switchToInputDesktop(); !ok {
		log.Debugf("dropping input command: cannot attach to the current input desktop")
		return
	}

	switch {
	case cmd.isRelease:
		cmd.st.releaseAll()
	case cmd.isClipboard:
		w.doSetClipboard(cmd.clipText)
	case cmd.isType:
		w.typeUnicodeText(cmd.clipText)
	case cmd.isScancode:
		cmd.st.doInjectKeyScancode(cmd.scancode, cmd.keysym, cmd.down)
	case cmd.isKey:
		cmd.st.doInjectKey(cmd.keysym, cmd.down)
	default:
		cmd.st.doInjectPointer(cmd.buttonMask, cmd.x, cmd.y, cmd.serverW, cmd.serverH, cmd.display)
	}
}

// InjectKey queues a key event for injection on the input desktop thread.
//
// Enqueued reliably, like pointer button transitions and for the same reason:
// every key event is an edge, and a dropped release leaves that key held down
// on the host with nothing to lift it. That covers the releases
// releaseStickyInput sends when a client disconnects mid-keystroke.
func (w *WindowsInputInjector) InjectKey(keysym uint32, down bool) {
	w.injectKey(w.st, keysym, down)
}

func (w *WindowsInputInjector) injectKey(st *windowsInputState, keysym uint32, down bool) {
	w.enqueueReliable(inputCmd{isKey: true, keysym: keysym, down: down, st: st})
}

// ReleaseAllInput lifts every key held by callers without a session view.
func (w *WindowsInputInjector) ReleaseAllInput() {
	w.releaseAllInput(w.st)
}

func (w *WindowsInputInjector) releaseAllInput(st *windowsInputState) {
	w.enqueueReliable(inputCmd{isRelease: true, st: st})
}

// InjectKeyScancode queues a raw-scancode key event. PC AT Set 1 maps
// directly onto what SendInput's KEYEVENTF_SCANCODE flag wants, so the
// only translation is splitting the optional 0xE0 prefix off into the
// KEYEVENTF_EXTENDEDKEY flag. keysym is the client-provided fallback we
// reach for if the scancode is zero.
func (w *WindowsInputInjector) InjectKeyScancode(scancode uint32, keysym uint32, down bool) {
	w.injectKeyScancode(w.st, scancode, keysym, down)
}

func (w *WindowsInputInjector) injectKeyScancode(st *windowsInputState, scancode, keysym uint32, down bool) {
	if scancode == 0 {
		w.injectKey(st, keysym, down)
		return
	}
	w.enqueueReliable(inputCmd{isScancode: true, scancode: scancode, keysym: keysym, down: down, st: st})
}

// InjectPointer queues a pointer event for injection on the input desktop
// thread. Move-only updates use lossy enqueue (next sample carries fresher
// position anyway), but any sample whose buttonMask differs from the last
// queued mask is enqueued reliably so wheel ticks and button transitions
// can't be dropped under backpressure.
func (w *WindowsInputInjector) InjectPointer(buttonMask uint16, x, y, serverW, serverH int) {
	w.injectPointer(w.st, buttonMask, x, y, serverW, serverH, Display{})
}

// InjectPointerOnDisplay queues a pointer event for a framebuffer showing
// monitor d, in virtual-screen coordinates.
func (w *WindowsInputInjector) InjectPointerOnDisplay(buttonMask uint16, x, y, serverW, serverH int, d Display) {
	w.injectPointer(w.st, buttonMask, x, y, serverW, serverH, d)
}

func (w *WindowsInputInjector) injectPointer(st *windowsInputState, buttonMask uint16, x, y, serverW, serverH int, d Display) {
	cmd := inputCmd{buttonMask: buttonMask, x: x, y: y, serverW: serverW, serverH: serverH, display: d, st: st}
	st.queueMu.Lock()
	transition := !st.lastQueuedMaskValid || st.lastQueuedButtonMask != buttonMask
	st.lastQueuedButtonMask = buttonMask
	st.lastQueuedMaskValid = true
	st.queueMu.Unlock()
	if transition {
		w.enqueueReliable(cmd)
		return
	}
	w.tryEnqueue(cmd)
}

// doInjectKeyScancode injects a key event using the QEMU scancode directly,
// bypassing the keysym→VK lookup. Windows accepts PC AT Set 1 scancodes
// natively via KEYEVENTF_SCANCODE, so the only work is splitting the
// optional 0xE0 prefix off into the EXTENDEDKEY flag and tracking
// modifier state for the SAS Ctrl+Alt+Del shortcut.
func (st *windowsInputState) doInjectKeyScancode(scancode, keysym uint32, down bool) {
	switch keysym {
	case 0xffe1, 0xffe2:
		st.setShift(keysym, down)
	case 0xffe3, 0xffe4:
		st.ctrlDown = down
	case 0xffe9, 0xffea:
		st.altDown = down
	}
	if (keysym == 0xff9f || keysym == 0xffff) && st.ctrlDown && st.altDown && down {
		signalSAS()
		return
	}
	if down {
		st.endModified(keysym)
	}
	flags := uint32(keyeventfScanCode)
	if qemuScancodeIsExtended(scancode) {
		flags |= keyeventfExtendedKey
	}
	st.sendHeld(winKey{scan: qemuScancodeLowByte(scancode), flags: flags}, down)
}

func (st *windowsInputState) doInjectKey(keysym uint32, down bool) {
	switch keysym {
	case 0xffe1, 0xffe2:
		st.setShift(keysym, down)
	case 0xffe3, 0xffe4:
		st.ctrlDown = down
	case 0xffe9, 0xffea:
		st.altDown = down
	}

	if (keysym == 0xff9f || keysym == 0xffff) && st.ctrlDown && st.altDown && down {
		signalSAS()
		return
	}
	if down {
		st.endModified(keysym)
	}

	if keysym >= 0x20 && keysym <= 0x7e && st.injectChar(keysym, down) {
		return
	}
	vk, _, extended := keysym2VK(keysym)
	if vk == 0 {
		st.typeKeysymUnicode(keysym, down)
		return
	}
	var flags uint32
	if extended {
		flags |= keyeventfExtendedKey
	}
	st.sendHeld(winKey{vk: vk, flags: flags}, down)
}

// sendHeld presses or releases a key and records whether it is down.
func (st *windowsInputState) sendHeld(k winKey, down bool) {
	st.held = trackKey(st.held, k, down)
	flags := k.flags
	if !down {
		flags |= keyeventfKeyUp
	}
	sendKeyInput(k.vk, k.scan, flags)
}

// endModified releases the held characters that changed modifiers, so those do
// not apply to the key of keysym about to go down. That includes a modifier: a
// later release of the character must not send up the one the viewer presses now.
func (st *windowsInputState) endModified(keysym uint32) {
	for _, press := range endModifiedPresses(st.chars, keysym) {
		st.liftPress(press)
	}
}

// liftPress releases a character's key and undoes the modifiers changed for it.
func (st *windowsInputState) liftPress(press charPress) {
	sendKeyInput(press.vk, 0, keyeventfKeyUp)
	for _, m := range press.after {
		st.restoreModifier(m)
	}
}

// releaseAll lifts every key this client holds.
func (st *windowsInputState) releaseAll() {
	for _, press := range st.chars {
		if !press.ended {
			st.liftPress(press)
		}
	}
	st.chars = nil
	for k := range st.held {
		st.sendHeld(k, false)
	}
	for _, ks := range stickyModifierKeysyms {
		st.doInjectKey(ks, false)
	}
}

// setShift records which Shift keys the viewer holds.
func (st *windowsInputState) setShift(keysym uint32, down bool) {
	if keysym == 0xffe1 {
		st.shiftL = down
	} else {
		st.shiftR = down
	}
	st.shiftDown = st.shiftL || st.shiftR
}

// heldModifiers returns the viewer's held Shift, Ctrl and Alt as vkMod bits.
func (st *windowsInputState) heldModifiers() byte {
	var held byte
	if st.shiftDown {
		held |= vkModShift
	}
	if st.ctrlDown {
		held |= vkModCtrl
	}
	if st.altDown {
		held |= vkModAlt
	}
	return held
}

// injectChar presses or releases the key that types a printable ASCII
// character on the host's active layout, with the modifiers that layout needs
// for it instead of the ones the viewer holds for its own layout. It reports
// false when the layout has no key for the character, or for a release with no
// press behind it, and the caller handles the keysym itself.
func (st *windowsInputState) injectChar(keysym uint32, down bool) bool {
	// Space keeps the viewer's modifiers: Shift+Space is a shortcut of its own.
	if keysym == ' ' {
		return false
	}
	if !down {
		return st.releaseChar(keysym)
	}
	if press, held := st.chars[keysym]; held && !press.ended {
		if !press.dead {
			sendKeyInput(press.vk, 0, 0)
		}
		return true
	}
	r, _, _ := procVkKeyScanA.Call(uintptr(keysym))
	if int16(r) == -1 {
		return false
	}
	vk, need := uint16(r&0xff), byte(r>>8)&(vkModShift|vkModCtrl|vkModAlt)
	// VkKeyScanA lists the Shift state with Caps Lock off, and Caps Lock
	// inverts it for letters, except in a shortcut where Shift must not appear.
	if need&(vkModCtrl|vkModAlt) == 0 && st.heldModifiers()&(vkModCtrl|vkModAlt) == 0 &&
		capsInvertsShift(keysym, capsLockOn(), nil) {
		need ^= vkModShift
	}
	before, after := planModifiers(need, st.heldModifiers())
	for _, m := range before {
		sendModifier(m)
	}
	sendKeyInput(vk, 0, 0)
	// With Ctrl or Alt held the key is part of a shortcut and no dead key
	// is involved.
	dead := st.heldModifiers()&(vkModCtrl|vkModAlt) == 0 && isDeadKey(vk, need)
	if dead {
		// A viewer types the character itself, not an accent waiting for the
		// next letter, so a space settles the dead key into its own character.
		sendKeyInput(vkSpace, 0, 0)
		sendKeyInput(vkSpace, 0, keyeventfKeyUp)
	}
	if st.chars == nil {
		st.chars = make(map[uint32]charPress)
	}
	st.chars[keysym] = charPress{vk: vk, after: after, dead: dead}
	return true
}

// releaseChar ends a press made by injectChar. A viewer can release a
// character under another keysym than it pressed it with, such as 'A' pressed
// under Shift and 'a' released once Shift is up, so a release falls back to
// the press of the same virtual key.
func (st *windowsInputState) releaseChar(keysym uint32) bool {
	press, ok := st.chars[keysym]
	if ok {
		delete(st.chars, keysym)
	} else if r, _, _ := procVkKeyScanA.Call(uintptr(keysym)); int16(r) != -1 {
		for sym, p := range st.chars {
			if p.vk == uint16(r&0xff) && !p.ended {
				press, ok = p, true
				delete(st.chars, sym)
				break
			}
		}
	}
	if !ok {
		return false
	}
	if !press.ended {
		st.liftPress(press)
	}
	return true
}

// restoreModifier sends the event that puts back a modifier lifted for a
// character, as long as the viewer still holds it, and as the side it holds.
// A release is always sent.
func (st *windowsInputState) restoreModifier(m modKey) {
	if m.down && (m.vk == vkLShift || m.vk == vkRShift) {
		switch {
		case st.shiftL:
			sendModifier(modKey{vkLShift, true})
		case st.shiftR:
			sendModifier(modKey{vkRShift, true})
		}
		return
	}
	sendModifier(m)
}

func sendModifier(m modKey) {
	var flags uint32
	if !m.down {
		flags = keyeventfKeyUp
	}
	sendKeyInput(m.vk, 0, flags)
}

// typeKeysymUnicode types the character of a keysym the active layout has no
// key for, as Unicode input, so it arrives whatever the host layout is. A
// keysym that names no character, such as a function key, is ignored. The
// character goes in on the press; the release has nothing to lift.
func (st *windowsInputState) typeKeysymUnicode(keysym uint32, down bool) {
	if !down {
		return
	}
	r, ok := keysymRune(keysym)
	if !ok {
		return
	}
	// A character outside the basic plane is a surrogate pair, and the pair
	// has to go in before either half is released.
	units := utf16.Encode([]rune{r})
	for _, c := range units {
		sendKeyInput(0, c, keyeventfUnicode)
	}
	for _, c := range units {
		sendKeyInput(0, c, keyeventfUnicode|keyeventfKeyUp)
	}
}

// signalSAS signals the SAS named event. A listener in Session 0
// (startSASListener) calls SendSAS to trigger the Secure Attention Sequence.
func signalSAS() {
	namePtr, err := windows.UTF16PtrFromString(sasEventName)
	if err != nil {
		log.Warnf("SAS UTF16: %v", err)
		return
	}
	h, _, lerr := procOpenEventW.Call(
		uintptr(eventModifyState),
		0,
		uintptr(unsafe.Pointer(namePtr)),
	)
	if h == 0 {
		log.Warnf("OpenEvent(%s): %v", sasEventName, lerr)
		return
	}
	ev := windows.Handle(h)
	defer func() { _ = windows.CloseHandle(ev) }()
	if err := windows.SetEvent(ev); err != nil {
		log.Warnf("SetEvent SAS: %v", err)
	} else {
		log.Info("SAS event signaled")
	}
}

// pointerAbsolute converts a framebuffer position into SendInput absolute
// coordinates and the flags that go with them. With a display set the
// position is placed on that monitor and normalized over the virtual screen.
// Without one it is normalized over the primary monitor, which is where
// absolute coordinates land when MOUSEEVENTF_VIRTUALDESK is not set.
func pointerAbsolute(x, y, serverW, serverH int, d Display) (int32, int32, uint32) {
	if d.Width <= 0 || d.Height <= 0 {
		return int32(x * 65535 / serverW), int32(y * 65535 / serverH), mouseeventfAbsolute
	}
	vx, _, _ := procGetSystemMetrics.Call(uintptr(smXVirtualScreen))
	vy, _, _ := procGetSystemMetrics.Call(uintptr(smYVirtualScreen))
	vw, _, _ := procGetSystemMetrics.Call(uintptr(smCxVirtualScreen))
	vh, _, _ := procGetSystemMetrics.Call(uintptr(smCyVirtualScreen))
	dx, dy := mapPointerToDisplay(x, y, serverW, serverH, d)
	// The virtual screen origin can be negative; GetSystemMetrics returns it
	// as a C int in the low 32 bits.
	return normalizeAbsolute(dx, int(int32(vx)), int(int32(vw))),
		normalizeAbsolute(dy, int(int32(vy)), int(int32(vh))),
		mouseeventfAbsolute | mouseeventfVirtualDesk
}

func (st *windowsInputState) doInjectPointer(buttonMask uint16, x, y, serverW, serverH int, d Display) {
	if serverW == 0 || serverH == 0 {
		return
	}

	absX, absY, abs := pointerAbsolute(x, y, serverW, serverH, d)

	sendMouseInput(mouseeventfMove|abs, absX, absY, 0)

	changed := buttonMask ^ st.prevButtonMask
	st.prevButtonMask = buttonMask

	type btnMap struct {
		bit  uint16
		down uint32
		up   uint32
	}
	buttons := [...]btnMap{
		{0x01, mouseeventfLeftDown, mouseeventfLeftUp},
		{0x02, mouseeventfMiddleDown, mouseeventfMiddleUp},
		{0x04, mouseeventfRightDown, mouseeventfRightUp},
	}
	for _, b := range buttons {
		if changed&b.bit == 0 {
			continue
		}
		var flags uint32
		if buttonMask&b.bit != 0 {
			flags = b.down
		} else {
			flags = b.up
		}
		sendMouseInput(flags|abs, absX, absY, 0)
	}

	negWheelDelta := ^uint32(wheelDelta - 1)
	if changed&0x08 != 0 && buttonMask&0x08 != 0 {
		sendMouseInput(mouseeventfWheel|abs, absX, absY, wheelDelta)
	}
	if changed&0x10 != 0 && buttonMask&0x10 != 0 {
		sendMouseInput(mouseeventfWheel|abs, absX, absY, negWheelDelta)
	}

	// XBUTTON1/back at bit 7, XBUTTON2/forward at bit 8. SendInput
	// MOUSEEVENTF_X{DOWN,UP} carries the X button number in dwData.
	xbuttons := [...]struct {
		bit  uint16
		data uint32
	}{
		{1 << 7, xButton1},
		{1 << 8, xButton2},
	}
	for _, b := range xbuttons {
		if changed&b.bit == 0 {
			continue
		}
		var flags uint32 = mouseeventfXUp
		if buttonMask&b.bit != 0 {
			flags = mouseeventfXDown
		}
		sendMouseInput(flags|abs, absX, absY, b.data)
	}
}

// keysym2VK converts an X11 keysym to a Windows virtual key code.
func keysym2VK(keysym uint32) (vk uint16, scan uint16, extended bool) {
	if keysym >= 0x20 && keysym <= 0x7e {
		r, _, _ := procVkKeyScanA.Call(uintptr(keysym))
		// VkKeyScanA returns -1 when the active layout has no key for the
		// character. Narrowing that to its low byte gives VK 0xff, a bogus
		// key event, so report no mapping instead.
		if int16(r) == -1 {
			return 0, 0, false
		}
		vk = uint16(r & 0xff)
		return
	}

	if keysym >= 0xffbe && keysym <= 0xffc9 {
		vk = uint16(0x70 + keysym - 0xffbe)
		return
	}

	if keysym >= 0xff7f && keysym <= 0xffb9 {
		if vk, extended = keypadVK(keysym); vk != 0 {
			return
		}
	}

	switch keysym {
	case 0xff08:
		vk = 0x08 // Backspace
	case 0xff09:
		vk = 0x09 // Tab
	case 0xff0d:
		vk = 0x0d // Return
	case 0xff1b:
		vk = 0x1b // Escape
	case 0xff63:
		vk, extended = 0x2d, true // Insert
	case 0xffff:
		vk, extended = 0x2e, true // Delete
	case 0xff50:
		vk, extended = 0x24, true // Home
	case 0xff57:
		vk, extended = 0x23, true // End
	case 0xff55:
		vk, extended = 0x21, true // PageUp
	case 0xff56:
		vk, extended = 0x22, true // PageDown
	case 0xff51:
		vk, extended = 0x25, true // Left
	case 0xff52:
		vk, extended = 0x26, true // Up
	case 0xff53:
		vk, extended = 0x27, true // Right
	case 0xff54:
		vk, extended = 0x28, true // Down
	case 0xffe1, 0xffe2:
		vk = 0x10 // Shift
	case 0xffe3, 0xffe4:
		vk = 0x11 // Control
	case 0xffe9, 0xffea:
		vk = 0x12 // Alt
	case 0xffe5:
		vk = 0x14 // CapsLock
	case 0xffe7, 0xffeb:
		vk, extended = 0x5B, true // Meta_L / Super_L -> Left Windows
	case 0xffe8, 0xffec:
		vk, extended = 0x5C, true // Meta_R / Super_R -> Right Windows
	case 0xff61:
		vk = 0x2c // PrintScreen
	case 0xff13:
		vk = 0x13 // Pause
	case 0xff14:
		vk = 0x91 // ScrollLock
	}
	return
}

// keypadVK maps the numeric keypad keysyms to virtual keys. Viewers send
// KP_0..KP_9 while Num Lock is on and the KP_ navigation keysyms while it is
// off. The navigation keys are not extended, which is what tells them apart
// from the dedicated cursor block. KP_Equal stays unmapped: Windows has no
// virtual key for a keypad '=' outside NEC layouts.
func keypadVK(keysym uint32) (vk uint16, extended bool) {
	if keysym >= 0xffb0 && keysym <= 0xffb9 {
		return uint16(0x60 + keysym - 0xffb0), false // VK_NUMPAD0..9
	}
	if keysym >= 0xff91 && keysym <= 0xff94 {
		return uint16(0x70 + keysym - 0xff91), false // KP_F1..KP_F4 -> VK_F1..VK_F4
	}
	switch keysym {
	case 0xff7f:
		return 0x90, true // Num_Lock
	case 0xff80:
		return 0x20, false // KP_Space
	case 0xff89:
		return 0x09, false // KP_Tab
	case 0xff8d:
		return 0x0d, true // KP_Enter
	case 0xff95:
		return 0x24, false // KP_Home
	case 0xff96:
		return 0x25, false // KP_Left
	case 0xff97:
		return 0x26, false // KP_Up
	case 0xff98:
		return 0x27, false // KP_Right
	case 0xff99:
		return 0x28, false // KP_Down
	case 0xff9a:
		return 0x21, false // KP_Prior
	case 0xff9b:
		return 0x22, false // KP_Next
	case 0xff9c:
		return 0x23, false // KP_End
	case 0xff9d:
		return 0x0c, false // KP_Begin -> VK_CLEAR
	case 0xff9e:
		return 0x2d, false // KP_Insert
	case 0xff9f:
		return 0x2e, false // KP_Delete
	case 0xffaa:
		return 0x6a, false // KP_Multiply
	case 0xffab:
		return 0x6b, false // KP_Add
	case 0xffac:
		return 0x6c, false // KP_Separator
	case 0xffad:
		return 0x6d, false // KP_Subtract
	case 0xffae:
		return 0x6e, false // KP_Decimal
	case 0xffaf:
		return 0x6f, true // KP_Divide
	}
	return 0, false
}

var (
	procOpenClipboard              = user32.NewProc("OpenClipboard")
	procCloseClipboard             = user32.NewProc("CloseClipboard")
	procEmptyClipboard             = user32.NewProc("EmptyClipboard")
	procSetClipboardData           = user32.NewProc("SetClipboardData")
	procGetClipboardData           = user32.NewProc("GetClipboardData")
	procIsClipboardFormatAvailable = user32.NewProc("IsClipboardFormatAvailable")

	procGlobalAlloc  = kernel32.NewProc("GlobalAlloc")
	procGlobalLock   = kernel32.NewProc("GlobalLock")
	procGlobalSize   = kernel32.NewProc("GlobalSize")
	procGlobalUnlock = kernel32.NewProc("GlobalUnlock")
	procGlobalFree   = kernel32.NewProc("GlobalFree")
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

// SetClipboard queues a request to update the Windows clipboard with the
// given UTF-8 text. The work runs on the input thread so it follows the
// current input desktop. Secure desktops (Winlogon, UAC) have isolated
// clipboards we cannot reach, so the call is a no-op there; use TypeText
// to enter text into a secure desktop instead.
//
// Enqueued reliably: this is content the user asked to send, and the lossy
// enqueue is for samples a later one supersedes, like pointer motion. Dropping
// it under backpressure would lose the paste with nothing to say so.
func (w *WindowsInputInjector) SetClipboard(text string) {
	w.enqueueReliable(inputCmd{isClipboard: true, clipText: text})
}

// TypeText queues a request to synthesize the given text as Unicode
// keystrokes on the current input desktop. Targets the secure desktop
// when the user is on Winlogon/UAC, where the clipboard is unreachable.
//
// Enqueued reliably, for the reason given on SetClipboard.
func (w *WindowsInputInjector) TypeText(text string) {
	w.enqueueReliable(inputCmd{isType: true, clipText: text})
}

func (w *WindowsInputInjector) doSetClipboard(text string) {
	utf16, err := windows.UTF16FromString(text)
	if err != nil {
		log.Tracef("clipboard UTF16 encode: %v", err)
		return
	}

	size := uintptr(len(utf16) * 2)
	hMem, _, _ := procGlobalAlloc.Call(gmemMoveable, size)
	if hMem == 0 {
		log.Tracef("GlobalAlloc for clipboard: allocation returned nil")
		return
	}

	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		log.Tracef("GlobalLock for clipboard: lock returned nil")
		_, _, _ = procGlobalFree.Call(hMem)
		return
	}
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), len(utf16)), utf16)
	_, _, _ = procGlobalUnlock.Call(hMem)

	r, _, lerr := procOpenClipboard.Call(0)
	if r == 0 {
		log.Tracef("OpenClipboard: %v", lerr)
		_, _, _ = procGlobalFree.Call(hMem)
		return
	}
	defer logCleanupCall("CloseClipboard", procCloseClipboard)

	_, _, _ = procEmptyClipboard.Call()
	r, _, lerr = procSetClipboardData.Call(cfUnicodeText, hMem)
	if r == 0 {
		log.Tracef("SetClipboardData: %v", lerr)
		// Ownership only transfers to the OS on success; on failure we
		// still own hMem and must free it.
		_, _, _ = procGlobalFree.Call(hMem)
	}
}

// typeUnicodeText synthesizes the given text as Unicode keystrokes via
// SendInput+KEYEVENTF_UNICODE. Used on the Winlogon secure desktop where the
// clipboard is isolated: this lets a VNC client paste a password into the
// login or credential prompt by sending ClientCutText.
func (w *WindowsInputInjector) typeUnicodeText(text string) {
	utf16, err := windows.UTF16FromString(text)
	if err != nil {
		log.Tracef("clipboard UTF16 encode: %v", err)
		return
	}
	if len(utf16) > 0 && utf16[len(utf16)-1] == 0 {
		utf16 = utf16[:len(utf16)-1]
	}
	if len(utf16) > maxTypedClipboardChars {
		log.Warnf("clipboard paste on Winlogon truncated to %d chars", maxTypedClipboardChars)
		utf16 = utf16[:maxTypedClipboardChars]
	}
	for _, c := range utf16 {
		sendKeyInput(0, c, keyeventfUnicode)
		sendKeyInput(0, c, keyeventfUnicode|keyeventfKeyUp)
	}
}

// GetClipboard reads the Windows clipboard as UTF-8 text.
func (w *WindowsInputInjector) GetClipboard() string {
	r, _, _ := procIsClipboardFormatAvailable.Call(cfUnicodeText)
	if r == 0 {
		return ""
	}

	r, _, lerr := procOpenClipboard.Call(0)
	if r == 0 {
		log.Tracef("OpenClipboard for read: %v", lerr)
		return ""
	}
	defer logCleanupCall("CloseClipboard", procCloseClipboard)

	hData, _, _ := procGetClipboardData.Call(cfUnicodeText)
	if hData == 0 {
		return ""
	}

	// Bounded by the block's own size. Whoever set the clipboard decides
	// what is in it, including whether it ends in a NUL, and this runs as
	// SYSTEM: scanning for a terminator that is not there reads past the
	// allocation into the agent's own memory and hands that to the viewer.
	size, _, _ := procGlobalSize.Call(hData)
	if size < 2 {
		return ""
	}
	ptr, _, _ := procGlobalLock.Call(hData)
	if ptr == 0 {
		return ""
	}
	defer logCleanupCallArgs("GlobalUnlock", procGlobalUnlock, hData)

	return utf16UpToNUL(unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), size/2))
}

// utf16UpToNUL decodes units up to the first NUL, or all of them when there
// is none.
func utf16UpToNUL(units []uint16) string {
	if i := slices.Index(units, 0); i >= 0 {
		units = units[:i]
	}
	return windows.UTF16ToString(units)
}

var _ InputInjector = (*WindowsInputInjector)(nil)

var _ ScreenCapturer = (*DesktopCapturer)(nil)

// ForSession returns an injector for one client that shares w's input thread
// and queue but keeps that client's buttons and modifiers to itself.
func (w *WindowsInputInjector) ForSession() InputInjector {
	return &windowsSessionInjector{w: w, st: &windowsInputState{}}
}

// InjectKey queues a key event under this session's input state.
func (s *windowsSessionInjector) InjectKey(keysym uint32, down bool) {
	s.w.injectKey(s.st, keysym, down)
}

// InjectKeyScancode queues a raw-scancode key event under this session's input
// state.
func (s *windowsSessionInjector) InjectKeyScancode(scancode, keysym uint32, down bool) {
	s.w.injectKeyScancode(s.st, scancode, keysym, down)
}

// InjectPointer queues a pointer event under this session's input state.
func (s *windowsSessionInjector) InjectPointer(buttonMask uint16, x, y, serverW, serverH int) {
	s.w.injectPointer(s.st, buttonMask, x, y, serverW, serverH, Display{})
}

// InjectPointerOnDisplay queues a pointer event for a framebuffer showing
// monitor d under this session's input state.
func (s *windowsSessionInjector) InjectPointerOnDisplay(buttonMask uint16, x, y, serverW, serverH int, d Display) {
	s.w.injectPointer(s.st, buttonMask, x, y, serverW, serverH, d)
}

// ReleaseAllInput lifts every key this session holds.
func (s *windowsSessionInjector) ReleaseAllInput() { s.w.releaseAllInput(s.st) }

// SetClipboard sets the shared clipboard; there is only one per desktop.
func (s *windowsSessionInjector) SetClipboard(text string) { s.w.SetClipboard(text) }

// GetClipboard reads the shared clipboard.
func (s *windowsSessionInjector) GetClipboard() string { return s.w.GetClipboard() }

// TypeText types text on the current input desktop. It carries no modifier
// state, so it needs no per-session view.
func (s *windowsSessionInjector) TypeText(text string) { s.w.TypeText(text) }

var (
	_ InputInjector          = (*windowsSessionInjector)(nil)
	_ displayPointerInjector = (*windowsSessionInjector)(nil)
	_ displayPointerInjector = (*WindowsInputInjector)(nil)
	_ heldInputReleaser      = (*windowsSessionInjector)(nil)
	_ heldInputReleaser      = (*WindowsInputInjector)(nil)
)
