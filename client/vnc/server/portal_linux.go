//go:build linux && !android

package server

import (
	"context"
	"errors"
	"fmt"
	"image"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/godbus/dbus/v5"
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/vnc/pipewire"
	"github.com/netbirdio/netbird/client/vnc/portal"
)

const firstFrameWait = 5 * time.Second

// EnvVNCRequirePortalDialog keeps the desktop's own consent dialog for the
// Wayland screen share. By default the agent pre-authorizes itself where the
// desktop allows it (KDE), since consent is already given through NetBird's
// approval prompt or the operator turning that prompt off.
const EnvVNCRequirePortalDialog = "NB_VNC_REQUIRE_PORTAL_DIALOG"

// modifierKeyCodes are the Linux key codes of Shift, Ctrl, Alt and Meta.
var modifierKeyCodes = []int32{
	keyLeftShift, keyRightShift, keyLeftCtrl, keyRightCtrl,
	keyLeftAlt, keyRightAlt, keyLeftMeta, keyRightMeta,
}

// portalKeysymCodes maps keysyms to Linux key codes for releasing a key that
// was pressed by scancode.
var portalKeysymCodes = sync.OnceValue(func() map[uint32]uint16 { return keymapByKeysym(nil) })

// PortalCapturer captures the screen of a Wayland session through the
// xdg-desktop-portal ScreenCast stream.
//
// The compositor sends a frame only when something changes, so the latest one
// is kept and served for as long as the screen stays still.
type PortalCapturer struct {
	session *portal.Session
	// first is the node of the first granted monitor. Its stream opens with
	// the session, backs the capturer's own methods and stays open until
	// Close.
	first uint32
	// keymaps follows the host's keyboard layout for the injectors.
	keymaps *wlKeymapSource

	// openMu serialises opening streams, so two viewers asking for the same
	// monitor share one stream.
	openMu sync.Mutex

	mu sync.Mutex
	// streams holds the open stream of each monitor someone views, keyed by
	// PipeWire node.
	streams map[uint32]*portalStream
	// closed is set by Close, so a stream still opening closes instead of
	// being installed.
	closed bool
	// gone holds, with the time they were dropped, the nodes of monitors other
	// than the first that failed to open again after their stream ended, as
	// when the monitor is unplugged. They leave the display list until
	// goneRetryAfter has passed, as a connection failure looks the same as a
	// removed monitor. openFailures counts the failed opens in a row per node.
	gone         map[uint32]time.Time
	openFailures map[uint32]int
	// streamSeq numbers the streams opened, and openedSeq holds the number of
	// the newest stream per node that delivered a frame, so a failure report
	// that arrives after a newer open succeeded is ignored.
	streamSeq uint64
	openedSeq map[uint32]uint64
	// streamEnded is closed when the first monitor's stream fails.
	streamEnded     chan struct{}
	streamEndedOnce sync.Once

	doneOnce sync.Once
	done     <-chan struct{}
}

// cursorState is the latest pointer reported next to the stream.
type cursorState struct {
	reported   bool
	visible    bool
	x, y       int
	hotX, hotY int
	serial     uint64
	sprite     *image.RGBA
}

// portalInput is the part of a portal session the injector drives.
type portalInput interface {
	Stream() portal.Stream
	Streams() []portal.Stream
	Devices() uint32
	PointerMotionAbsoluteOn(node uint32, x, y float64) error
	PointerButton(button int32, down bool) error
	PointerScroll(steps int32) error
	KeyCode(code int32, down bool) error
	KeySym(sym int32, down bool) error
	SetClipboard(text string) error
	Clipboard() string
}

// PortalInjector injects keyboard, pointer and clipboard input through the
// portal session that PortalCapturer captures from.
type PortalInjector struct {
	session portalInput
	mu      sync.Mutex
	buttons uint16
	// held records the keys this injector pressed and has not released. A
	// release of a key not in it is dropped: compositors can turn a stray
	// Caps Lock release into a toggle.
	held map[heldKey]struct{}
	// symKeys maps a keysym the client holds to the key code it went out as.
	symKeys map[uint32]symPress
	// addedShift counts the held keysyms that Shift was pressed for. That
	// Shift is kept apart from a Shift the client holds, so it is pressed for
	// the first such keysym and released with the last.
	addedShift int
	// layoutKeys maps a character keysym the client holds, sent to the
	// compositor as a keysym, to the Shift key codes the client held when it
	// was pressed and this injector lifted.
	layoutKeys map[uint32][]int32
	// layoutKeysyms enables sending character keysyms to the compositor.
	layoutKeysyms bool
	// unicodeEntry enables typing characters the host layout lacks through
	// the toolkit's Unicode entry.
	unicodeEntry bool
	// keymap returns the host's keyboard layout, or nil when it is unknown.
	keymap func() *xkbKeymap
	// chordKeys maps a character keysym the client holds, typed through the
	// host keymap, to the keys it went out as.
	chordKeys map[uint32]chordPress
	// chordSeq orders the presses in chordKeys.
	chordSeq uint64
	// forced holds the modifier keys that a held character leaves unlike the
	// viewer holds them: true for down, false for up.
	forced map[int32]bool
	// noLayoutKeysyms is set once the compositor refused a character keysym,
	// so later characters go out by key position without lifting Shift first.
	noLayoutKeysyms bool
	// capsOn tracks the host's Caps Lock from the presses sent to it, shared by
	// every viewer of the portal session.
	capsOn *atomic.Bool
}

// symPress is how a keysym press was sent: its key code and whether Shift
// was pressed for it.
type symPress struct {
	code       int32
	addedShift bool
}

// heldKey names a pressed key by how it was sent: a keysym or a key code.
type heldKey struct {
	code  int32
	isSym bool
}

// NewPortalBackend starts a portal session for the current user, asks for
// screen and input access (the user sees a dialog unless a saved token is
// accepted), and returns the capturer and injector that share it. The caller
// closes both with CloseBackend semantics: closing the capturer ends the
// session the injector uses.
func NewPortalBackend(ctx context.Context, tokenPath string) (*PortalCapturer, *PortalInjector, error) {
	// Without a PipeWire client the screen cannot be read, so no portal
	// session, consent dialog or restore token is started for nothing.
	if !pipewire.Available() {
		return nil, nil, fmt.Errorf("start portal session: %w", pipewire.ErrUnavailable)
	}
	session, err := portal.Start(ctx, portal.Options{
		TokenPath:    tokenPath,
		Clipboard:    true,
		AppID:        AgentAppID,
		PreAuthorize: !portalDialogRequired(),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("start portal session: %w", err)
	}

	first := session.Stream().NodeID
	ps := newPortalStream(first)
	stream, err := pipewire.Open(session.TakePipeWireFD(), first, ps.onFrame)
	if err != nil {
		session.Close()
		return nil, nil, fmt.Errorf("open pipewire stream: %w", err)
	}
	ps.stream = stream
	c := &PortalCapturer{
		session:     session,
		first:       first,
		streams:     map[uint32]*portalStream{first: ps},
		streamEnded: make(chan struct{}),
	}
	c.keymaps = startWaylandKeymap()
	go c.watchFirstStream(stream)

	if session.Devices()&portal.DevicePointer == 0 || session.Devices()&portal.DeviceKeyboard == 0 {
		log.Warnf("portal: remote input was not allowed (devices %#x), the session is view-only", session.Devices())
	}
	inj := newPortalInjector(session)
	inj.keymap = c.keymaps.keymap
	return c, inj, nil
}

// portalDialogRequired reports whether EnvVNCRequirePortalDialog asks to keep
// the desktop's consent dialog.
func portalDialogRequired() bool {
	val := os.Getenv(EnvVNCRequirePortalDialog)
	if val == "" {
		return false
	}
	required, err := strconv.ParseBool(val)
	if err != nil {
		log.Warnf("failed to parse %s, keeping the consent dialog: %v", EnvVNCRequirePortalDialog, err)
		return true
	}
	return required
}

// watchFirstStream closes streamEnded when the first monitor's stream ends.
func (c *PortalCapturer) watchFirstStream(st *pipewire.Stream) {
	<-st.Done()
	c.streamEndedOnce.Do(func() { close(c.streamEnded) })
}

// convertFrame writes f into dst as tightly packed opaque RGBA.
func convertFrame(dst []byte, f pipewire.Frame) {
	rowLen := f.Width * 4
	for y := 0; y < f.Height; y++ {
		src := f.Data[y*f.Stride : y*f.Stride+rowLen]
		out := dst[y*rowLen : (y+1)*rowLen]
		switch f.Format {
		case pipewire.FormatBGRx, pipewire.FormatBGRA:
			swizzleBGRAtoRGBA(out, src)
		default:
			copy(out, src)
			for i := 3; i < len(out); i += 4 {
				out[i] = 0xff
			}
		}
	}
}

// primary returns the first monitor's stream, which the capturer's own
// methods read.
func (c *PortalCapturer) primary() *portalStream {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ps := c.streams[c.first]; ps != nil {
		return ps
	}
	// Closed: a stream that never delivers, so callers see the session end.
	return newPortalStream(c.first)
}

// Width returns the first monitor's width in pixels, or 0 before its first
// frame.
func (c *PortalCapturer) Width() int {
	w, _ := c.primary().size()
	return w
}

// Height returns the first monitor's height in pixels, or 0 before its
// first frame.
func (c *PortalCapturer) Height() int {
	_, h := c.primary().size()
	return h
}

// Capture returns a copy of the first monitor's latest frame.
func (c *PortalCapturer) Capture() (*image.RGBA, error) {
	return c.primary().capture(c.Done)
}

// CaptureInto copies the first monitor's latest frame into dst, which must
// match its size.
func (c *PortalCapturer) CaptureInto(dst *image.RGBA) error {
	return c.primary().captureInto(dst, c.Done)
}

// Cursor implements cursorSource for the first monitor.
func (c *PortalCapturer) Cursor() (*image.RGBA, int, int, uint64, error) {
	return c.primary().cursorSprite()
}

// CursorPos implements cursorPositionSource for the first monitor.
func (c *PortalCapturer) CursorPos() (int, int, error) {
	return c.primary().cursorPos()
}

// Done is closed when capture has ended: the first monitor's stream failed
// or the portal closed the session. Every call returns the same channel.
func (c *PortalCapturer) Done() <-chan struct{} {
	c.doneOnce.Do(func() {
		c.done = firstClosed(c.streamEnded, c.session.Closed())
	})
	return c.done
}

// Close stops capture and ends the portal session.
func (c *PortalCapturer) Close() {
	c.mu.Lock()
	c.closed = true
	streams := c.streams
	c.streams = nil
	c.mu.Unlock()
	for _, ps := range streams {
		if ps.stream != nil {
			ps.stream.Close()
		}
	}
	c.session.Close()
	c.keymaps.Close()
}

// RFB pointer button mask bits and the Linux button codes they map to.
var portalButtons = []struct {
	bit  uint16
	code int32
}{
	{0x01, 0x110},   // left
	{0x02, 0x112},   // middle
	{0x04, 0x111},   // right
	{1 << 7, 0x113}, // back
	{1 << 8, 0x114}, // forward
}

const (
	maskWheelUp   = 1 << 3
	maskWheelDown = 1 << 4
)

func newPortalInjector(session portalInput) *PortalInjector {
	return &PortalInjector{session: session, capsOn: &atomic.Bool{}, layoutKeysyms: desktopAddsKeysymModifiers(), unicodeEntry: unicodeEntryEnabled()}
}

// gnomeShellOwner reports whether GNOME Shell is on the session bus. A variable
// so tests can replace it.
var gnomeShellOwner = func() bool {
	conn, err := dbus.SessionBus()
	if err != nil {
		return false
	}
	var owned bool
	if err := conn.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, "org.gnome.Shell").Store(&owned); err != nil {
		return false
	}
	return owned
}

var (
	desktopKeysymsOnce sync.Once
	desktopKeysyms     bool
)

// desktopAddsKeysymModifiers reports whether the desktop's compositor presses
// the modifiers a character keysym needs, as GNOME's does. KWin finds the key
// for a keysym but leaves the modifiers to the client, so there characters
// keep going out by key position, which is right on a US layout. The answer
// comes from the session bus rather than the environment, which the agent
// does not inherit.
func desktopAddsKeysymModifiers() bool {
	desktopKeysymsOnce.Do(func() {
		desktopKeysyms = gnomeShellOwner()
		log.Debugf("portal: compositor adds keysym modifiers: %v", desktopKeysyms)
	})
	return desktopKeysyms
}

// InputAllowed implements inputGate: the user allowed both keyboard and
// pointer control when sharing the screen.
func (p *PortalInjector) InputAllowed() bool {
	want := portal.DeviceKeyboard | portal.DevicePointer
	return p.session.Devices()&want == want
}

// track records a press or release and reports whether it should be sent.
func (p *PortalInjector) track(k heldKey, down bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if down {
		if p.held == nil {
			p.held = make(map[heldKey]struct{})
		}
		p.held[k] = struct{}{}
		if !k.isSym {
			delete(p.forced, k.code)
		}
		return true
	}
	if _, ok := p.held[k]; !ok {
		return false
	}
	delete(p.held, k)
	if !k.isSym {
		delete(p.forced, k.code)
	}
	return true
}

// InjectKey presses or releases an X11 keysym. A keysym on a US keyboard is
// sent as that key code, with Shift pressed around it when the character needs
// it: compositors can leave Shift held after a keysym that needs it. Only a
// keysym with no key goes to the portal as a keysym. A release of a key this
// injector did not press is not sent.
func (p *PortalInjector) InjectKey(keysym uint32, down bool) {
	if down {
		p.pressKeysym(keysym)
		return
	}
	p.releaseKeysym(keysym)
}

func (p *PortalInjector) pressKeysym(keysym uint32) {
	if p.repeatPress(keysym) || p.pressAsCharacter(keysym) {
		return
	}
	code, shift, ok := p.positionKey(keysym)
	if !ok {
		p.track(heldKey{code: int32(keysym), isSym: true}, true)
		if err := p.session.KeySym(int32(keysym), true); err != nil {
			log.Tracef("portal key: %v", err)
		}
		return
	}
	// Under Caps Lock a letter can need Shift up while the viewer holds it.
	var lifted []int32
	p.mu.Lock()
	if !shift && capsInvertsShift(keysym, p.capsLockOn(), nil) {
		lifted = p.heldShiftsLocked()
	}
	addShift := shift && !p.clientHoldsShiftLocked()
	pressShift := addShift && p.addedShift == 0
	if addShift {
		p.addedShift++
	}
	if p.symKeys == nil {
		p.symKeys = make(map[uint32]symPress)
	}
	p.symKeys[keysym] = symPress{code: int32(code), addedShift: addShift}
	p.mu.Unlock()

	if pressShift {
		p.sendRawCode(keyLeftShift, true)
	}
	for _, shiftCode := range lifted {
		p.sendRawCode(shiftCode, false)
	}
	p.sendCode(int32(code), true)
	for _, shiftCode := range lifted {
		p.sendRawCode(shiftCode, true)
	}
}

// repeatPress handles a further press of a held keysym, which is how
// auto-repeat arrives. The repeat goes the way the first press went, even if
// the host layout became known since.
func (p *PortalInjector) repeatPress(keysym uint32) bool {
	p.mu.Lock()
	_, chord := p.chordKeys[keysym]
	_, layout := p.layoutKeys[keysym]
	sp, position := p.symKeys[keysym]
	_, raw := p.held[heldKey{code: int32(keysym), isSym: true}]
	p.mu.Unlock()

	switch {
	case chord, layout:
		// The held key repeats in the compositor.
		return true
	case position:
		p.sendCode(sp.code, true)
		return true
	case raw:
		if err := p.session.KeySym(int32(keysym), true); err != nil {
			log.Tracef("portal key: %v", err)
		}
		return true
	}
	return false
}

// heldShiftsLocked returns the Shift keys the client holds.
func (p *PortalInjector) heldShiftsLocked() []int32 {
	var codes []int32
	for _, code := range []int32{keyLeftShift, keyRightShift} {
		if _, held := p.held[heldKey{code: code}]; held {
			codes = append(codes, code)
		}
	}
	return codes
}

// pressAsCharacter presses keysym as the character it names, whatever key
// that takes on the host. It reports false for a key that goes out by
// position: Space, which keeps the viewer's modifiers, and a shortcut key the
// host keymap does not have.
func (p *PortalInjector) pressAsCharacter(keysym uint32) bool {
	if keysym == ' ' {
		return false
	}
	if p.pressKeymapChar(keysym) {
		return true
	}
	if p.shortcutHeld() && !p.holdsLayoutChar(keysym) {
		return false
	}
	if p.pressUnicodeEntry(keysym) {
		return true
	}
	return isLayoutKeysym(keysym) && p.usesLayoutKeysyms() && p.pressLayoutChar(keysym)
}

// shortcutHeld reports whether the viewer holds Control, Alt or the logo key,
// which make the next key part of a shortcut.
func (p *PortalInjector) shortcutHeld() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, code := range []int32{keyLeftCtrl, keyRightCtrl, keyLeftAlt, keyLeftMeta, keyRightMeta} {
		if _, ok := p.held[heldKey{code: code}]; ok {
			return true
		}
	}
	return false
}

func (p *PortalInjector) holdsLayoutChar(keysym uint32) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.layoutKeys[keysym]
	return ok
}

func (p *PortalInjector) capsLockOn() bool {
	return p.capsOn != nil && p.capsOn.Load()
}

// positionKey returns the US keyboard key for keysym and the Shift that types
// it in the host's Caps Lock state.
func (p *PortalInjector) positionKey(keysym uint32) (code uint16, shift, ok bool) {
	code, shift, ok = keysymKey(keysym)
	return code, shift != capsInvertsShift(keysym, p.capsLockOn(), nil), ok
}

func (p *PortalInjector) releaseKeysym(keysym uint32) {
	if p.releaseKeymapChar(keysym) {
		return
	}
	if p.releaseLayoutChar(keysym) {
		return
	}
	p.mu.Lock()
	sp, ok := p.takeSymPressLocked(keysym)
	releaseShift := ok && p.endSymPressLocked(sp)
	p.mu.Unlock()
	if ok {
		p.sendSymRelease(sp, releaseShift)
		return
	}
	if p.track(heldKey{code: int32(keysym), isSym: true}, false) {
		if err := p.session.KeySym(int32(keysym), false); err != nil {
			log.Tracef("portal key: %v", err)
		}
		return
	}
	// A client that pressed by scancode may release by keysym.
	if code, ok := portalKeysymCodes()[keysym]; ok {
		p.sendCode(int32(code), false)
	}
}

// usesLayoutKeysyms reports whether character keysyms go to the compositor.
func (p *PortalInjector) usesLayoutKeysyms() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.layoutKeysyms && !p.noLayoutKeysyms
}

// isLayoutKeysym reports whether keysym is a printable ASCII character, which
// the compositor types through the keyboard layout of the desktop.
func isLayoutKeysym(keysym uint32) bool {
	return keysym >= 0x20 && keysym <= 0x7e
}

// pressLayoutChar sends a character keysym to the compositor, which finds the
// key and modifiers for it in the layout the desktop uses, so the character
// comes out right whatever layout the viewer has. The viewer's Shift is lifted
// for the press, since the viewer pressed it for its own layout and the
// compositor adds the Shift the character needs. It reports false when the
// compositor does not take keysyms, so the key goes out by position instead.
func (p *PortalInjector) pressLayoutChar(keysym uint32) bool {
	p.mu.Lock()
	lifted := p.heldShiftsLocked()
	// The other case of a held letter is the same key. Its release may never
	// come, as when 'K' is pressed under Shift and 'k' follows once Shift is
	// up, so it ends here.
	var sameKey []uint32
	for sym := range p.layoutKeys {
		if unicode.ToLower(rune(sym)) == unicode.ToLower(rune(keysym)) {
			sameKey = append(sameKey, sym)
		}
	}
	p.mu.Unlock()
	for _, sym := range sameKey {
		p.releaseLayoutChar(sym)
	}

	for _, code := range lifted {
		p.sendRawCode(code, false)
	}
	if err := p.session.KeySym(int32(keysym), true); err != nil {
		if portalTimedOut(err) {
			p.abandonKeysym(keysym, lifted)
			return true
		}
		p.refuseLayoutKeysyms(err)
		for _, code := range lifted {
			p.sendRawCode(code, true)
		}
		return false
	}
	p.mu.Lock()
	if p.layoutKeys == nil {
		p.layoutKeys = make(map[uint32][]int32)
	}
	p.layoutKeys[keysym] = lifted
	p.mu.Unlock()
	return true
}

// refuseLayoutKeysyms sends later characters by key position.
func (p *PortalInjector) refuseLayoutKeysyms(err error) {
	log.Infof("portal: the compositor does not take character keysyms (%v), typing by key position", err)
	p.mu.Lock()
	p.noLayoutKeysyms = true
	p.mu.Unlock()
}

// portalTimedOut reports whether err means the portal did not answer in time,
// so it may still apply the event.
func portalTimedOut(err error) bool {
	return errors.Is(err, portal.ErrPortalStalled) || errors.Is(err, context.DeadlineExceeded)
}

// abandonKeysym gives up on a character keysym press that got no answer. The
// session keeps the release and sends it once the portal answers again.
func (p *PortalInjector) abandonKeysym(keysym uint32, lifted []int32) {
	if err := p.session.KeySym(int32(keysym), false); err != nil {
		log.Debugf("portal key release: %v", err)
	}
	for _, code := range lifted {
		p.sendRawCode(code, true)
	}
}

// releaseLayoutChar ends a press made by pressLayoutChar. A viewer can release
// a character under another keysym than it pressed it with, such as 'A'
// pressed and 'a' released once Shift is up, so a release falls back to the
// press of the same letter in the other case. It reports whether keysym was
// such a press.
func (p *PortalInjector) releaseLayoutChar(keysym uint32) bool {
	p.mu.Lock()
	sym, lifted, ok := p.takeLayoutPressLocked(keysym)
	var restore []int32
	for _, code := range lifted {
		if _, held := p.held[heldKey{code: code}]; held {
			restore = append(restore, code)
		}
	}
	clientShift := p.clientHoldsShiftLocked()
	p.mu.Unlock()
	if !ok {
		return false
	}
	if err := p.session.KeySym(int32(sym), false); err != nil {
		log.Tracef("portal key: %v", err)
	}
	if !clientShift {
		// Some compositors leave the Shift they added for a character held.
		p.sendRawCode(keyLeftShift, false)
		p.sendRawCode(keyRightShift, false)
	}
	for _, code := range restore {
		p.sendRawCode(code, true)
	}
	return true
}

// takeLayoutPressLocked removes and returns the press that a release of
// keysym ends.
func (p *PortalInjector) takeLayoutPressLocked(keysym uint32) (uint32, []int32, bool) {
	if lifted, ok := p.layoutKeys[keysym]; ok {
		delete(p.layoutKeys, keysym)
		return keysym, lifted, true
	}
	for sym, lifted := range p.layoutKeys {
		if unicode.ToLower(rune(sym)) == unicode.ToLower(rune(keysym)) {
			delete(p.layoutKeys, sym)
			return sym, lifted, true
		}
	}
	return 0, nil, false
}

// takeSymPressLocked removes and returns the press a keysym release ends. A
// client can release a key under another keysym than it pressed it with, such
// as 'A' pressed and 'a' released once Shift is up, so a release falls back
// to the press sent as the same key code.
func (p *PortalInjector) takeSymPressLocked(keysym uint32) (symPress, bool) {
	if sp, ok := p.symKeys[keysym]; ok {
		delete(p.symKeys, keysym)
		return sp, true
	}
	code, _, ok := keysymKey(keysym)
	if !ok {
		return symPress{}, false
	}
	return p.takeSymPressByCodeLocked(int32(code))
}

// takeSymPressByCodeLocked removes and returns the keysym press sent as code.
func (p *PortalInjector) takeSymPressByCodeLocked(code int32) (symPress, bool) {
	for sym, sp := range p.symKeys {
		if sp.code == code {
			delete(p.symKeys, sym)
			return sp, true
		}
	}
	return symPress{}, false
}

// endSymPressLocked drops the Shift a keysym press added and reports whether
// that Shift must now be released: no other press still needs it and the
// client does not hold Left Shift, which is the same key.
func (p *PortalInjector) endSymPressLocked(sp symPress) bool {
	if !sp.addedShift {
		return false
	}
	p.addedShift--
	_, clientLeft := p.held[heldKey{code: keyLeftShift}]
	return p.addedShift == 0 && !clientLeft
}

// sendSymRelease releases a keysym press's key code, then the added Shift.
func (p *PortalInjector) sendSymRelease(sp symPress, releaseShift bool) {
	p.sendCode(sp.code, false)
	if releaseShift {
		p.sendRawCode(keyLeftShift, false)
	}
}

// clientHoldsShiftLocked reports whether the client holds a Shift key.
func (p *PortalInjector) clientHoldsShiftLocked() bool {
	_, left := p.held[heldKey{code: keyLeftShift}]
	_, right := p.held[heldKey{code: keyRightShift}]
	return left || right
}

// sendRawCode presses or releases a key code outside the client's held set,
// for the Shift this injector adds around keysyms that need it.
func (p *PortalInjector) sendRawCode(code int32, down bool) {
	if err := p.session.KeyCode(code, down); err != nil {
		log.Tracef("portal key code: %v", err)
	}
}

// sendCode presses or releases a Linux key code, dropping a release of a key
// this injector does not hold.
func (p *PortalInjector) sendCode(code int32, down bool) {
	p.mu.Lock()
	_, repeat := p.held[heldKey{code: code}]
	p.mu.Unlock()
	if !p.track(heldKey{code: code}, down) {
		return
	}
	err := p.session.KeyCode(code, down)
	if err != nil {
		log.Tracef("portal key code: %v", err)
	}
	// A press that ran out of time may still be applied.
	applied := err == nil || errors.Is(err, context.DeadlineExceeded)
	if code == keyCapsLock && down && !repeat && applied && p.capsOn != nil {
		p.capsOn.Store(!p.capsOn.Load())
	}
}

// InjectKeyScancode presses or releases a key by its QEMU scancode, which does
// not depend on the keyboard layout, and falls back to the keysym when the
// scancode has no Linux key code.
func (p *PortalInjector) InjectKeyScancode(scancode, keysym uint32, down bool) {
	code := qemuScancodeToLinuxKey(scancode)
	if code == 0 {
		p.InjectKey(keysym, down)
		return
	}
	if !down {
		// A key pressed by keysym may be released by scancode.
		if p.releaseKeymapChar(keysym) || p.releaseLayoutChar(keysym) {
			return
		}
		p.mu.Lock()
		sp, ok := p.takeSymPressByCodeLocked(int32(code))
		releaseShift := ok && p.endSymPressLocked(sp)
		p.mu.Unlock()
		if ok {
			p.sendSymRelease(sp, releaseShift)
			return
		}
	}
	p.sendCode(int32(code), down)
}

// InjectPointer moves the pointer on the first granted monitor and applies
// the change in the RFB button mask since the previous call.
func (p *PortalInjector) InjectPointer(buttonMask uint16, x, y, serverW, serverH int) {
	st := p.session.Stream()
	p.InjectPointerOnDisplay(buttonMask, x, y, serverW, serverH,
		Display{ID: DisplayID(st.NodeID), Width: st.Width, Height: st.Height})
}

// InjectPointerOnDisplay moves the pointer on the monitor stream d, whose ID
// is its PipeWire node, and applies the change in the RFB button mask since
// the previous call.
func (p *PortalInjector) InjectPointerOnDisplay(buttonMask uint16, x, y, serverW, serverH int, d Display) {
	if serverW <= 0 || serverH <= 0 {
		return
	}
	// Pointer coordinates are in the stream's logical size, which can differ
	// from the pixel size when the desktop is scaled.
	w, h := serverW, serverH
	if d.Width > 0 && d.Height > 0 {
		w, h = d.Width, d.Height
	}
	// A node this session did not grant belongs to another portal session, whose
	// view the viewer still holds. Its input is dropped until the viewer has a
	// view of this session.
	if !portalHasStream(p.session.Streams(), uint32(d.ID)) {
		log.Tracef("portal pointer: node %d is not a stream of this session", d.ID)
		return
	}
	x, y = clampToFrame(x, y, serverW, serverH)
	motionErr := p.session.PointerMotionAbsoluteOn(uint32(d.ID), float64(x*w)/float64(serverW), float64(y*h)/float64(serverH))
	if motionErr != nil {
		log.Tracef("portal pointer: %v", motionErr)
	}

	p.mu.Lock()
	prev := p.buttons
	if motionErr != nil {
		// A press must land where the pointer was moved to, so it is neither
		// sent nor remembered as held. Releases still go out.
		buttonMask &= prev
	}
	p.buttons = buttonMask
	p.mu.Unlock()

	for _, b := range portalButtons {
		pressed, was := buttonMask&b.bit != 0, prev&b.bit != 0
		if pressed != was {
			if err := p.session.PointerButton(b.code, pressed); err != nil {
				log.Tracef("portal button: %v", err)
			}
		}
	}
	// A wheel notch is a press of button 4 or 5; only the press edge scrolls.
	if buttonMask&maskWheelUp != 0 && prev&maskWheelUp == 0 {
		_ = p.session.PointerScroll(-1)
	}
	if buttonMask&maskWheelDown != 0 && prev&maskWheelDown == 0 {
		_ = p.session.PointerScroll(1)
	}
}

// SetClipboard offers text to the desktop clipboard.
func (p *PortalInjector) SetClipboard(text string) {
	if err := p.session.SetClipboard(text); err != nil {
		log.Debugf("portal clipboard: %v", err)
	}
}

// GetClipboard returns the text the desktop clipboard last offered.
func (p *PortalInjector) GetClipboard() string {
	return p.session.Clipboard()
}

// TypeText types text as key presses. Characters outside Latin-1 use the X11
// Unicode keysym range, so any text the keyboard layout cannot produce still
// arrives. Modifiers the client holds, such as the Ctrl of the Ctrl+V that
// asked for the paste, are released for the duration and pressed again
// afterwards, or each character would land as a shortcut. The typed keys stay
// out of the client's held-key records, so a key the client holds keeps its
// own press and Shift accounting.
func (p *PortalInjector) TypeText(text string) {
	held := p.suspendModifiers()
	defer p.resumeModifiers(held)
	for _, r := range text {
		sym := uint32(r)
		if r > 0xff {
			sym = 0x01000000 | uint32(r)
		}
		switch r {
		case '\r':
			// CRLF line ends type one Return, from the '\n'.
			continue
		case '\n':
			sym = 0xff0d // Return
		case '\t':
			sym = 0xff09 // Tab
		}
		p.typeKeysym(sym)
	}
}

// typeKeysym presses and releases one keysym for TypeText, with Shift around
// it when the character needs it, bypassing the held-key records.
func (p *PortalInjector) typeKeysym(keysym uint32) {
	if p.typeKeymapChar(keysym) {
		return
	}
	if p.enterUnicodeKeysym(keysym) {
		return
	}
	code, shift, ok := p.positionKey(keysym)
	if isLayoutKeysym(keysym) && p.usesLayoutKeysyms() && p.typeLayoutKeysym(keysym) {
		return
	}
	if !ok {
		for _, down := range []bool{true, false} {
			if err := p.session.KeySym(int32(keysym), down); err != nil {
				log.Tracef("portal key: %v", err)
			}
		}
		return
	}
	if shift {
		p.sendRawCode(keyLeftShift, true)
	}
	p.sendRawCode(int32(code), true)
	p.sendRawCode(int32(code), false)
	if shift {
		p.sendRawCode(keyLeftShift, false)
	}
}

// typeLayoutKeysym taps a character keysym through the compositor. It reports
// false when the compositor refuses it.
func (p *PortalInjector) typeLayoutKeysym(keysym uint32) bool {
	err := p.session.KeySym(int32(keysym), true)
	if err != nil && !portalTimedOut(err) {
		p.refuseLayoutKeysyms(err)
		return false
	}
	if releaseErr := p.session.KeySym(int32(keysym), false); releaseErr != nil {
		log.Debugf("portal key release: %v", releaseErr)
	}
	if err == nil {
		p.sendRawCode(keyLeftShift, false)
		p.sendRawCode(keyRightShift, false)
	}
	return true
}

// suspendedModifiers is what suspendModifiers lifted for TypeText.
type suspendedModifiers struct {
	codes []int32
	// addedShift is the count of keysym presses holding the Shift this
	// injector added, and rawShift whether that Shift had to be lifted on its
	// own because the client does not hold Left Shift as well.
	addedShift int
	rawShift   bool
}

// suspendModifiers releases every modifier key the client holds, the ones held
// characters pressed and the Shift this injector added for held keysyms, so
// text types unmodified.
func (p *PortalInjector) suspendModifiers() suspendedModifiers {
	var sm suspendedModifiers
	p.mu.Lock()
	for _, code := range modifierKeyCodes {
		if _, ok := p.held[heldKey{code: code}]; ok {
			sm.codes = append(sm.codes, code)
		}
	}
	forced := p.forced
	p.forced = nil
	_, clientLeft := p.held[heldKey{code: keyLeftShift}]
	sm.addedShift = p.addedShift
	sm.rawShift = sm.addedShift > 0 && !clientLeft
	p.addedShift = 0
	p.mu.Unlock()
	for code, down := range forced {
		if down {
			p.sendRawCode(code, false)
		}
	}
	for _, code := range sm.codes {
		if down, ok := forced[code]; ok && !down {
			// Already up on the host.
			p.track(heldKey{code: code}, false)
			continue
		}
		p.sendCode(code, false)
	}
	if sm.rawShift {
		p.sendRawCode(keyLeftShift, false)
	}
	return sm
}

// resumeModifiers presses again what suspendModifiers lifted.
func (p *PortalInjector) resumeModifiers(sm suspendedModifiers) {
	for _, code := range sm.codes {
		p.sendCode(code, true)
	}
	p.mu.Lock()
	p.addedShift += sm.addedShift
	p.mu.Unlock()
	if sm.rawShift {
		p.sendRawCode(keyLeftShift, true)
	}
	p.syncMods(p.hostKeymap(), p.latestChord())
}

// ForSession implements sessionInputFactory: each viewer gets its own record
// of what it holds, over the same portal session.
func (p *PortalInjector) ForSession() InputInjector {
	inj := newPortalInjector(p.session)
	inj.keymap = p.keymap
	inj.capsOn = p.capsOn
	return inj
}

// ReleaseAllInput releases every key this injector holds, including the Shift
// it added for keysyms, and forgets them. It is for a viewer that goes away
// mid-press.
func (p *PortalInjector) ReleaseAllInput() {
	var codes, syms []int32
	p.mu.Lock()
	for k := range p.held {
		if k.isSym {
			syms = append(syms, k.code)
		} else {
			codes = append(codes, k.code)
		}
	}
	_, clientLeft := p.held[heldKey{code: keyLeftShift}]
	rawShift := p.addedShift > 0 && !clientLeft
	for sym := range p.layoutKeys {
		syms = append(syms, int32(sym))
	}
	p.held, p.symKeys, p.addedShift, p.layoutKeys = nil, nil, 0, nil
	chordMods := p.takeChordModsLocked()
	p.mu.Unlock()

	for _, code := range chordMods {
		p.sendRawCode(code, false)
	}

	for _, code := range codes {
		p.sendRawCode(code, false)
	}
	for _, sym := range syms {
		if err := p.session.KeySym(sym, false); err != nil {
			log.Tracef("portal key: %v", err)
		}
	}
	if rawShift {
		p.sendRawCode(keyLeftShift, false)
	}
}

// keysymKey returns the US keyboard key code for a keysym and whether it needs
// Shift. ok is false for a keysym no key produces.
func keysymKey(keysym uint32) (code uint16, shift, ok bool) {
	if keysym >= 0x20 && keysym <= 0x7e {
		return keyForRune(rune(keysym))
	}
	code, ok = portalKeysymCodes()[keysym]
	return code, false, ok
}

var (
	_ ScreenCapturer      = (*PortalCapturer)(nil)
	_ captureIntoer       = (*PortalCapturer)(nil)
	_ InputInjector       = (*PortalInjector)(nil)
	_ sessionInputFactory = (*PortalInjector)(nil)
	_ heldInputReleaser   = (*PortalInjector)(nil)
)

// firstClosed returns a channel that is closed once a or b is closed.
func firstClosed(a, b <-chan struct{}) <-chan struct{} {
	ch := make(chan struct{})
	go func() {
		defer close(ch)
		select {
		case <-a:
		case <-b:
		}
	}()
	return ch
}
