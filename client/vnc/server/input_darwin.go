//go:build darwin && !ios

package server

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/ebitengine/purego"
	log "github.com/sirupsen/logrus"
)

// Core Graphics event constants.
const (
	kCGEventSourceStateCombinedSessionState int32 = 0

	kCGEventLeftMouseDown     int32 = 1
	kCGEventLeftMouseUp       int32 = 2
	kCGEventRightMouseDown    int32 = 3
	kCGEventRightMouseUp      int32 = 4
	kCGEventMouseMoved        int32 = 5
	kCGEventLeftMouseDragged  int32 = 6
	kCGEventRightMouseDragged int32 = 7
	kCGEventKeyDown           int32 = 10
	kCGEventKeyUp             int32 = 11
	kCGEventFlagsChanged      int32 = 12
	kCGEventOtherMouseDown    int32 = 25
	kCGEventOtherMouseUp      int32 = 26

	kCGMouseButtonLeft   int32 = 0
	kCGMouseButtonRight  int32 = 1
	kCGMouseButtonCenter int32 = 2

	kCGHIDEventTap int32 = 0

	// kCGEventFlagMaskSecondaryFn is the CGEventFlags bit Apple sets when
	// a key was activated via the Fn modifier on internal keyboards. The
	// navigation cluster (ForwardDelete, Home, End, PageUp, PageDown,
	// Help/Insert, arrows) lives in the Fn-shifted region of an Apple
	// keyboard, so synthesising those keycodes without this bit leaves the
	// system in a confused "Fn implied" state where the next plain
	// letter is treated as a menu accelerator.
	kCGEventFlagMaskSecondaryFn uint64 = 0x00800000

	// The modifier bits macOS reads off an event to decide what a keystroke
	// means. A synthesised key event carries its own modifier state: pressing
	// the Shift keycode first does not shift the key that follows, which is why
	// every posted event has to spell its modifiers out.
	kCGEventFlagMaskAlphaShift uint64 = 0x00010000
	kCGEventFlagMaskShift      uint64 = 0x00020000
	kCGEventFlagMaskControl    uint64 = 0x00040000
	kCGEventFlagMaskAlternate  uint64 = 0x00080000
	kCGEventFlagMaskCommand    uint64 = 0x00100000

	// kCGMouseEventClickState (event field 1) tells macOS how many
	// consecutive clicks of this button have happened. Without it, a
	// double click looks like two independent single clicks and apps
	// never see the dblclick (window-bar maximize, text word-select, ...).
	kCGMouseEventClickState int32 = 1

	// kCGKeyboardEventKeycode (event field 9) names the physical key on a
	// flagsChanged event, which is how apps tell left Shift from right.
	kCGKeyboardEventKeycode int32 = 9

	// doubleClickWindow is the upper bound on the gap between two
	// down events that still counts as a multi-click. macOS reads the
	// user's setting from CGEventSourceGetDoubleClickInterval; 500ms is
	// the default and works as a safe injection-side ceiling.
	doubleClickWindow = 500 * time.Millisecond

	// IOKit power management constants.
	kIOPMUserActiveLocal  int32  = 0
	kIOPMAssertionLevelOn uint32 = 255
	kCFStringEncodingUTF8 uint32 = 0x08000100
)

var darwinInputOnce sync.Once

var (
	cgEventSourceCreate        func(int32) uintptr
	cgEventCreateKeyboardEvent func(uintptr, uint16, bool) uintptr
	// CGEventCreateMouseEvent takes CGPoint as two separate float64 args.
	// purego can't handle array/struct types but individual float64s work.
	cgEventCreateMouseEvent     func(uintptr, int32, float64, float64, int32) uintptr
	cgEventPost                 func(int32, uintptr)
	cgEventSetIntegerValueField func(uintptr, int32, int64)
	cgEventSetFlags             func(uintptr, uint64)
	cgEventSetType              func(uintptr, int32)
	cgEventCreateForInput       func(uintptr) uintptr
	// cgEventKeyboardSetUnicodeString attaches literal text to a keyboard
	// event, so the receiving app gets those characters whatever the active
	// keyboard layout would have produced for the keycode.
	cgEventKeyboardSetUnicodeString func(uintptr, uintptr, *uint16)
	// cgEventSourceFlagsState reads the modifier flags macOS currently holds
	// for an event-source state, which is where the real Caps Lock state is.
	cgEventSourceFlagsState func(int32) uint64

	// CGEventCreateScrollWheelEvent is variadic, call via SyscallN.
	cgEventCreateScrollWheelEventAddr uintptr

	// CGPreflight/RequestPostEventAccess (macOS 10.15+) read and ask for
	// kTCCServicePostEvent, which is the service that actually governs
	// CGEventPost. The AX calls below read kTCCServiceAccessibility, a different
	// decision that can disagree with whether injected events land.
	cgPreflightPostEventAccess func() bool
	cgRequestPostEventAccess   func() bool

	axIsProcessTrusted func() bool
	// axIsProcessTrustedWithOptions takes a CFDictionary; when the dict's
	// kAXTrustedCheckOptionPrompt key is true, macOS shows the native
	// Accessibility prompt with an "Open System Settings" button the
	// first time the process asks. The bare AXIsProcessTrusted variant is
	// a silent check that never prompts.
	axIsProcessTrustedWithOptions func(uintptr) bool
	// cfDictionaryCreate builds the options dictionary above.
	cfDictionaryCreate func(uintptr, *uintptr, *uintptr, int64, uintptr, uintptr) uintptr
	// cfBooleanTrue is the global CF boolean we cache from a Dlsym lookup.
	cfBooleanTrue uintptr
	// axTrustedCheckOptionPromptCFStr is the option key for the dict.
	axTrustedCheckOptionPromptCFStr uintptr
	// kCFTypeDictionaryKey/Value CallBacks: standard CF retain/release
	// callback tables. Required so the dict properly manages refcounts on
	// the CFString key and CFBoolean value.
	kCFTypeDictionaryKeyCallBacksAddr   uintptr
	kCFTypeDictionaryValueCallBacksAddr uintptr

	// IOKit power-management bindings used to wake the display and inhibit
	// idle sleep while a VNC client is driving input.
	iopmAssertionDeclareUserActivity func(uintptr, int32, *uint32) int32
	iopmAssertionCreateWithName      func(uintptr, uint32, uintptr, *uint32) int32
	iopmAssertionRelease             func(uint32) int32
	cfStringCreateWithCString        func(uintptr, string, uint32) uintptr

	// Cached CFStrings for assertion name and idle-sleep type.
	pmAssertionNameCFStr      uintptr
	pmPreventIdleDisplayCFStr uintptr

	// Assertion IDs. userActivityID is reused across input events so repeated
	// calls refresh the same assertion rather than create new ones.
	pmMu             sync.Mutex
	userActivityID   uint32
	preventSleepID   uint32
	preventSleepHeld bool
	// preventSleepRef tracks the refcount of held assertions across
	// concurrent injectors and sessions.
	preventSleepRef int

	darwinInputReady  bool
	darwinEventSource uintptr
)

func initDarwinInput() {
	darwinInputOnce.Do(func() {
		cg, err := purego.Dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			log.Debugf("load CoreGraphics for input: %v", err)
			return
		}

		purego.RegisterLibFunc(&cgEventSourceCreate, cg, "CGEventSourceCreate")
		purego.RegisterLibFunc(&cgEventCreateKeyboardEvent, cg, "CGEventCreateKeyboardEvent")
		purego.RegisterLibFunc(&cgEventCreateMouseEvent, cg, "CGEventCreateMouseEvent")
		purego.RegisterLibFunc(&cgEventPost, cg, "CGEventPost")
		purego.RegisterLibFunc(&cgEventSetIntegerValueField, cg, "CGEventSetIntegerValueField")
		purego.RegisterLibFunc(&cgEventSetFlags, cg, "CGEventSetFlags")
		purego.RegisterLibFunc(&cgEventSetType, cg, "CGEventSetType")
		purego.RegisterLibFunc(&cgEventCreateForInput, cg, "CGEventCreate")
		if sym, err := purego.Dlsym(cg, "CGEventKeyboardSetUnicodeString"); err == nil {
			purego.RegisterFunc(&cgEventKeyboardSetUnicodeString, sym)
		}
		if sym, err := purego.Dlsym(cg, "CGEventSourceFlagsState"); err == nil {
			purego.RegisterFunc(&cgEventSourceFlagsState, sym)
		}

		sym, err := purego.Dlsym(cg, "CGEventCreateScrollWheelEvent")
		if err == nil {
			cgEventCreateScrollWheelEventAddr = sym
		}

		if sym, err := purego.Dlsym(cg, "CGPreflightPostEventAccess"); err == nil {
			purego.RegisterFunc(&cgPreflightPostEventAccess, sym)
		}
		if sym, err := purego.Dlsym(cg, "CGRequestPostEventAccess"); err == nil {
			purego.RegisterFunc(&cgRequestPostEventAccess, sym)
		}

		if ax, err := purego.Dlopen("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices", purego.RTLD_NOW|purego.RTLD_GLOBAL); err == nil {
			if sym, err := purego.Dlsym(ax, "AXIsProcessTrusted"); err == nil {
				purego.RegisterFunc(&axIsProcessTrusted, sym)
			}
			if sym, err := purego.Dlsym(ax, "AXIsProcessTrustedWithOptions"); err == nil {
				purego.RegisterFunc(&axIsProcessTrustedWithOptions, sym)
			}
		}

		// initPowerAssertions registers cfStringCreateWithCString, which
		// initCFDictionarySymbols then uses to build the AX prompt key.
		initPowerAssertions()
		initCFDictionarySymbols()

		darwinInputReady = true
	})
}

// initCFDictionarySymbols loads the CF symbols needed to build the
// options dictionary for AXIsProcessTrustedWithOptions. Best-effort:
// failure here just leaves axIsProcessTrustedWithOptions unusable and we
// fall back to the silent check.
func initCFDictionarySymbols() {
	cf, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		log.Debugf("load CoreFoundation for AX prompt dict: %v", err)
		return
	}
	if sym, err := purego.Dlsym(cf, "CFDictionaryCreate"); err == nil {
		purego.RegisterFunc(&cfDictionaryCreate, sym)
	}
	if sym, err := purego.Dlsym(cf, "kCFTypeDictionaryKeyCallBacks"); err == nil {
		kCFTypeDictionaryKeyCallBacksAddr = sym
	}
	if sym, err := purego.Dlsym(cf, "kCFTypeDictionaryValueCallBacks"); err == nil {
		kCFTypeDictionaryValueCallBacksAddr = sym
	}
	if sym, err := purego.Dlsym(cf, "kCFBooleanTrue"); err == nil {
		// kCFBooleanTrue is a pointer-to-pointer (CFBooleanRef stored at the
		// symbol address). Dereference once to get the actual CFBoolean.
		cfBooleanTrue = *(*uintptr)(unsafe.Pointer(sym))
	}
	if cfStringCreateWithCString != nil {
		axTrustedCheckOptionPromptCFStr = cfStringCreateWithCString(0, "AXTrustedCheckOptionPrompt", kCFStringEncodingUTF8)
	}
}

func initPowerAssertions() {
	iokit, err := purego.Dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		log.Debugf("load IOKit: %v", err)
		return
	}
	cf, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		log.Debugf("load CoreFoundation for power assertions: %v", err)
		return
	}

	purego.RegisterLibFunc(&cfStringCreateWithCString, cf, "CFStringCreateWithCString")
	purego.RegisterLibFunc(&iopmAssertionDeclareUserActivity, iokit, "IOPMAssertionDeclareUserActivity")
	purego.RegisterLibFunc(&iopmAssertionCreateWithName, iokit, "IOPMAssertionCreateWithName")
	purego.RegisterLibFunc(&iopmAssertionRelease, iokit, "IOPMAssertionRelease")

	pmAssertionNameCFStr = cfStringCreateWithCString(0, "NetBird VNC input", kCFStringEncodingUTF8)
	pmPreventIdleDisplayCFStr = cfStringCreateWithCString(0, "PreventUserIdleDisplaySleep", kCFStringEncodingUTF8)
}

// wakeDisplay declares user activity so macOS treats the synthesized input as
// real HID activity, waking the display if it is asleep. Called on every key
// and pointer event; the kernel coalesces repeated calls cheaply.
func wakeDisplay() {
	if iopmAssertionDeclareUserActivity == nil || pmAssertionNameCFStr == 0 {
		return
	}
	pmMu.Lock()
	defer pmMu.Unlock()
	id := userActivityID
	r := iopmAssertionDeclareUserActivity(pmAssertionNameCFStr, kIOPMUserActiveLocal, &id)
	if r != 0 {
		log.Tracef("IOPMAssertionDeclareUserActivity returned %d", r)
		return
	}
	userActivityID = id
}

// holdPreventIdleSleep creates an assertion that keeps the display from going
// idle-to-sleep while a VNC session is active. Reference-counted so multiple
// concurrent sessions don't yank the assertion when one of them releases.
func holdPreventIdleSleep() {
	if iopmAssertionCreateWithName == nil || pmPreventIdleDisplayCFStr == 0 || pmAssertionNameCFStr == 0 {
		return
	}
	pmMu.Lock()
	defer pmMu.Unlock()
	preventSleepRef++
	if preventSleepRef > 1 {
		return
	}
	var id uint32
	r := iopmAssertionCreateWithName(pmPreventIdleDisplayCFStr, kIOPMAssertionLevelOn, pmAssertionNameCFStr, &id)
	if r != 0 {
		log.Debugf("IOPMAssertionCreateWithName returned %d", r)
		// Reset the refcount on failure so a later successful hold can take it.
		preventSleepRef = 0
		return
	}
	preventSleepID = id
	preventSleepHeld = true
}

// releasePreventIdleSleep decrements the assertion refcount and only drops
// the actual IOKit assertion on the final release.
func releasePreventIdleSleep() {
	if iopmAssertionRelease == nil {
		return
	}
	pmMu.Lock()
	defer pmMu.Unlock()
	if !preventSleepHeld || preventSleepRef == 0 {
		return
	}
	preventSleepRef--
	if preventSleepRef > 0 {
		return
	}
	if r := iopmAssertionRelease(preventSleepID); r != 0 {
		log.Debugf("IOPMAssertionRelease returned %d", r)
	}
	preventSleepHeld = false
	preventSleepID = 0
}

func ensureEventSource() uintptr {
	pmMu.Lock()
	defer pmMu.Unlock()
	if darwinEventSource != 0 {
		return darwinEventSource
	}
	darwinEventSource = cgEventSourceCreate(kCGEventSourceStateCombinedSessionState)
	return darwinEventSource
}

// MacInputInjector injects keyboard and mouse events via Core Graphics.
type MacInputInjector struct {
	// pointerMu serializes the pointer state below. One injector is shared by
	// every attach-mode session, so two clients moving the mouse at once would
	// otherwise interleave their button transitions and click counts.
	pointerMu   sync.Mutex
	lastButtons uint16
	// clickCount[i] / clickAt[i] track the multi-click sequence for
	// button i (0=left, 1=right, 2=middle). macOS apps reconstruct
	// double/triple click semantics from the kCGMouseEventClickState
	// field on each posted event, not from event timing.
	clickCount [5]int64
	clickAt    [5]time.Time
	// axDone is set once there is nothing left to ask, so the per-event check on
	// the hot path is a single atomic load.
	axDone atomic.Bool
	// axNextTry is when the cold path may run again, and axAsks counts the asks
	// made so far. Input arrives continuously, so the cold path is paced by time
	// rather than by event count.
	axNextTry atomic.Int64
	// axFirstAsk is when the first ask was made, the start of axAskWindow.
	axFirstAsk atomic.Int64
	// keyMu serializes keyboard emission. One injector is shared by every
	// attach-mode session, and a modifier transition and the key that follows
	// it have to reach the event stream as one step: interleaved with another
	// client's, one client's Shift lands on the other's keystroke.
	keyMu sync.Mutex
	// modifiers is the CGEventFlags state the remote client has built up with
	// its modifier key events, stamped onto everything posted afterwards.
	modifiers atomic.Uint64
	// optionL is set while the viewer holds Alt_L. The flags cannot tell it from
	// Mode_switch, which types characters and shares its keycode.
	optionL atomic.Bool
	// layout is the host's keyboard layout, read on the main thread. Guarded
	// by keyMu.
	layout hostLayout
	// pressed records how each held keysym was posted, so its release goes to
	// the same key with the same modifiers. Guarded by keyMu.
	pressed map[uint32]pressedKey
}

// pressedKey is how a held keysym was posted: as a key with the given
// modifiers, as a key of the US keycode table, which takes the modifiers held
// at the time, or as literal text, which has no release to post.
type pressedKey struct {
	keycode uint16
	flags   uint64
	// layoutFlags are the modifiers the layout needs for this key, so a repeat
	// can recompute flags against the modifiers held at that moment.
	layoutFlags uint64
	table       bool
	literal     bool
	char        rune
}

// NewMacInputInjector creates a macOS input injector.
func NewMacInputInjector() (*MacInputInjector, error) {
	initDarwinInput()
	if !darwinInputReady {
		return nil, fmt.Errorf("CoreGraphics not available for input injection")
	}
	m := &MacInputInjector{pressed: make(map[uint32]pressedKey)}
	if postEventAllowed() {
		m.axDone.Store(true)
	} else {
		log.Info("input permission not granted yet, asking when input arrives")
	}

	holdPreventIdleSleep()

	log.Info("macOS input injector ready")
	return m, nil
}

// ensureAccessibility asks for Accessibility while input is being delivered and
// the permission is missing. Injection happens per event, so the common path has
// to be a single atomic load.
func (m *MacInputInjector) ensureAccessibility() {
	if m.axDone.Load() {
		return
	}
	m.askAccessibility()
}

const (
	// axAskRetry is how long to leave between asks. macOS shows one permission
	// dialog at a time, and the Screen Recording one raised at agent start is
	// usually still up when the first input arrives, so the first ask is often
	// dropped without a trace. Asking again is the only way to land it, since
	// nothing in this process can observe either the dialog or the answer.
	axAskRetry = 8 * time.Second
	// axAskWindow bounds that, so a user who wants neither is left alone. It is
	// a span of time rather than a count of asks because the thing being waited
	// out is a person answering the Screen Recording dialog: a fixed three asks
	// ran out after about sixteen seconds, and a user slower than that lost
	// remote input for the whole agent. A later connection asks again from a
	// fresh process anyway.
	axAskWindow = 2 * time.Minute
)

// postEventAllowed reports whether injected events are allowed to land, reading
// kTCCServicePostEvent without prompting. This is the decision CGEventPost is
// judged by.
//
// The fallback is for hosts predating the call, where Accessibility was the gate.
// It is deliberately not used anywhere else: AXIsProcessTrusted has the side
// effect of filing the caller in the Accessibility list with the box unchecked,
// and a decision on file, even that one, stops macOS from ever showing the dialog.
// requestPostEvent asks for kTCCServicePostEvent where the call exists, and
// reports whether it is granted. Where it does not exist, Accessibility is the
// gate and there is nothing further to ask for.
func requestPostEvent() bool {
	if cgRequestPostEventAccess == nil {
		return true
	}
	return cgRequestPostEventAccess()
}

func postEventAllowed() bool {
	if cgPreflightPostEventAccess == nil {
		return axProcessTrusted()
	}
	return cgPreflightPostEventAccess()
}

// axProcessTrusted reads the Accessibility state without prompting, and registers
// the caller in the Accessibility list as a side effect. A host whose symbols
// failed to load counts as trusted: nothing can be asked or checked there.
func axProcessTrusted() bool {
	if axIsProcessTrusted == nil {
		return true
	}
	return axIsProcessTrusted()
}

// askAccessibility is the cold path of ensureAccessibility.
//
// The asks are blind. TCC answers at most once in the lifetime of a process, and
// the reads do not follow along either: both the post-event and the screen-capture
// preflight keep reporting the state the process started with, so a grant made
// during a session is invisible here. That rules out waiting for the Screen
// Recording question to be settled, and leaves repeating the ask as the only way
// to catch the moment its dialog goes away. System Settings is not opened on the
// way: the dialog carries that button itself.
func (m *MacInputInjector) askAccessibility() {
	now := time.Now()
	if now.UnixNano() < m.axNextTry.Load() {
		return
	}
	m.axNextTry.Store(now.Add(axAskRetry).UnixNano())
	m.axFirstAsk.CompareAndSwap(0, now.UnixNano())
	if now.Sub(time.Unix(0, m.axFirstAsk.Load())) >= axAskWindow {
		m.axDone.Store(true)
	}

	// AXIsProcessTrustedWithOptions is what actually puts the dialog on screen.
	// CGRequestPostEventAccess asks about the right service but returns silently
	// for a process like this one, so it is only the fallback. Neither prompts
	// when the permission is already there, so this cannot produce a stray dialog.
	switch {
	case axIsProcessTrustedWithOptions != nil:
		// Accessibility is what puts the dialog up, but CGEventPost is judged
		// by kTCCServicePostEvent. A host can have the first and not the
		// second, and returning on Accessibility alone would then never ask
		// for the one that is missing, leaving input dead for the session.
		if axProcessIsTrusted() && (postEventAllowed() || requestPostEvent()) {
			return
		}
	case cgRequestPostEventAccess != nil:
		if cgRequestPostEventAccess() {
			return
		}
	default:
		// Nothing here can prompt, so Settings is the only route.
		openPrivacyPane("Privacy_Accessibility")
		log.Warn("cannot ask for input permission on this macOS. Opened System Settings > " +
			"Privacy & Security > Accessibility; enable netbird there.")
		return
	}
	log.Warn("asked for input permission; granting it makes remote input work right away")
}

// axProcessIsTrusted asks macOS whether netbird has Accessibility access,
// and triggers the native prompt the first time when not trusted. Returns
// the current trust status either way.
func axProcessIsTrusted() bool {
	if axIsProcessTrustedWithOptions != nil &&
		cfDictionaryCreate != nil &&
		axTrustedCheckOptionPromptCFStr != 0 &&
		cfBooleanTrue != 0 &&
		kCFTypeDictionaryKeyCallBacksAddr != 0 &&
		kCFTypeDictionaryValueCallBacksAddr != 0 {
		keys := [1]uintptr{axTrustedCheckOptionPromptCFStr}
		values := [1]uintptr{cfBooleanTrue}
		dict := cfDictionaryCreate(0, &keys[0], &values[0], 1,
			kCFTypeDictionaryKeyCallBacksAddr,
			kCFTypeDictionaryValueCallBacksAddr)
		if dict != 0 {
			return axIsProcessTrustedWithOptions(dict)
		}
	}
	if axIsProcessTrusted != nil {
		return axIsProcessTrusted()
	}
	// Symbol load failed entirely. Assume trusted so we don't spam the
	// log every cycle; capture/inject calls will report concrete errors
	// if access really is missing.
	return true
}

// openPrivacyPane opens the relevant pane of System Settings so the user
// can toggle the permission without navigating manually. The
// x-apple.systempreferences URL scheme works on every macOS release from
// 10.10 onward; the per-pane anchor (Privacy_Accessibility, Privacy_ScreenCapture)
// is what System Settings/Preferences uses to land on the right row.
func openPrivacyPane(pane string) {
	url := "x-apple.systempreferences:com.apple.preference.security?" + pane
	if err := workspaceOpenURL(url); err != nil {
		log.Debugf("open privacy pane %s: %v", pane, err)
	}
}

// InjectKey simulates a key press or release. A keysym that types a character
// goes to the key that types that character on the host's current keyboard
// layout, so the result does not depend on the viewer's layout. Characters
// the layout cannot type arrive as literal text.
func (m *MacInputInjector) InjectKey(keysym uint32, down bool) {
	m.ensureAccessibility()
	wakeDisplay()
	src := ensureEventSource()
	if src == 0 {
		return
	}
	m.keyMu.Lock()
	defer m.keyMu.Unlock()
	m.trackOption(keysym, down)

	if p, ok := m.pressed[keysym]; ok {
		// A release, or a repeat of a held key, goes to the key the press
		// used, even if the layout changed in between.
		if !down {
			delete(m.pressed, keysym)
		} else if !p.table && !p.literal {
			p.flags = m.keyFlags(p.layoutFlags)
			m.pressed[keysym] = p
		}
		m.postPressed(src, p, down)
		return
	}
	if !down {
		// A release without a recorded press, such as a modifier.
		if keycode := keysymToMacKeycode(keysym); keycode != 0xFFFF {
			m.postMacKey(src, keycode, false)
		}
		return
	}
	// Space takes the keycode table, which keeps the viewer's modifiers.
	if r, ok := keysymRune(keysym); ok && r != ' ' && isTypeableRune(r) && m.postCharDown(src, keysym, r) {
		return
	}

	keycode := keysymToMacKeycode(keysym)
	if keycode == 0xFFFF {
		return
	}
	if _, isModifier := modifierFlagFor(keycode); !isModifier {
		m.pressed[keysym] = pressedKey{keycode: keycode, table: true}
	}
	m.postMacKey(src, keycode, true)
}

// ReleaseAllInput releases every key the injector holds, and the modifiers the
// viewer may have left down, so a disconnected viewer leaves no held keys or
// stale press records for the next one.
func (m *MacInputInjector) ReleaseAllInput() {
	src := ensureEventSource()
	if src == 0 {
		return
	}
	m.keyMu.Lock()
	defer m.keyMu.Unlock()
	for keysym, p := range m.pressed {
		m.postPressed(src, p, false)
		delete(m.pressed, keysym)
	}
	m.optionL.Store(false)
	for _, ks := range stickyModifierKeysyms {
		if keycode := keysymToMacKeycode(ks); keycode != 0xFFFF {
			m.postMacKey(src, keycode, false)
		}
	}
}

// postPressed posts a release or a repeat of a key recorded in m.pressed.
// Caller holds keyMu.
func (m *MacInputInjector) postPressed(src uintptr, p pressedKey, down bool) {
	switch {
	case p.literal:
		if down {
			m.typeUnicodeRune(src, p.char)
		}
	case p.table:
		m.postMacKey(src, p.keycode, down)
	default:
		m.postKeyEvent(src, p.keycode, down, p.flags)
	}
}

// postCharDown presses the key that types r on the host's layout, or types r
// as literal text when the layout has no key for it. It reports false when the
// press should go through the US keycode table instead: when the layout cannot
// be read, or when it has no key for r while Command, Control or Alt_L is held and
// the table has one, since such a shortcut is matched on key position. Caller
// holds keyMu.
func (m *MacInputInjector) postCharDown(src uintptr, keysym uint32, r rune) bool {
	held := m.modifiers.Load()
	shortcut := m.shortcutHeld(held)
	keys := m.layoutKeys()
	if k, ok := keys[r]; ok {
		flags := m.keyFlags(k.flags)
		m.pressed[keysym] = pressedKey{keycode: k.keycode, flags: flags, layoutFlags: k.flags}
		m.postKeyEvent(src, k.keycode, true, flags)
		return true
	}
	usKeycode := keysymToMacKeycode(keysym)
	if usKeycode != 0xFFFF && (keys == nil || shortcut) {
		return false
	}
	if m.typeUnicodeRune(src, r) {
		m.pressed[keysym] = pressedKey{literal: true, char: r}
	}
	return true
}

// keyFlags returns the event flags for a layout key that needs layoutFlags,
// given the modifiers the viewer holds now. A shortcut keeps every modifier the
// viewer holds: Command+Option+P must not lose its Option because P needs none.
func (m *MacInputInjector) keyFlags(layoutFlags uint64) uint64 {
	held := m.modifiers.Load()
	if m.shortcutHeld(held) {
		return held | layoutFlags
	}
	return (held &^ layoutModifierMask) | layoutFlags
}

// shortcutHeld reports whether the viewer holds Command, Control or Alt_L.
func (m *MacInputInjector) shortcutHeld(held uint64) bool {
	return held&(kCGEventFlagMaskCommand|kCGEventFlagMaskControl) != 0 || m.optionL.Load()
}

func (m *MacInputInjector) trackOption(keysym uint32, down bool) {
	if keysym == 0xffe9 {
		m.optionL.Store(down)
	}
}

// layoutKeys returns the reverse table of the host's current keyboard layout,
// or nil when it cannot be read. Caller holds keyMu.
func (m *MacInputInjector) layoutKeys() map[rune]layoutKey {
	var err error
	if !runOnMainThread(func() { err = m.layout.refresh() }) {
		m.layout.logRefreshError(errors.New("main thread not available for keyboard layout lookups"))
		return nil
	}
	if err != nil {
		m.layout.logRefreshError(err)
		return nil
	}
	m.layout.lastErr = ""
	return m.layout.keys
}

// InjectKeyScancode injects using the QEMU scancode, mapped via the
// qemuToMacVK table to Apple's virtual-keycode space. Apple uses an
// entirely different scheme from PC AT scancodes, so the table is the
// authoritative bridge. On miss we fall back to the keysym path.
func (m *MacInputInjector) InjectKeyScancode(scancode, keysym uint32, down bool) {
	m.ensureAccessibility()
	wakeDisplay()
	src := ensureEventSource()
	if src == 0 {
		return
	}
	vk, ok := qemuToMacVK[scancode]
	if !ok {
		// Fall back to the keysym path so unmapped keys still work.
		m.InjectKey(keysym, down)
		return
	}
	m.keyMu.Lock()
	defer m.keyMu.Unlock()
	m.trackOption(keysym, down)
	m.postMacKey(src, vk, down)
}

// postMacKey emits a single key down/up event via Core Graphics. For
// keycodes that live in the Fn-shifted region of an Apple keyboard we
// also emit explicit flagsChanged events around the keypress: posting
// the Fn flag on the key event alone leaves macOS's modifier state
// machine without a matching transition, which manifests as "Fn stays
// active" for the next key (e.g. the next letter activates a menu
// accelerator).
func (m *MacInputInjector) postMacKey(src uintptr, keycode uint16, down bool) {
	if bit, ok := modifierFlagFor(keycode); ok {
		m.postModifier(src, keycode, down, bit)
		return
	}

	fnShifted := isFnShiftedKeycode(keycode)
	if fnShifted && down {
		postFnFlagsChanged(src, true)
	}
	flags := m.modifiers.Load()
	if fnShifted {
		flags |= kCGEventFlagMaskSecondaryFn
	}
	m.postKeyEvent(src, keycode, down, flags)
	if fnShifted && !down {
		postFnFlagsChanged(src, false)
	}
}

// postModifier records the new modifier state and reports it the way hardware
// does, as a flagsChanged event rather than a keystroke. Apps read the modifier
// bits off each event they receive, so the state has to be attached to
// everything posted afterwards, which is what m.modifiers is for.
func (m *MacInputInjector) postModifier(src uintptr, keycode uint16, down bool, bit uint64) {
	// Caps Lock is a toggle, not a held modifier: each press flips it and the
	// release changes nothing. Treating it like Shift clears it again on
	// key-up, so the remote Caps Lock could never stay on.
	capsLock := bit == kCGEventFlagMaskAlphaShift
	if capsLock && !down {
		return
	}
	// Toggle from the state macOS actually has, not from the one this injector
	// has built up: Caps Lock may already be on when the injector starts, or be
	// toggled at the local keyboard in the meantime, and toggling a stale copy
	// would post the state the system is already in instead of a transition.
	systemCaps, haveSystemCaps := systemCapsLock()

	var flags uint64
	for {
		old := m.modifiers.Load()
		switch {
		case capsLock:
			current := old & bit
			if haveSystemCaps {
				current = systemCaps
			}
			flags = (old &^ bit) | (current ^ bit)
		case down:
			flags = old | bit
		default:
			flags = old &^ bit
		}
		if m.modifiers.CompareAndSwap(old, flags) {
			break
		}
	}

	if cgEventCreateForInput == nil || cgEventSetType == nil || cgEventSetFlags == nil {
		// No way to synthesise the transition, so fall back to the keystroke.
		m.postKeyEvent(src, keycode, down, flags)
		return
	}
	event := cgEventCreateForInput(src)
	if event == 0 {
		return
	}
	cgEventSetType(event, kCGEventFlagsChanged)
	// The keycode tells apps which physical key moved; several read it to tell
	// left from right.
	if cgEventSetIntegerValueField != nil {
		cgEventSetIntegerValueField(event, kCGKeyboardEventKeycode, int64(keycode))
	}
	cgEventSetFlags(event, flags)
	cgEventPost(kCGHIDEventTap, event)
	cfRelease(event)
}

// postKeyEvent posts one key event carrying exactly the given modifiers. The
// flags are always set, including when empty: the event source is the combined
// session state, so an event left alone inherits whatever the local user happens
// to be holding down.
func (m *MacInputInjector) postKeyEvent(src uintptr, keycode uint16, down bool, flags uint64) {
	event := cgEventCreateKeyboardEvent(src, keycode, down)
	if event == 0 {
		return
	}
	if cgEventSetFlags != nil {
		cgEventSetFlags(event, flags)
	}
	cgEventPost(kCGHIDEventTap, event)
	cfRelease(event)
}

// postFnFlagsChanged emits a synthetic Fn modifier transition so the
// system updates its global modifier state to match the key events we
// post for the navigation cluster. Without this, posting a Fn-flagged
// key event leaves macOS thinking Fn is still held after the key is
// released.
func postFnFlagsChanged(src uintptr, fnOn bool) {
	if cgEventCreateForInput == nil || cgEventSetType == nil || cgEventSetFlags == nil {
		return
	}
	event := cgEventCreateForInput(src)
	if event == 0 {
		return
	}
	cgEventSetType(event, kCGEventFlagsChanged)
	var flags uint64
	if fnOn {
		flags = kCGEventFlagMaskSecondaryFn
	}
	cgEventSetFlags(event, flags)
	cgEventPost(kCGHIDEventTap, event)
	cfRelease(event)
}

// fnShiftedKeycodes are the Apple navigation/edit keys that hardware produces
// with the Fn modifier held.
var fnShiftedKeycodes = map[uint16]struct{}{
	0x72: {}, // Help / Insert
	0x73: {}, // Home
	0x74: {}, // PageUp
	0x75: {}, // ForwardDelete
	0x77: {}, // End
	0x79: {}, // PageDown
	0x7B: {}, // Left
	0x7C: {}, // Right
	0x7D: {}, // Down
	0x7E: {}, // Up
}

// isFnShiftedKeycode reports whether keycode is one of the Apple
// navigation/edit keys that hardware produces with the Fn modifier held.
func isFnShiftedKeycode(keycode uint16) bool {
	_, ok := fnShiftedKeycodes[keycode]
	return ok
}

// InjectPointer simulates mouse movement and button events on the main
// display.
func (m *MacInputInjector) InjectPointer(buttonMask uint16, px, py, serverW, serverH int) {
	m.InjectPointerOnDisplay(buttonMask, px, py, serverW, serverH, Display{})
}

// InjectPointerOnDisplay simulates mouse movement and button events for a
// framebuffer showing display d, given in global display coordinates. A d
// without a size means the main display.
func (m *MacInputInjector) InjectPointerOnDisplay(buttonMask uint16, px, py, serverW, serverH int, d Display) {
	m.ensureAccessibility()
	wakeDisplay()
	if serverW == 0 || serverH == 0 {
		return
	}
	src := ensureEventSource()
	if src == 0 {
		return
	}

	// Held across the dispatch: dispatchPointer derives each button transition
	// from lastButtons and updates the click counters, so the read, the posted
	// events and the write have to be one step.
	m.pointerMu.Lock()
	defer m.pointerMu.Unlock()
	x, y := scalePxToLogical(px, py, serverW, serverH, d)
	m.dispatchPointer(src, buttonMask, x, y)
	m.lastButtons = buttonMask
}

// scalePxToLogical converts framebuffer coordinates (physical pixels) into
// the global logical points CGEventCreateMouseEvent expects, for a
// framebuffer showing display d. A d without a size means the main display.
// Falls back to a 1:1 mapping if the display API is unavailable.
func scalePxToLogical(px, py, serverW, serverH int, d Display) (float64, float64) {
	if d.Width > 0 && d.Height > 0 {
		return mapPointerToDisplayF(px, py, serverW, serverH, d)
	}
	x, y := float64(px), float64(py)
	if cgDisplayPixelsWide == nil || cgMainDisplayID == nil {
		return x, y
	}
	displayID := cgMainDisplayID()
	logicalW := int(cgDisplayPixelsWide(displayID))
	logicalH := int(cgDisplayPixelsHigh(displayID))
	if logicalW <= 0 || logicalH <= 0 {
		return x, y
	}
	return float64(px) * float64(logicalW) / float64(serverW),
		float64(py) * float64(logicalH) / float64(serverH)
}

func (m *MacInputInjector) dispatchPointer(src uintptr, buttonMask uint16, x, y float64) {
	// Move with the buttons that were already held, not the ones this event
	// introduces. Using the new state posts the motion as a drag before the
	// mouse-down that begins it, and as a plain move before the mouse-up that
	// ends it, so a press reads as a drag with no click and a release drops the
	// drag one event early.
	prev := m.lastButtons
	m.postMoveOrDrag(src, prev&0x01 != 0, prev&0x04 != 0, x, y)
	m.postButtonTransitions(src, buttonMask, x, y)
	m.postScrollWheel(src, prev, buttonMask)
}

func (m *MacInputInjector) postMoveOrDrag(src uintptr, leftDown, rightDown bool, x, y float64) {
	switch {
	case leftDown:
		m.postMouse(src, kCGEventLeftMouseDragged, x, y, kCGMouseButtonLeft)
	case rightDown:
		m.postMouse(src, kCGEventRightMouseDragged, x, y, kCGMouseButtonRight)
	default:
		m.postMouse(src, kCGEventMouseMoved, x, y, kCGMouseButtonLeft)
	}
}

// postButtonTransitions emits the up/down events for each button whose
// state changed against m.lastButtons, computing the click count so
// macOS recognises double / triple clicks.
func (m *MacInputInjector) postButtonTransitions(src uintptr, buttonMask uint16, x, y float64) {
	emit := func(curBit, prevBit uint16, down, up int32, button int32, idx int) {
		cur := buttonMask&curBit != 0
		prev := m.lastButtons&prevBit != 0
		if cur && !prev {
			now := time.Now()
			if !m.clickAt[idx].IsZero() && now.Sub(m.clickAt[idx]) <= doubleClickWindow {
				m.clickCount[idx]++
			} else {
				m.clickCount[idx] = 1
			}
			m.clickAt[idx] = now
			m.postMouseClick(src, down, x, y, button, m.clickCount[idx])
		} else if !cur && prev {
			count := m.clickCount[idx]
			if count == 0 {
				count = 1
			}
			m.postMouseClick(src, up, x, y, button, count)
		}
	}
	emit(0x01, 0x01, kCGEventLeftMouseDown, kCGEventLeftMouseUp, kCGMouseButtonLeft, 0)
	emit(0x04, 0x04, kCGEventRightMouseDown, kCGEventRightMouseUp, kCGMouseButtonRight, 1)
	emit(0x02, 0x02, kCGEventOtherMouseDown, kCGEventOtherMouseUp, kCGMouseButtonCenter, 2)
	// CG mouse-button numbers 3 (back) and 4 (forward) are emitted as
	// "other" events; macOS apps that swallow Browser nav (Finder, web
	// views) react to these directly.
	emit(1<<7, 1<<7, kCGEventOtherMouseDown, kCGEventOtherMouseUp, 3, 3)
	emit(1<<8, 1<<8, kCGEventOtherMouseDown, kCGEventOtherMouseUp, 4, 4)
}

// postScrollWheel posts one tick per press of a wheel button. RFB spells a
// notch as button 4 or 5 going down; a client that keeps the bit set across
// several pointer samples is still describing that one notch, so only the
// rising edge scrolls, as on the Windows and uinput backends.
func (m *MacInputInjector) postScrollWheel(src uintptr, prev, buttonMask uint16) {
	pressed := buttonMask &^ prev
	if pressed&0x08 != 0 {
		m.postScroll(src, scrollPixelsPerWheelTick)
	}
	if pressed&0x10 != 0 {
		m.postScroll(src, -scrollPixelsPerWheelTick)
	}
}

// scrollPixelsPerWheelTick is the pixel delta we post for one VNC wheel
// button event. Browser-based RFB clients typically emit one press+release
// per ~10 px of host wheel/trackpad motion, so a real gesture arrives as
// many small events; ~20 px per event keeps the resulting macOS scroll
// fluid without overshooting on a single notch.
const scrollPixelsPerWheelTick int32 = 22

func (m *MacInputInjector) postMouse(src uintptr, eventType int32, x, y float64, button int32) {
	if cgEventCreateMouseEvent == nil {
		return
	}
	event := cgEventCreateMouseEvent(src, eventType, x, y, button)
	if event == 0 {
		return
	}
	cgEventPost(kCGHIDEventTap, event)
	cfRelease(event)
}

// postMouseClick stamps the click count on the event before posting it.
// Without this stamp macOS treats every press as a fresh single click.
func (m *MacInputInjector) postMouseClick(src uintptr, eventType int32, x, y float64, button int32, clickCount int64) {
	if cgEventCreateMouseEvent == nil {
		return
	}
	event := cgEventCreateMouseEvent(src, eventType, x, y, button)
	if event == 0 {
		return
	}
	if cgEventSetIntegerValueField != nil && clickCount > 1 {
		cgEventSetIntegerValueField(event, kCGMouseEventClickState, clickCount)
	}
	cgEventPost(kCGHIDEventTap, event)
	cfRelease(event)
}

func (m *MacInputInjector) postScroll(src uintptr, deltaY int32) {
	if cgEventCreateScrollWheelEventAddr == 0 {
		return
	}
	// CGEventCreateScrollWheelEvent(source, units, wheelCount, wheel1delta).
	// Pixel units (0) feel smoother given the small per-event deltas typical
	// of RFB wheel events than line units (1) where each event jumps a
	// whole line. Variadic C function, pass via SyscallN.
	r1, _, _ := purego.SyscallN(cgEventCreateScrollWheelEventAddr,
		src, 0, 1, uintptr(uint32(deltaY)))
	if r1 == 0 {
		return
	}
	cgEventPost(kCGHIDEventTap, r1)
	cfRelease(r1)
}

// SetClipboard replaces the general pasteboard's contents with text.
func (m *MacInputInjector) SetClipboard(text string) {
	if err := pasteboardSetString(text); err != nil {
		log.Debugf("set pasteboard: %v", err)
	}
}

// TypeText synthesizes the given text as keystrokes via Core Graphics.
// Lets a client push host clipboard content to the focused remote app
// even when the app doesn't honor pasteboard sync (e.g.
// login screens, locked-down apps). Printable runes, non-ASCII included, are
// attached to the events as literal text, so they arrive as written whatever
// the host's keyboard layout. Return and Tab go out as their keys. Where the
// literal-text call is unavailable, ASCII falls back to US-layout keycodes and
// anything else is skipped.
func (m *MacInputInjector) TypeText(text string) {
	// Same permission the other injection paths need: without it the posted
	// events are swallowed, so asking here is what makes the prompt appear
	// instead of PasteAndType silently doing nothing.
	m.ensureAccessibility()
	wakeDisplay()
	src := ensureEventSource()
	if src == 0 {
		return
	}
	const maxChars = 4096
	count := 0
	m.keyMu.Lock()
	defer m.keyMu.Unlock()
	for _, r := range text {
		if count >= maxChars {
			break
		}
		count++
		m.typeRune(src, r)
	}
}

// typeRune emits the press/release events for a single ASCII rune, framing
// the keystroke with Shift-down/up when required by the keysym.
func (m *MacInputInjector) typeRune(src uintptr, r rune) {
	if m.typeUnicodeRune(src, r) {
		return
	}
	keysym, shift, ok := keysymForASCIIRune(r)
	if !ok {
		return
	}
	keycode := keysymToMacKeycode(keysym)
	if keycode == 0xFFFF {
		return
	}
	// The shift travels on the key event itself. Framing the keystroke with
	// Shift key events instead leaves the letter unshifted, which is how pasted
	// text used to arrive in lower case.
	var flags uint64
	if shift {
		flags = kCGEventFlagMaskShift
	}
	m.postKeyEvent(src, keycode, true, flags)
	m.postKeyEvent(src, keycode, false, flags)
}

// GetClipboard returns the general pasteboard's plain text, or "" when it
// holds none. At most maxCutTextBytes are read, the most a session forwards.
func (m *MacInputInjector) GetClipboard() string {
	text, err := pasteboardString(maxCutTextBytes)
	if err != nil {
		// Runs every clipboard poll, so a missing AppKit would repeat this
		// line every two seconds.
		log.Tracef("read pasteboard: %v", err)
		return ""
	}
	return text
}

// Close releases the idle-sleep assertion held for the injector's lifetime.
func (m *MacInputInjector) Close() {
	releasePreventIdleSleep()
}

// modifierFlagFor maps a modifier keycode to the CGEventFlags bit it controls.
func modifierFlagFor(keycode uint16) (uint64, bool) {
	switch keycode {
	case 0x38, 0x3C: // Shift, Right Shift
		return kCGEventFlagMaskShift, true
	case 0x3B, 0x3E: // Control, Right Control
		return kCGEventFlagMaskControl, true
	case 0x3A, 0x3D: // Option, Right Option
		return kCGEventFlagMaskAlternate, true
	case 0x37, 0x36: // Command, Right Command
		return kCGEventFlagMaskCommand, true
	case 0x39: // Caps Lock
		return kCGEventFlagMaskAlphaShift, true
	}
	return 0, false
}

func keysymToMacKeycode(keysym uint32) uint16 {
	if keysym >= 0x61 && keysym <= 0x7a {
		return asciiToMacKey[keysym-0x61]
	}
	if keysym >= 0x41 && keysym <= 0x5a {
		return asciiToMacKey[keysym-0x41]
	}
	if keysym >= 0x30 && keysym <= 0x39 {
		return digitToMacKey[keysym-0x30]
	}
	if code, ok := specialKeyMap[keysym]; ok {
		return code
	}
	return 0xFFFF
}

var asciiToMacKey = [26]uint16{
	0x00, 0x0B, 0x08, 0x02, 0x0E, 0x03, 0x05, 0x04,
	0x22, 0x26, 0x28, 0x25, 0x2E, 0x2D, 0x1F, 0x23,
	0x0C, 0x0F, 0x01, 0x11, 0x20, 0x09, 0x0D, 0x07,
	0x10, 0x06,
}

var digitToMacKey = [10]uint16{
	0x1D, 0x12, 0x13, 0x14, 0x15, 0x17, 0x16, 0x1A, 0x1C, 0x19,
}

var specialKeyMap = map[uint32]uint16{
	// Whitespace and editing
	0x0020: 0x31, // space
	0xff08: 0x33, // BackSpace
	0xff09: 0x30, // Tab
	0xff0d: 0x24, // Return
	0xff1b: 0x35, // Escape
	0xffff: 0x75, // Delete (forward)

	// Navigation
	0xff50: 0x73, // Home
	0xff51: 0x7B, // Left
	0xff52: 0x7E, // Up
	0xff53: 0x7C, // Right
	0xff54: 0x7D, // Down
	0xff55: 0x74, // Page_Up
	0xff56: 0x79, // Page_Down
	0xff57: 0x77, // End
	0xff63: 0x72, // Insert (Help on Mac)

	// Modifiers
	0xffe1: 0x38, // Shift_L
	0xffe2: 0x3C, // Shift_R
	0xffe3: 0x3B, // Control_L
	0xffe4: 0x3E, // Control_R
	0xffe5: 0x39, // Caps_Lock
	0xffe9: 0x3A, // Alt_L (Option)
	0xffea: 0x3D, // Alt_R (Option)
	0xffe7: 0x37, // Meta_L (Command)
	0xffe8: 0x36, // Meta_R (Command)
	0xffeb: 0x37, // Super_L (Command)
	0xffec: 0x36, // Super_R (Command)

	// Mode_switch / ISO_Level3_Shift (for macOS Option remap on layouts)
	0xff7e: 0x3A, // Mode_switch -> Option
	0xfe03: 0x3D, // ISO_Level3_Shift -> Right Option

	// Function keys
	0xffbe: 0x7A, // F1
	0xffbf: 0x78, // F2
	0xffc0: 0x63, // F3
	0xffc1: 0x76, // F4
	0xffc2: 0x60, // F5
	0xffc3: 0x61, // F6
	0xffc4: 0x62, // F7
	0xffc5: 0x64, // F8
	0xffc6: 0x65, // F9
	0xffc7: 0x6D, // F10
	0xffc8: 0x67, // F11
	0xffc9: 0x6F, // F12
	0xffca: 0x69, // F13
	0xffcb: 0x6B, // F14
	0xffcc: 0x71, // F15
	0xffcd: 0x6A, // F16
	0xffce: 0x40, // F17
	0xffcf: 0x4F, // F18
	0xffd0: 0x50, // F19
	0xffd1: 0x5A, // F20

	// Punctuation (US keyboard layout, keysym = ASCII code)
	0x002d: 0x1B, // minus -
	0x003d: 0x18, // equal =
	0x005b: 0x21, // bracketleft [
	0x005d: 0x1E, // bracketright ]
	0x005c: 0x2A, // backslash
	0x003b: 0x29, // semicolon ;
	0x0027: 0x27, // apostrophe '
	0x0060: 0x32, // grave `
	0x002c: 0x2B, // comma ,
	0x002e: 0x2F, // period .
	0x002f: 0x2C, // slash /

	// Shifted punctuation (clients sometimes send these as separate keysyms)
	0x005f: 0x1B, // underscore _ (shift+minus)
	0x002b: 0x18, // plus + (shift+equal)
	0x007b: 0x21, // braceleft { (shift+[)
	0x007d: 0x1E, // braceright } (shift+])
	0x007c: 0x2A, // bar | (shift+\)
	0x003a: 0x29, // colon : (shift+;)
	0x0022: 0x27, // quotedbl " (shift+')
	0x007e: 0x32, // tilde ~ (shift+`)
	0x003c: 0x2B, // less < (shift+,)
	0x003e: 0x2F, // greater > (shift+.)
	0x003f: 0x2C, // question ? (shift+/)
	0x0021: 0x12, // exclam ! (shift+1)
	0x0040: 0x13, // at @ (shift+2)
	0x0023: 0x14, // numbersign # (shift+3)
	0x0024: 0x15, // dollar $ (shift+4)
	0x0025: 0x17, // percent % (shift+5)
	0x005e: 0x16, // asciicircum ^ (shift+6)
	0x0026: 0x1A, // ampersand & (shift+7)
	0x002a: 0x1C, // asterisk * (shift+8)
	0x0028: 0x19, // parenleft ( (shift+9)
	0x0029: 0x1D, // parenright ) (shift+0)

	// Numpad
	0xffb0: 0x52, // KP_0
	0xffb1: 0x53, // KP_1
	0xffb2: 0x54, // KP_2
	0xffb3: 0x55, // KP_3
	0xffb4: 0x56, // KP_4
	0xffb5: 0x57, // KP_5
	0xffb6: 0x58, // KP_6
	0xffb7: 0x59, // KP_7
	0xffb8: 0x5B, // KP_8
	0xffb9: 0x5C, // KP_9
	0xffae: 0x41, // KP_Decimal
	0xffaa: 0x43, // KP_Multiply
	0xffab: 0x45, // KP_Add
	0xffad: 0x4E, // KP_Subtract
	0xffaf: 0x4B, // KP_Divide
	0xff8d: 0x4C, // KP_Enter
	0xffbd: 0x51, // KP_Equal
}

var (
	_ InputInjector          = (*MacInputInjector)(nil)
	_ displayPointerInjector = (*MacInputInjector)(nil)
)

// typeUnicodeRune types r as literal text rather than as a key on a US
// layout, reporting false when that path is unavailable or r is a control
// character that has to arrive as its own key (Return, Tab). Mapping a rune to
// a keycode assumes the host's layout matches the table: on AZERTY or QWERTZ
// that types the wrong characters, including into password fields. Text
// attached to the event is inserted as-is, and covers non-ASCII as well.
func (m *MacInputInjector) typeUnicodeRune(src uintptr, r rune) bool {
	if cgEventKeyboardSetUnicodeString == nil || r < 0x20 || r == 0x7f {
		return false
	}
	units := utf16.Encode([]rune{r})
	for _, down := range []bool{true, false} {
		event := cgEventCreateKeyboardEvent(src, 0, down)
		if event == 0 {
			return false
		}
		// No modifiers: a Shift or Option the remote client is holding would
		// otherwise be applied on top of the literal character.
		if cgEventSetFlags != nil {
			cgEventSetFlags(event, 0)
		}
		cgEventKeyboardSetUnicodeString(event, uintptr(len(units)), &units[0])
		cgEventPost(kCGHIDEventTap, event)
		cfRelease(event)
	}
	return true
}

// systemCapsLock returns the Caps Lock bit macOS currently holds, and false
// when that cannot be read.
func systemCapsLock() (uint64, bool) {
	if cgEventSourceFlagsState == nil {
		return 0, false
	}
	return cgEventSourceFlagsState(kCGEventSourceStateCombinedSessionState) & kCGEventFlagMaskAlphaShift, true
}
