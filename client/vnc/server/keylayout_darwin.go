//go:build darwin && !ios

package server

import (
	"errors"
	"fmt"
	"sync"
	"unicode/utf16"
	"unsafe"

	"github.com/ebitengine/purego"
	log "github.com/sirupsen/logrus"
)

const (
	// UCKeyTranslate modifier states: the Carbon EventRecord modifier bits
	// shifted right by 8.
	ucShiftKey  uint32 = 0x02
	ucOptionKey uint32 = 0x08

	// kUCKeyActionDown translates a key press, so a dead key reports itself by
	// producing no text and leaving a dead-key state behind.
	kUCKeyActionDown uint16 = 0

	// Apple virtual keycodes run from 0 to 127.
	maxMacKeycode = 128

	// layoutModifierMask is the modifiers that select which character a key
	// types. A character typed through the layout carries exactly the ones its
	// key needs, whatever the viewer holds.
	layoutModifierMask = kCGEventFlagMaskShift | kCGEventFlagMaskAlternate | kCGEventFlagMaskAlphaShift
)

// layoutModifierStates are the modifier combinations tried for each key, in
// order of preference.
var layoutModifierStates = [...]struct {
	uc uint32
	cg uint64
}{
	{0, 0},
	{ucShiftKey, kCGEventFlagMaskShift},
	{ucOptionKey, kCGEventFlagMaskAlternate},
	{ucShiftKey | ucOptionKey, kCGEventFlagMaskShift | kCGEventFlagMaskAlternate},
}

var (
	keyLayoutOnce  sync.Once
	keyLayoutReady bool

	tisCopyCurrentKeyboardLayoutInputSource func() uintptr
	tisGetInputSourceProperty               func(uintptr, uintptr) uintptr
	ucKeyTranslate                          func(uintptr, uint16, uint16, uint32, uint32, uint32, *uint32, uintptr, *uintptr, *uint16) int32
	lmGetKbdType                            func() uint8
	klCFDataGetBytePtr                      func(uintptr) uintptr
	klCFStringGetCString                    func(uintptr, *byte, int64, uint32) bool
	klCFRelease                             func(uintptr)
	kTISPropertyUnicodeKeyLayoutData        uintptr
	kTISPropertyInputSourceID               uintptr
)

// layoutKey is the key, and the modifiers on it, that types a character on the
// host's keyboard layout.
type layoutKey struct {
	keycode uint16
	flags   uint64
}

// hostLayout caches the reverse table of the host's current keyboard layout,
// character to key. It is rebuilt when the current layout changes.
type hostLayout struct {
	id   string
	keys map[rune]layoutKey
	// lastErr is the last refresh error logged, so a failure repeated on every
	// keystroke is logged once.
	lastErr string
}

// refresh rebuilds the table when the host's current keyboard layout differs
// from the cached one. Text Input Source calls are only allowed on the main
// thread, so refresh must run there.
func (l *hostLayout) refresh() error {
	if !initKeyLayout() {
		return errors.New("text input source functions unavailable")
	}
	src := tisCopyCurrentKeyboardLayoutInputSource()
	if src == 0 {
		return errors.New("no current keyboard layout")
	}
	defer klCFRelease(src)

	id := cfStringToGo(tisGetInputSourceProperty(src, kTISPropertyInputSourceID))
	if l.keys != nil && id == l.id {
		return nil
	}
	data := tisGetInputSourceProperty(src, kTISPropertyUnicodeKeyLayoutData)
	if data == 0 {
		return fmt.Errorf("keyboard layout %s has no Unicode key layout data", id)
	}
	layout := klCFDataGetBytePtr(data)
	if layout == 0 {
		return fmt.Errorf("keyboard layout %s has empty key layout data", id)
	}
	kbdType := uint32(lmGetKbdType())
	keys := buildLayoutKeys(func(keycode uint16, modifiers uint32) (rune, bool) {
		return translateMacKey(layout, keycode, modifiers, kbdType)
	})
	if len(keys) == 0 {
		return fmt.Errorf("keyboard layout %s types no characters", id)
	}
	l.id, l.keys = id, keys
	log.Infof("keyboard layout %s: %d typeable characters", id, len(keys))
	return nil
}

// logRefreshError logs err once per distinct message.
func (l *hostLayout) logRefreshError(err error) {
	if err.Error() == l.lastErr {
		return
	}
	l.lastErr = err.Error()
	log.Warnf("read host keyboard layout, typed characters follow a US layout: %v", err)
}

// buildLayoutKeys inverts a keyboard layout into the key that types each
// character. translate reports the single character a keycode types under the
// given UCKeyTranslate modifier state, and false for keys that type nothing,
// control characters or dead keys. The first key found wins: modifier states in
// layoutModifierStates order, the main keys before the keypad, lower keycodes
// first.
func buildLayoutKeys(translate func(keycode uint16, modifiers uint32) (rune, bool)) map[rune]layoutKey {
	keys := make(map[rune]layoutKey)
	for _, keypad := range []bool{false, true} {
		for _, mods := range layoutModifierStates {
			for kc := range uint16(maxMacKeycode) {
				if isMacKeypadKeycode(kc) != keypad {
					continue
				}
				r, ok := translate(kc, mods.uc)
				if !ok || !isTypeableRune(r) {
					continue
				}
				if _, taken := keys[r]; taken {
					continue
				}
				keys[r] = layoutKey{keycode: kc, flags: mods.cg}
			}
		}
	}
	return keys
}

// translateMacKey returns the character keycode types on layout under the
// given modifier state, and false when it types none, more than one, or is a
// dead key.
func translateMacKey(layout uintptr, keycode uint16, modifiers, kbdType uint32) (rune, bool) {
	var deadKeyState uint32
	var n uintptr
	var buf [4]uint16
	status := ucKeyTranslate(layout, keycode, kUCKeyActionDown, modifiers, kbdType, 0, &deadKeyState, uintptr(len(buf)), &n, &buf[0])
	if status != 0 || n == 0 || n > uintptr(len(buf)) {
		return 0, false
	}
	runes := utf16.Decode(buf[:n])
	if len(runes) != 1 {
		return 0, false
	}
	return runes[0], true
}

// isTypeableRune reports whether r is a character to put in the layout table:
// not a control character and not one of the private-use code points macOS
// layouts give function and navigation keys.
func isTypeableRune(r rune) bool {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
		return false
	}
	return r < 0xe000 || r > 0xf8ff
}

// isMacKeypadKeycode reports whether keycode is on the numeric keypad.
func isMacKeypadKeycode(keycode uint16) bool {
	switch keycode {
	case 0x41, 0x43, 0x45, 0x47, 0x4B, 0x4C, 0x4E, 0x51,
		0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5B, 0x5C:
		return true
	}
	return false
}

// keysymRune returns the character an X11 keysym types, for the Latin-1
// keysyms, which equal their code point, and the Unicode keysyms
// (0x01000000 plus the code point). Other keysyms report false.
func keysymRune(keysym uint32) (rune, bool) {
	switch {
	case keysym >= 0x20 && keysym <= 0x7e, keysym >= 0xa0 && keysym <= 0xff:
		return rune(keysym), true
	case keysym == 0x20ac:
		// EuroSign, whose keysym happens to equal its code point.
		return rune(keysym), true
	case keysym >= 0x01000100 && keysym <= 0x0110ffff:
		r := rune(keysym - 0x01000000)
		return r, isTypeableRune(r)
	}
	return 0, false
}

// cfStringToGo converts a CFString to a Go string, returning "" when it cannot.
func cfStringToGo(s uintptr) string {
	if s == 0 {
		return ""
	}
	var buf [256]byte
	if !klCFStringGetCString(s, &buf[0], int64(len(buf)), kCFStringEncodingUTF8) {
		return ""
	}
	for i, b := range buf {
		if b == 0 {
			return string(buf[:i])
		}
	}
	return ""
}

// initKeyLayout loads the Text Input Source and Unicode key layout functions,
// reporting whether all of them are available.
func initKeyLayout() bool {
	keyLayoutOnce.Do(func() {
		carbon, err := purego.Dlopen("/System/Library/Frameworks/Carbon.framework/Carbon", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			log.Debugf("load Carbon: %v", err)
			return
		}
		cf, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			log.Debugf("load CoreFoundation: %v", err)
			return
		}
		funcs := []struct {
			fn   any
			lib  uintptr
			name string
		}{
			{&tisCopyCurrentKeyboardLayoutInputSource, carbon, "TISCopyCurrentKeyboardLayoutInputSource"},
			{&tisGetInputSourceProperty, carbon, "TISGetInputSourceProperty"},
			{&ucKeyTranslate, carbon, "UCKeyTranslate"},
			{&lmGetKbdType, carbon, "LMGetKbdType"},
			{&klCFDataGetBytePtr, cf, "CFDataGetBytePtr"},
			{&klCFStringGetCString, cf, "CFStringGetCString"},
			{&klCFRelease, cf, "CFRelease"},
		}
		for _, f := range funcs {
			sym, err := purego.Dlsym(f.lib, f.name)
			if err != nil {
				log.Debugf("look up %s: %v", f.name, err)
				return
			}
			purego.RegisterFunc(f.fn, sym)
		}
		if kTISPropertyUnicodeKeyLayoutData = loadCFStringConstant(carbon, "kTISPropertyUnicodeKeyLayoutData"); kTISPropertyUnicodeKeyLayoutData == 0 {
			return
		}
		if kTISPropertyInputSourceID = loadCFStringConstant(carbon, "kTISPropertyInputSourceID"); kTISPropertyInputSourceID == 0 {
			return
		}
		keyLayoutReady = true
	})
	return keyLayoutReady
}

// loadCFStringConstant reads the CFStringRef stored in an exported constant.
func loadCFStringConstant(lib uintptr, name string) uintptr {
	sym, err := purego.Dlsym(lib, name)
	if err != nil || sym == 0 {
		log.Debugf("look up %s: %v", name, err)
		return 0
	}
	return *(*uintptr)(unsafe.Pointer(sym))
}
