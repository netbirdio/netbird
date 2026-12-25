//go:build linux && !android

package server

import (
	"os"
	"strconv"
	"time"

	log "github.com/sirupsen/logrus"
)

// envDisableUnicodeEntry turns off typing characters the host layout has no
// key for through the toolkit's Unicode entry on GNOME.
const envDisableUnicodeEntry = "NB_VNC_DISABLE_UNICODE_ENTRY"

// unicodeEntryStep is the pause between the keys of a Unicode entry. The
// toolkit's input method enters its pre-edit state asynchronously, so digits
// that follow Ctrl+Shift+U too closely are typed as plain text.
const unicodeEntryStep = 40 * time.Millisecond

// unicodeEntryEnabled reports whether the host should type characters its
// layout lacks through Unicode entry. GNOME's compositor drops a keysym its
// layout has no key for, while GTK applications take Ctrl+Shift+U, the hex
// code and Space as the character.
func unicodeEntryEnabled() bool {
	if v := os.Getenv(envDisableUnicodeEntry); v != "" {
		disabled, err := strconv.ParseBool(v)
		if err != nil {
			log.Warnf("failed to parse %s: %v", envDisableUnicodeEntry, err)
		} else if disabled {
			return false
		}
	}
	return desktopAddsKeysymModifiers()
}

// pressUnicodeEntry types the character of keysym through Unicode entry, with
// the viewer's modifiers lifted for the duration. The character is typed on
// the press and the release has nothing to end. It reports false when the
// keysym is not a character, the host keymap cannot type the entry keys, or
// Unicode entry is off.
func (p *PortalInjector) pressUnicodeEntry(keysym uint32) bool {
	if !p.unicodeEntry {
		return false
	}
	r, ok := keysymRune(keysym)
	if !ok {
		return false
	}
	held := p.suspendModifiers()
	typed := p.enterUnicode(r)
	p.resumeModifiers(held)
	if !typed {
		return false
	}
	p.mu.Lock()
	p.setChordPressLocked(keysym, chordPress{tapped: true})
	p.mu.Unlock()
	return true
}

// enterUnicode types r as Ctrl+Shift+U, its hex code and Space through the
// host keymap, so the keys are the right ones on any layout. The viewer's
// modifiers must already be lifted. It reports false, having typed nothing,
// when the keymap lacks a key the entry needs.
func (p *PortalInjector) enterUnicode(r rune) bool {
	km := p.hostKeymap()
	if km == nil {
		return false
	}
	hex := strconv.FormatInt(int64(r), 16)
	entry := append([]rune("u"+hex), ' ')
	for _, ch := range entry {
		if _, ok := km.lookup(uint32(ch)); !ok {
			return false
		}
	}
	uChord, _ := km.lookup('u')
	if uChord.dead {
		return false
	}

	p.sendRawCode(keyLeftCtrl, true)
	p.sendRawCode(keyLeftShift, true)
	umods := modKeysFor(km, uChord.mods&^xkbShift)
	for _, code := range umods {
		p.sendRawCode(code, true)
	}
	p.sendRawCode(uChord.code, true)
	p.sendRawCode(uChord.code, false)
	for _, code := range umods {
		p.sendRawCode(code, false)
	}
	p.sendRawCode(keyLeftShift, false)
	p.sendRawCode(keyLeftCtrl, false)
	for _, ch := range entry[1:] {
		time.Sleep(unicodeEntryStep)
		if !p.typeKeymapChar(uint32(ch)) {
			log.Debugf("portal unicode entry: no key for %q on the host layout", ch)
		}
	}
	time.Sleep(unicodeEntryStep)
	return true
}

// enterUnicodeKeysym types the character of keysym through Unicode entry for
// TypeText, which has already lifted the viewer's modifiers.
func (p *PortalInjector) enterUnicodeKeysym(keysym uint32) bool {
	if !p.unicodeEntry {
		return false
	}
	r, ok := keysymRune(keysym)
	return ok && p.enterUnicode(r)
}
