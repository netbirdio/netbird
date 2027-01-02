//go:build (linux && !android) || freebsd

package server

import "math/bits"

// keyLoc is the key that types a keysym on the server's layout and the
// modifiers that reach it.
type keyLoc struct {
	code byte
	need modSet
}

// keyLocations finds, for every keysym of the server's keymap, the key and
// modifiers that type it. keysyms holds per keysyms for each keycode from
// minKeycode on, in the core protocol's column order: group one levels one
// and two, group two levels one and two, then group one levels three and
// four. A keysym that is only on a group two column is left out. Of several
// places for one keysym the one needing the fewest modifiers wins, then the
// lowest keycode.
func keyLocations(minKeycode byte, per int, keysyms []uint32) map[uint32]keyLoc {
	var colMods = [...]modSet{0, modShift, 0, 0, modLevel3, modShift | modLevel3}
	locs := make(map[uint32]keyLoc)
	if per <= 0 {
		return locs
	}
	for i := 0; (i+1)*per <= len(keysyms); i++ {
		code := int(minKeycode) + i
		if code > 255 {
			break
		}
		for col := 0; col < per && col < len(colMods); col++ {
			if col == 2 || col == 3 {
				continue
			}
			ks := normalizeKeysym(keysyms[i*per+col])
			if ks == 0 {
				continue
			}
			loc := keyLoc{code: byte(code), need: colMods[col]}
			old, ok := locs[ks]
			if !ok || bits.OnesCount8(uint8(loc.need)) < bits.OnesCount8(uint8(old.need)) {
				locs[ks] = loc
			}
		}
	}
	return locs
}

// isCharKeysym reports whether keysym names a character, which the host
// layout types with the modifiers it needs, as opposed to a modifier or
// function key.
func isCharKeysym(keysym uint32) bool {
	return keysym >= 0x20 && keysym <= 0xfdff || keysym >= 0x01000100 && keysym <= 0x0110ffff
}

// x11CharPress is how a character was pressed: its key, the viewer-held
// modifier keys lifted for it and the modifier keys pressed for it.
type x11CharPress struct {
	code    byte
	lifted  []byte
	pressed []byte
}

// modKeycodes returns the keycodes of the keysyms among the server's keys.
func (x *X11InputInjector) modKeycodes(keysyms ...uint32) []byte {
	var out []byte
	for _, ks := range keysyms {
		if code := x.keysymMap[ks]; code != 0 {
			out = append(out, code)
		}
	}
	return out
}

// heldMods returns which of the shift and level three keys are down.
func (x *X11InputInjector) heldMods() modSet {
	var held modSet
	for _, c := range x.shiftKeys {
		if x.down[c] {
			held |= modShift
		}
	}
	for _, c := range x.level3Keys {
		if x.down[c] {
			held |= modLevel3
		}
	}
	return held
}

// shortcutHeld reports whether the viewer holds Control, Alt, Meta or Super,
// which make the next key part of a shortcut.
func (x *X11InputInjector) shortcutHeld() bool {
	for _, c := range x.shortcutKeys {
		if x.down[c] {
			return true
		}
	}
	return false
}

// downKeysOf returns the keys of mods that are down on the host, whoever
// pressed them.
func (x *X11InputInjector) downKeysOf(mods modSet) []byte {
	var out []byte
	collect := func(keys []byte) {
		for _, c := range keys {
			if x.down[c] {
				out = append(out, c)
			}
		}
	}
	if mods&modShift != 0 {
		collect(x.shiftKeys)
	}
	if mods&modLevel3 != 0 {
		collect(x.level3Keys)
	}
	return out
}

// firstKeyOf returns the key to press for mod, or 0 when the server has none.
func (x *X11InputInjector) firstKeyOf(mod modSet) byte {
	keys := x.shiftKeys
	if mod == modLevel3 {
		keys = x.level3Keys
	}
	if len(keys) == 0 {
		return 0
	}
	return keys[0]
}

// hasModKeys reports whether the server has a key for every modifier of mods.
func (x *X11InputInjector) hasModKeys(mods modSet) bool {
	for _, m := range []modSet{modShift, modLevel3} {
		if mods&m != 0 && x.firstKeyOf(m) == 0 {
			return false
		}
	}
	return true
}

// pressModsLocked presses a key for each modifier of mods and returns them.
func (x *X11InputInjector) pressModsLocked(mods modSet) []byte {
	var pressed []byte
	for _, m := range []modSet{modShift, modLevel3} {
		if mods&m != 0 {
			c := x.firstKeyOf(m)
			pressed = append(pressed, c)
			x.fakeKey(c, true)
		}
	}
	return pressed
}

// casePaired implements casePaired for the server's keymap.
func (x *X11InputInjector) casePaired(lower, upper rune) bool {
	l, lok := x.locs[normalizeKeysym(unicodeKeysym(lower))]
	u, uok := x.locs[normalizeKeysym(unicodeKeysym(upper))]
	return lok && uok && l.code == u.code && l.need^modShift == u.need
}

// fakeKey sends a key event and records whether the key is down.
func (x *X11InputInjector) fakeKey(keycode byte, down bool) {
	if down {
		x.down[keycode] = true
	} else {
		delete(x.down, keycode)
	}
	x.dyn.setHeld(keycode, down)
	x.fakeKeyEvent(keycode, down)
}

// pressChar presses the key that types keysym on the server's layout, with
// the modifiers that layout needs instead of the ones the viewer holds for
// its own. It reports false when the keysym is not a character the layout
// has a key for, or when a shortcut is held, and the caller presses it as
// sent. Caller holds inputMu.
func (x *X11InputInjector) pressChar(keysym uint32) bool {
	// Space keeps the viewer's modifiers: Shift+Space is a shortcut of its own.
	if !isCharKeysym(keysym) || keysym == ' ' {
		return false
	}
	loc, ok := x.locs[normalizeKeysym(keysym)]
	if !ok {
		return false
	}
	if _, repeat := x.chars[keysym]; repeat {
		x.fakeKeyEvent(loc.code, true)
		return true
	}
	if x.shortcutHeld() {
		return false
	}
	// The other case of a held letter is the same key, whose release may
	// never come, as when 'K' is pressed under Shift and 'k' follows once
	// Shift is up. It ends here.
	for sym, p := range x.chars {
		if p.code == loc.code {
			x.releaseChar(sym)
		}
	}
	need := loc.need
	// A letter's level is the one with Caps Lock off, and Caps Lock turns
	// Shift into its opposite for it.
	if capsInvertsShift(keysym, true, x.casePaired) && x.capsLockOn() {
		need ^= modShift
	}
	if !x.hasModKeys(need) {
		return false
	}
	lift, press := planKeyMods(need, x.heldMods())
	cp := x11CharPress{code: loc.code}
	cp.lifted = x.downKeysOf(lift)
	for _, c := range cp.lifted {
		x.fakeKey(c, false)
	}
	cp.pressed = x.pressModsLocked(press)
	x.fakeKey(loc.code, true)
	if x.chars == nil {
		x.chars = make(map[uint32]x11CharPress)
	}
	x.chars[keysym] = cp
	return true
}

// releaseChar ends a press made by pressChar and puts back the viewer's
// modifiers it lifted, while the viewer still holds them. A viewer can
// release a character under another keysym than it pressed it with, such as
// 'A' pressed under Shift and 'a' released once Shift is up, so a release
// falls back to the press of the same key. It reports false when no press
// is behind keysym. Caller holds inputMu.
func (x *X11InputInjector) releaseChar(keysym uint32) bool {
	cp, ok := x.chars[keysym]
	if ok {
		delete(x.chars, keysym)
	} else if loc, found := x.locs[normalizeKeysym(keysym)]; found {
		for sym, p := range x.chars {
			if p.code == loc.code {
				cp, ok = p, true
				delete(x.chars, sym)
				break
			}
		}
	}
	if !ok {
		return false
	}
	x.fakeKey(cp.code, false)
	for i := len(cp.pressed) - 1; i >= 0; i-- {
		x.fakeKey(cp.pressed[i], false)
	}
	for _, c := range cp.lifted {
		if x.viewerHeld[c] {
			x.fakeKey(c, true)
		}
	}
	return true
}
