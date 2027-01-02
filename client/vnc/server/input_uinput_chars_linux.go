//go:build linux

package server

// uinputCharPress is how a character was pressed on the console: its key, the
// modifier keys lifted for it and the ones pressed for it.
type uinputCharPress struct {
	code    uint16
	lifted  []uint16
	pressed []uint16
	// tapped is set for a dead key character, typed whole on the press.
	tapped bool
}

// emitKey sends a key event and records whether the key is down. Caller
// holds u.mu.
func (u *UInputInjector) emitKey(code uint16, down bool) {
	if u.down == nil {
		u.down = make(map[uint16]bool)
	}
	if down {
		if code == keyCapsLock && !u.down[code] {
			u.lockOn = !u.lockOn
		}
		u.down[code] = true
	} else {
		delete(u.down, code)
	}
	u.emitKeyCode(code, down)
}

// trackViewerKey records whether the viewer holds the key. Caller holds u.mu.
func (u *UInputInjector) trackViewerKey(code uint16, down bool) {
	if u.viewerHeld == nil {
		u.viewerHeld = make(map[uint16]bool)
	}
	if down {
		u.viewerHeld[code] = true
	} else {
		delete(u.viewerHeld, code)
	}
}

// modKeys returns the keys of mods.
func modKeys(mods modSet) []uint16 {
	var out []uint16
	if mods&modShift != 0 {
		out = append(out, keyLeftShift, keyRightShift)
	}
	if mods&modLevel3 != 0 {
		out = append(out, keyRightAlt)
	}
	return out
}

// heldMods returns which of Shift and AltGr are down on the console.
func (u *UInputInjector) heldMods() modSet {
	var held modSet
	if u.down[keyLeftShift] || u.down[keyRightShift] {
		held |= modShift
	}
	if u.down[keyRightAlt] {
		held |= modLevel3
	}
	return held
}

// shortcutHeld reports whether the viewer holds Control, Alt or the logo key,
// which make the next key part of a shortcut.
func (u *UInputInjector) shortcutHeld() bool {
	return u.down[keyLeftCtrl] || u.down[keyRightCtrl] || u.down[keyLeftAlt] || u.down[keyLeftMeta] || u.down[keyRightMeta]
}

// pressChar presses the key that types keysym on the console's keymap, with
// the modifiers that keymap needs instead of the ones the viewer holds for
// its own layout. It reports false when the console keymap has no key for the
// character or a shortcut is held, and the caller presses the key as sent.
// Caller holds u.mu.
func (u *UInputInjector) pressChar(keysym uint32) bool {
	r, ok := keysymRune(keysym)
	// Space keeps the viewer's modifiers: Shift+Space is a shortcut of its own.
	if !ok || r == ' ' {
		return false
	}
	key, ok := u.console[r]
	if !ok {
		return false
	}
	if p, repeat := u.chars[keysym]; repeat {
		if !p.tapped {
			u.emitKeyCode(key.code, true)
		}
		return true
	}
	if u.shortcutHeld() {
		return false
	}
	// The other case of a held letter is the same key, whose release may
	// never come, so it ends here.
	for sym, p := range u.chars {
		if p.code == key.code {
			u.releaseChar(sym)
		}
	}
	var need modSet
	if u.needsShift(key) {
		need |= modShift
	}
	if key.altGr {
		need |= modLevel3
	}
	lift, press := planKeyMods(need, u.heldMods())
	cp := uinputCharPress{code: key.code}
	for _, c := range modKeys(lift) {
		if u.down[c] {
			cp.lifted = append(cp.lifted, c)
			u.emitKey(c, false)
		}
	}
	if press&modShift != 0 {
		cp.pressed = append(cp.pressed, keyLeftShift)
		u.emitKey(keyLeftShift, true)
	}
	if press&modLevel3 != 0 {
		cp.pressed = append(cp.pressed, keyRightAlt)
		u.emitKey(keyRightAlt, true)
	}
	u.emitKey(key.code, true)
	if key.dead {
		// The accent key is tapped and Space settles it into the character.
		u.emitKey(key.code, false)
		u.releasePressed(cp)
		u.emitKey(keySpace, true)
		u.emitKey(keySpace, false)
		u.restoreLifted(cp)
		cp.tapped = true
	}
	if u.chars == nil {
		u.chars = make(map[uint32]uinputCharPress)
	}
	u.chars[keysym] = cp
	return true
}

// releasePressed releases the modifiers pressed for a character.
func (u *UInputInjector) releasePressed(cp uinputCharPress) {
	for i := len(cp.pressed) - 1; i >= 0; i-- {
		u.emitKey(cp.pressed[i], false)
	}
}

// restoreLifted puts back the viewer's modifiers that were lifted for a
// character, while the viewer still holds them.
func (u *UInputInjector) restoreLifted(cp uinputCharPress) {
	for _, c := range cp.lifted {
		if u.viewerHeld[c] {
			u.emitKey(c, true)
		}
	}
}

// releaseChar ends a press made by pressChar and puts back the viewer's
// modifiers it lifted, while the viewer still holds them. A viewer can release
// a character under another keysym than it pressed it with, so a release falls
// back to the press of the same key. It reports false when no press is behind
// keysym. Caller holds u.mu.
func (u *UInputInjector) releaseChar(keysym uint32) bool {
	cp, ok := u.chars[keysym]
	if ok {
		delete(u.chars, keysym)
	} else if r, isChar := keysymRune(keysym); isChar {
		if key, found := u.console[r]; found {
			for sym, p := range u.chars {
				if p.code == key.code {
					cp, ok = p, true
					delete(u.chars, sym)
					break
				}
			}
		}
	}
	if !ok {
		return false
	}
	if cp.tapped {
		return true
	}
	u.emitKey(cp.code, false)
	u.releasePressed(cp)
	u.restoreLifted(cp)
	return true
}

// followLockKey takes the Caps Lock state from the presses of the Caps key,
// for a console whose key sets a lock that cannot be queried. It starts off.
func (u *UInputInjector) followLockKey() {
	u.capsLock = func() bool { return u.lockOn }
}

// needsShift reports whether Shift is needed for key in the console's current
// Caps Lock state, which the kernel applies to letter entries only.
func (u *UInputInjector) needsShift(key consoleKey) bool {
	return key.shift != (key.letter && u.capsLock != nil && u.capsLock())
}

// ReleaseAllInput releases every key down on the console through this injector
// and forgets the presses behind them.
func (u *UInputInjector) ReleaseAllInput() {
	u.mu.Lock()
	defer u.mu.Unlock()
	for code := range u.down {
		u.emitKey(code, false)
	}
	u.viewerHeld, u.chars = nil, nil
}
