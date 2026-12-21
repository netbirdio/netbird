//go:build linux && !android

package server

import (
	"slices"
)

// chordPress is a character held down through the host keymap: the key, the
// modifier keys this injector pressed for it and the viewer-held modifier keys
// it lifted.
type chordPress struct {
	code   int32
	mods   []int32
	lifted []int32
	// tapped marks a press that was typed in full when it came, so its
	// release only ends the record.
	tapped bool
}

// hostKeymap returns the host's keyboard layout, or nil when it is unknown.
func (p *PortalInjector) hostKeymap() *xkbKeymap {
	if p.keymap == nil {
		return nil
	}
	return p.keymap()
}

// casePaired implements casePaired for the keymap.
func (k *xkbKeymap) casePaired(lower, upper rune) bool {
	l, lok := k.lookup(0x01000000 + uint32(lower))
	u, uok := k.lookup(0x01000000 + uint32(upper))
	return lok && uok && !l.dead && !u.dead && l.code == u.code && l.mods^xkbShift == u.mods
}

// hostChord returns the keys that type keysym on the host, with the Shift state
// corrected for its Caps Lock.
func (p *PortalInjector) hostChord(km *xkbKeymap, keysym uint32) (keyChord, bool) {
	chord, ok := km.lookup(keysym)
	if ok && !chord.dead && capsInvertsShift(keysym, p.capsLockOn(), km.casePaired) {
		chord.mods ^= xkbShift
	}
	return chord, ok
}

// pressKeymapChar types keysym on the host through its keymap: the keys and
// modifiers the layout needs for it, whatever layout the viewer has. The
// viewer's Shift and AltGr are lifted unless the character needs them, and put
// back on release while the viewer still holds them. It reports false when
// the keymap cannot type keysym.
func (p *PortalInjector) pressKeymapChar(keysym uint32) bool {
	km := p.hostKeymap()
	if km == nil {
		return false
	}
	chord, ok := p.hostChord(km, keysym)
	if !ok {
		return false
	}

	p.mu.Lock()
	if _, repeat := p.chordKeys[keysym]; repeat {
		p.mu.Unlock()
		return true
	}
	// The other case of a held letter is the same key. Its release may never
	// come, as when 'K' is pressed under Shift and 'k' follows once Shift is
	// up, so it ends here.
	var same []uint32
	for sym, cp := range p.chordKeys {
		if cp.code == chord.code {
			same = append(same, sym)
		}
	}
	p.mu.Unlock()
	for _, sym := range same {
		p.releaseKeymapChar(sym)
	}

	// In a shortcut the viewer's modifiers stand and only the key is pressed.
	var lifted, mods []int32
	shortcut := p.shortcutHeld()
	if !shortcut {
		lifted, mods = p.planChord(km, chord)
	}
	if chord.dead && !shortcut {
		p.tapChord(km, chord, lifted)
		p.mu.Lock()
		p.setChordPressLocked(keysym, chordPress{code: chord.code, tapped: true})
		p.mu.Unlock()
		return true
	}
	p.liftKeys(lifted)
	p.pressMods(mods)
	p.sendCode(chord.code, true)
	p.mu.Lock()
	p.setChordPressLocked(keysym, chordPress{code: chord.code, mods: mods, lifted: lifted})
	p.mu.Unlock()
	return true
}

func (p *PortalInjector) setChordPressLocked(keysym uint32, cp chordPress) {
	if p.chordKeys == nil {
		p.chordKeys = make(map[uint32]chordPress)
	}
	p.chordKeys[keysym] = cp
}

// planChord returns the viewer-held modifier keys to lift for chord and the
// modifier keys to press. A held modifier the chord needs stays down and needs
// no press of its own.
func (p *PortalInjector) planChord(km *xkbKeymap, chord keyChord) (lifted, mods []int32) {
	var have uint8
	p.mu.Lock()
	for k := range p.held {
		if k.isSym {
			continue
		}
		bit := km.modOfKey(k.code)
		switch {
		case bit == 0:
		case bit&chord.mods != 0:
			have |= bit
		default:
			lifted = append(lifted, k.code)
		}
	}
	// Modifier keys this injector holds for another character count too: a
	// held 'A' keeps its Shift down, which a following 'b' must not inherit.
	for code, n := range p.modPress {
		if n <= 0 || slices.Contains(lifted, code) {
			continue
		}
		switch bit := km.modOfKey(code); {
		case bit == 0:
		case bit&chord.mods != 0:
			have |= bit
		default:
			lifted = append(lifted, code)
		}
	}
	p.mu.Unlock()
	slices.Sort(lifted)
	return lifted, modKeysFor(km, chord.mods&^have)
}

func modKeysFor(km *xkbKeymap, mask uint8) []int32 {
	var out []int32
	for bit := uint8(1); bit != 0; bit <<= 1 {
		if mask&bit == 0 {
			continue
		}
		if code := km.modKeyFor(bit); code != 0 {
			out = append(out, code)
		}
	}
	return out
}

// liftKeys releases viewer-held modifier keys, counting the lifts so that
// overlapping presses restore them once.
func (p *PortalInjector) liftKeys(codes []int32) {
	for _, code := range codes {
		p.mu.Lock()
		if p.lifts == nil {
			p.lifts = make(map[int32]int)
		}
		p.lifts[code]++
		first := p.lifts[code] == 1
		p.mu.Unlock()
		if first {
			p.sendRawCode(code, false)
		}
	}
}

// restoreKeys ends lifts and presses again each key the viewer still holds.
func (p *PortalInjector) restoreKeys(codes []int32) {
	for _, code := range codes {
		p.mu.Lock()
		p.lifts[code]--
		last := p.lifts[code] <= 0
		if last {
			delete(p.lifts, code)
		}
		_, held := p.held[heldKey{code: code}]
		held = held || p.modPress[code] > 0
		p.mu.Unlock()
		if last && held {
			p.sendRawCode(code, true)
		}
	}
}

// pressMods presses modifier keys this injector adds for a character, counted
// so that overlapping characters share them.
func (p *PortalInjector) pressMods(codes []int32) {
	for _, code := range codes {
		p.mu.Lock()
		if p.modPress == nil {
			p.modPress = make(map[int32]int)
		}
		p.modPress[code]++
		first := p.modPress[code] == 1
		p.mu.Unlock()
		if first {
			p.sendRawCode(code, true)
		}
	}
}

func (p *PortalInjector) releaseMods(codes []int32) {
	for i := len(codes) - 1; i >= 0; i-- {
		code := codes[i]
		p.mu.Lock()
		p.modPress[code]--
		last := p.modPress[code] <= 0
		if last {
			delete(p.modPress, code)
		}
		p.mu.Unlock()
		if last {
			p.sendRawCode(code, false)
		}
	}
}

// tapChord types a chord in one go, for a character behind a dead key: the
// dead key with its modifiers, released, then Space.
func (p *PortalInjector) tapChord(km *xkbKeymap, chord keyChord, lifted []int32) {
	p.liftKeys(lifted)
	mods := modKeysFor(km, chord.mods)
	p.pressMods(mods)
	p.sendRawCode(chord.code, true)
	p.sendRawCode(chord.code, false)
	p.releaseMods(mods)
	if chord.dead {
		spaceMods := modKeysFor(km, chord.spaceMods)
		p.pressMods(spaceMods)
		p.sendRawCode(chord.spaceCode, true)
		p.sendRawCode(chord.spaceCode, false)
		p.releaseMods(spaceMods)
	}
	p.restoreKeys(lifted)
}

// releaseKeymapChar ends a press made by pressKeymapChar. A viewer can release
// a character under another keysym than it pressed it with, such as 'A'
// pressed and 'a' released once Shift is up, so a release falls back to the
// press of the same key. It reports whether keysym was such a press.
func (p *PortalInjector) releaseKeymapChar(keysym uint32) bool {
	p.mu.Lock()
	cp, ok := p.chordKeys[keysym]
	if ok {
		delete(p.chordKeys, keysym)
	} else if km := p.hostKeymap(); km != nil {
		if chord, found := km.lookup(keysym); found {
			for sym, other := range p.chordKeys {
				if other.code == chord.code {
					cp, ok = other, true
					delete(p.chordKeys, sym)
					break
				}
			}
		}
	}
	p.mu.Unlock()
	if !ok {
		return false
	}
	if cp.tapped {
		return true
	}
	p.sendCode(cp.code, false)
	p.releaseMods(cp.mods)
	p.restoreKeys(cp.lifted)
	return true
}

// typeKeymapChar types keysym for TypeText, which has already released every
// modifier the viewer holds. It reports false when the keymap cannot type it.
func (p *PortalInjector) typeKeymapChar(keysym uint32) bool {
	km := p.hostKeymap()
	if km == nil {
		return false
	}
	chord, ok := p.hostChord(km, keysym)
	if !ok {
		return false
	}
	if chord.dead {
		p.tapChord(km, chord, nil)
		return true
	}
	mods := modKeysFor(km, chord.mods)
	p.pressMods(mods)
	p.sendRawCode(chord.code, true)
	p.sendRawCode(chord.code, false)
	p.releaseMods(mods)
	return true
}

// takeChordModsLocked forgets the presses held through the keymap and returns
// the modifier keys pressed for them. The character keys themselves are in the
// held records.
func (p *PortalInjector) takeChordModsLocked() []int32 {
	var codes []int32
	for _, cp := range p.chordKeys {
		codes = append(codes, cp.mods...)
	}
	for code := range p.modPress {
		if !slices.Contains(codes, code) {
			codes = append(codes, code)
		}
	}
	p.chordKeys, p.modPress, p.lifts = nil, nil, nil
	return codes
}
