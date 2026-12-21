//go:build linux && !android

package server

import (
	"slices"
)

// chordPress is a character held down through the host keymap: the key and
// the modifiers it needs while it is the latest one held.
type chordPress struct {
	code int32
	mods uint8
	// shortcut marks a press that leaves the viewer's modifiers as they are.
	shortcut bool
	// tapped marks a press that was typed in full when it came, so its
	// release only ends the record.
	tapped bool
	// km is the layout the press was resolved in, so its release matches even
	// after a layout switch.
	km  *xkbKeymap
	seq uint64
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
	// The other case of a held letter is the same key. Its release may never
	// come, as when 'K' is pressed under Shift and 'k' follows once Shift is
	// up, so it ends here.
	var same []uint32
	for sym, cp := range p.chordKeys {
		if !cp.tapped && cp.code == chord.code {
			same = append(same, sym)
		}
	}
	p.mu.Unlock()
	for _, sym := range same {
		p.releaseKeymapChar(sym)
	}

	// In a shortcut the viewer's modifiers stand and only the key is pressed.
	cp := chordPress{code: chord.code, mods: chord.mods, km: km, shortcut: p.shortcutHeld()}
	cp.tapped = chord.dead && !cp.shortcut
	if cp.tapped {
		p.tapChord(km, chord, p.latestChord())
	}
	p.mu.Lock()
	p.setChordPressLocked(keysym, cp)
	p.mu.Unlock()
	if !cp.tapped {
		p.syncMods(km, p.latestChord())
		p.sendCode(chord.code, true)
	}
	return true
}

func (p *PortalInjector) setChordPressLocked(keysym uint32, cp chordPress) {
	if p.chordKeys == nil {
		p.chordKeys = make(map[uint32]chordPress)
	}
	p.chordSeq++
	cp.seq = p.chordSeq
	p.chordKeys[keysym] = cp
}

// latestChord returns the most recent character still held down, whose
// modifiers are the ones in effect, or nil when there is none.
func (p *PortalInjector) latestChord() *chordPress {
	p.mu.Lock()
	defer p.mu.Unlock()
	var latest *chordPress
	for _, cp := range p.chordKeys {
		if !cp.tapped && (latest == nil || cp.seq > latest.seq) {
			latest = &cp
		}
	}
	return latest
}

// syncMods brings the host's modifier keys to what cp needs, or back to what
// the viewer holds when cp is nil or part of a shortcut.
func (p *PortalInjector) syncMods(km *xkbKeymap, cp *chordPress) {
	p.mu.Lock()
	up, down := p.modChangesLocked(km, cp)
	p.mu.Unlock()
	for _, code := range up {
		p.sendRawCode(code, false)
	}
	for _, code := range down {
		p.sendRawCode(code, true)
	}
}

// modChangesLocked returns the modifier keys to release and to press for cp,
// and records in forced those left unlike the viewer holds them.
func (p *PortalInjector) modChangesLocked(km *xkbKeymap, cp *chordPress) (up, down []int32) {
	// A held character's modifiers are those of the layout it was typed in.
	if cp != nil && cp.km != nil {
		km = cp.km
	}
	if km == nil || (cp != nil && cp.shortcut) {
		cp = nil
	}
	codes, have := p.touchedModsLocked(km, cp)
	for code := range codes {
		_, held := p.held[heldKey{code: code}]
		want := wantsMod(km, cp, code, held, have)
		switch current := p.setForcedLocked(code, want, held); {
		case want && !current:
			down = append(down, code)
		case !want && current:
			up = append(up, code)
		}
	}
	slices.Sort(up)
	slices.Sort(down)
	return up, down
}

// touchedModsLocked returns the modifier keys whose state may have to change
// for cp, and the modifiers of cp the viewer already holds.
func (p *PortalInjector) touchedModsLocked(km *xkbKeymap, cp *chordPress) (map[int32]struct{}, uint8) {
	codes := make(map[int32]struct{})
	for code := range p.forced {
		codes[code] = struct{}{}
	}
	var have uint8
	if cp == nil {
		return codes, have
	}
	for k := range p.held {
		if !k.isSym && km.modOfKey(k.code) != 0 {
			codes[k.code] = struct{}{}
			have |= km.modOfKey(k.code) & cp.mods
		}
	}
	for _, code := range modKeysFor(km, cp.mods&^have) {
		codes[code] = struct{}{}
	}
	return codes, have
}

// wantsMod reports whether the modifier key code must be down for cp. Without
// a chord it follows the viewer.
func wantsMod(km *xkbKeymap, cp *chordPress, code int32, held bool, have uint8) bool {
	if cp == nil || km.modOfKey(code) == 0 {
		return held
	}
	bit := km.modOfKey(code)
	return bit&cp.mods != 0 && (held || bit&have == 0)
}

// setForcedLocked records the state code is being brought to and returns the
// one it was in.
func (p *PortalInjector) setForcedLocked(code int32, want, held bool) bool {
	current, forced := p.forced[code]
	if !forced {
		current = held
	}
	if want == held {
		delete(p.forced, code)
		return current
	}
	if p.forced == nil {
		p.forced = make(map[int32]bool)
	}
	p.forced[code] = want
	return current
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

// tapChord types a chord in one go: the key with its modifiers, released, and
// Space for a dead key. The modifiers are then left as after needs them.
func (p *PortalInjector) tapChord(km *xkbKeymap, chord keyChord, after *chordPress) {
	p.syncMods(km, &chordPress{mods: chord.mods})
	p.sendRawCode(chord.code, true)
	p.sendRawCode(chord.code, false)
	if chord.dead {
		p.syncMods(km, &chordPress{mods: chord.spaceMods})
		p.sendRawCode(chord.spaceCode, true)
		p.sendRawCode(chord.spaceCode, false)
	}
	p.syncMods(km, after)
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
	} else {
		for sym, other := range p.chordKeys {
			if other.km == nil {
				continue
			}
			if chord, found := other.km.lookup(keysym); found && chord.code == other.code {
				cp, ok = other, true
				delete(p.chordKeys, sym)
				break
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
	p.syncMods(p.hostKeymap(), p.latestChord())
	return true
}

// typeKeymapChar types keysym for TypeText, which has already released every
// modifier. It reports false when the keymap cannot type it.
func (p *PortalInjector) typeKeymapChar(keysym uint32) bool {
	km := p.hostKeymap()
	if km == nil {
		return false
	}
	chord, ok := p.hostChord(km, keysym)
	if !ok {
		return false
	}
	p.tapChord(km, chord, nil)
	return true
}

// takeChordModsLocked forgets the presses held through the keymap and returns
// the modifier keys pressed for them. The character keys themselves are in the
// held records.
func (p *PortalInjector) takeChordModsLocked() []int32 {
	var codes []int32
	for code, down := range p.forced {
		if down {
			codes = append(codes, code)
		}
	}
	slices.Sort(codes)
	p.chordKeys, p.forced = nil, nil
	return codes
}
