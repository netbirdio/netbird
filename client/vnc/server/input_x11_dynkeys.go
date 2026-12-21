//go:build (linux && !android) || freebsd

package server

import (
	"slices"

	log "github.com/sirupsen/logrus"

	"github.com/jezek/xgb/xproto"
)

// maxDynamicKeycodes bounds the spare keycodes the injector binds to keysyms
// the server's keymap lacks.
const maxDynamicKeycodes = 8

// dynamicKeys tracks which spare keycodes are bound to which keysym. Bindings
// are recycled in a ring, and a keycode that is held down is never recycled.
// It is guarded by the injector's inputMu.
type dynamicKeys struct {
	spare []byte
	next  int
	bound map[uint32]byte
	owner map[byte]uint32
	held  map[byte]bool
}

func newDynamicKeys(spare []byte) *dynamicKeys {
	return &dynamicKeys{
		spare: spare,
		bound: make(map[uint32]byte),
		owner: make(map[byte]uint32),
		held:  make(map[byte]bool),
	}
}

// rebindDynamicKeys builds the table for a newly read keymap of per keysyms for
// each keycode from minKeycode on. A keycode that old bound, and that still has
// the same keysym, remains a spare one with its binding, and its row in keysyms
// is cleared to keep it out of the lookup tables.
func rebindDynamicKeys(old *dynamicKeys, minKeycode byte, per int, keysyms []uint32) *dynamicKeys {
	var kept, free []byte
	for i := len(keysyms)/per - 1; i >= 0; i-- {
		code := byte(int(minKeycode) + i)
		row := keysyms[i*per : (i+1)*per]
		switch {
		case old.binds(code, row[0]):
			kept = append(kept, code)
			clear(row)
		case !slices.ContainsFunc(row, func(ks uint32) bool { return ks != 0 }):
			free = append(free, code)
		}
	}
	free = free[:min(len(free), max(maxDynamicKeycodes-len(kept), 0))]
	d := newDynamicKeys(slices.Concat(kept, free))
	// Hand out the free keycodes before recycling a kept one.
	if len(free) > 0 {
		d.next = len(kept)
	}
	for _, code := range kept {
		keysym := old.owner[code]
		d.bound[keysym], d.owner[code] = code, keysym
		if old.held[code] {
			d.held[code] = true
		}
	}
	return d
}

// binds reports whether keycode is bound to keysym. A nil table binds nothing.
func (d *dynamicKeys) binds(keycode byte, keysym uint32) bool {
	if d == nil {
		return false
	}
	owner, ok := d.owner[keycode]
	return ok && owner == keysym
}

// lookup returns the keycode bound to keysym.
func (d *dynamicKeys) lookup(keysym uint32) (byte, bool) {
	keycode, ok := d.bound[keysym]
	return keycode, ok
}

// assign binds a spare keycode to keysym, taking the least recently bound one
// that is not held, and reports false when every spare keycode is held or
// there is none.
func (d *dynamicKeys) assign(keysym uint32) (byte, bool) {
	for i := 0; i < len(d.spare); i++ {
		idx := (d.next + i) % len(d.spare)
		keycode := d.spare[idx]
		if d.held[keycode] {
			continue
		}
		d.unbind(keycode)
		d.bound[keysym] = keycode
		d.owner[keycode] = keysym
		d.next = (idx + 1) % len(d.spare)
		return keycode, true
	}
	return 0, false
}

// unbind frees keycode.
func (d *dynamicKeys) unbind(keycode byte) {
	if keysym, ok := d.owner[keycode]; ok {
		delete(d.bound, keysym)
		delete(d.owner, keycode)
	}
}

// setHeld records that keycode is pressed or released. Only bound keycodes
// matter, so a keycode of the server's own keymap is ignored.
func (d *dynamicKeys) setHeld(keycode byte, down bool) {
	if _, ok := d.owner[keycode]; !ok {
		return
	}
	if down {
		d.held[keycode] = true
		return
	}
	delete(d.held, keycode)
}

// typeableKeysym reports whether keysym names a character, as opposed to a
// function, modifier or vendor key, so only characters get a spare keycode.
func typeableKeysym(keysym uint32) bool {
	switch {
	case keysym >= 0x20 && keysym <= 0x7e:
		return true
	case keysym >= 0xa0 && keysym <= 0xfcff:
		return true
	case keysym >= 0x01000100 && keysym <= 0x0110ffff:
		return true
	}
	return false
}

// unicodeKeysym returns the keysym for r: the Latin-1 keysyms equal their code
// points, everything else uses the Unicode keysym range.
func unicodeKeysym(r rune) uint32 {
	if r < 0x100 {
		return uint32(r)
	}
	return 0x01000000 + uint32(r)
}

// releaseDynamicKeysLocked empties the spare keycodes this injector bound, so
// the next injector finds them free. The binding changes the server's global
// keymap, which closing the connection does not undo. Caller holds inputMu.
func (x *X11InputInjector) releaseDynamicKeysLocked() {
	if x.dyn == nil || x.keysymsPerKeycode == 0 {
		return
	}
	empty := make([]xproto.Keysym, x.keysymsPerKeycode)
	for keycode := range x.dyn.owner {
		if x.down[keycode] {
			x.fakeKeyEvent(keycode, false)
		}
		if err := xproto.ChangeKeyboardMappingChecked(x.conn, 1, xproto.Keycode(keycode), byte(x.keysymsPerKeycode), empty).Check(); err != nil {
			log.Warnf("X11 input: keycode %d stays bound, restore keymap: %v", keycode, err)
		}
		x.dyn.unbind(keycode)
	}
}
