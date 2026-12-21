package server

// Modifier bits in the high byte of a VkKeyScan result: the modifiers the
// active layout needs to type the character.
const (
	vkModShift byte = 1 << 0
	vkModCtrl  byte = 1 << 1
	vkModAlt   byte = 1 << 2
)

// Windows virtual-key codes of the modifier keys.
const (
	vkLShift   uint16 = 0xa0
	vkRShift   uint16 = 0xa1
	vkLControl uint16 = 0xa2
	vkLMenu    uint16 = 0xa4
)

// modKey is one modifier key event.
type modKey struct {
	vk   uint16
	down bool
}

// planModifiers returns the modifier events to send before a character's key
// and after it, so the modifiers the host layout needs for that character are
// the ones in effect and the viewer's own are put back. need holds the
// modifiers the layout needs and held the ones the viewer holds. The viewer
// chose its modifiers for its own layout, so they are replaced; with Ctrl or
// Alt held the key is part of a shortcut and nothing changes. AltGr is
// Ctrl+Alt, which every layout with an AltGr key accepts for it.
func planModifiers(need, held byte) (before, after []modKey) {
	if held&(vkModCtrl|vkModAlt) != 0 {
		return nil, nil
	}
	switch {
	case need&vkModShift != 0 && held&vkModShift == 0:
		before = append(before, modKey{vkLShift, true})
		after = append(after, modKey{vkLShift, false})
	case need&vkModShift == 0 && held&vkModShift != 0:
		before = append(before, modKey{vkLShift, false}, modKey{vkRShift, false})
		after = append(after, modKey{vkLShift, true})
	}
	if need&vkModCtrl != 0 {
		before = append(before, modKey{vkLControl, true})
	}
	if need&vkModAlt != 0 {
		before = append(before, modKey{vkLMenu, true})
	}
	// Release in the reverse order of the presses, then restore Shift.
	var up []modKey
	if need&vkModAlt != 0 {
		up = append(up, modKey{vkLMenu, false})
	}
	if need&vkModCtrl != 0 {
		up = append(up, modKey{vkLControl, false})
	}
	return before, append(up, after...)
}

// charPress is how a character key was pressed: its virtual key and the
// modifier events that restore the viewer's modifiers once it is released.
type charPress struct {
	vk    uint16
	after []modKey
	// dead is set when the key was a dead key settled with a space, which a
	// repeat must not press again.
	dead bool
	// ended is set once the key was released ahead of the viewer's release.
	ended bool
}

// endModifiedPresses marks ended the held presses, other than that of keysym,
// that changed modifiers, and returns them for release.
func endModifiedPresses(chars map[uint32]charPress, keysym uint32) []charPress {
	var out []charPress
	for sym, press := range chars {
		if sym == keysym || press.ended || len(press.after) == 0 {
			continue
		}
		out = append(out, press)
		press.ended = true
		chars[sym] = press
	}
	return out
}

// winKey is a key as it was sent down: by virtual key or by scancode.
type winKey struct {
	vk    uint16
	scan  uint16
	flags uint32
}

// trackKey records in held whether k is down and returns held.
func trackKey(held map[winKey]bool, k winKey, down bool) map[winKey]bool {
	if !down {
		delete(held, k)
		return held
	}
	if held == nil {
		held = make(map[winKey]bool)
	}
	held[k] = true
	return held
}
