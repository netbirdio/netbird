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
