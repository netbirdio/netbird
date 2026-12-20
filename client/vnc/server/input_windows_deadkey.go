//go:build windows

package server

import "unsafe"

var (
	procToUnicodeEx       = user32.NewProc("ToUnicodeEx")
	procMapVirtualKeyExW  = user32.NewProc("MapVirtualKeyExW")
	procGetKeyboardLayout = user32.NewProc("GetKeyboardLayout")
)

const (
	mapvkVkToVsc = 0
	vkSpace      = 0x20

	// toUnicodeKeepState keeps ToUnicodeEx from consuming a pending dead key
	// (Windows 10 1607 and later; older builds ignore the flag).
	toUnicodeKeepState = 1 << 2
)

// isDeadKey reports whether pressing the virtual key with the modifiers in
// need produces a dead key on the active layout, such as ^ or " on a layout
// that composes them with the next letter.
func isDeadKey(vk uint16, need byte) bool {
	hkl, _, _ := procGetKeyboardLayout.Call(0)
	scan, _, _ := procMapVirtualKeyExW.Call(uintptr(vk), mapvkVkToVsc, hkl)

	var state [256]byte
	if need&vkModShift != 0 {
		state[0x10] = 0x80
	}
	if need&vkModCtrl != 0 {
		state[0x11] = 0x80
	}
	if need&vkModAlt != 0 {
		state[0x12] = 0x80
	}

	var buf [8]uint16
	r, _, _ := procToUnicodeEx.Call(uintptr(vk), scan, uintptr(unsafe.Pointer(&state[0])),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), toUnicodeKeepState, hkl)
	return int32(r) < 0
}
