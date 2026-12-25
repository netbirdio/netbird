//go:build (linux && !android) || freebsd

package server

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// A German keymap in the core protocol's column order: group one levels one
// and two, group two levels one and two, then group one levels three and
// four. Q carries @ on AltGr, and 2 carries the superscript two and the
// shifted double quote.
func germanKeymapRows() (minKeycode byte, per int, keysyms []uint32) {
	const (
		at     = 0x40
		sup2   = 0xb2
		dquote = 0x22
	)
	rows := [][]uint32{
		{'q', 'Q', 'q', 'Q', at, 0x7a9, 0},     // keycode 24
		{'2', dquote, '2', dquote, sup2, 0, 0}, // keycode 25
		{'z', 'Z', 'z', 'Z', 0x20ac, 0, 0},     // keycode 26 (z where US has w)
	}
	for _, r := range rows {
		keysyms = append(keysyms, r...)
	}
	return 24, 7, keysyms
}

func TestKeyLocationsGerman(t *testing.T) {
	minKeycode, per, keysyms := germanKeymapRows()
	locs := keyLocations(minKeycode, per, keysyms)

	assert.Equal(t, keyLoc{code: 24}, locs['q'], "q is on the plain level")
	assert.Equal(t, keyLoc{code: 24, need: modShift}, locs['Q'], "Q needs Shift")
	assert.Equal(t, keyLoc{code: 24, need: modLevel3}, locs['@'], "@ needs AltGr")
	assert.Equal(t, keyLoc{code: 25, need: modShift}, locs['"'], "double quote needs Shift")
	assert.Equal(t, keyLoc{code: 26, need: modLevel3}, locs[0x20ac], "euro needs AltGr")
	assert.NotContains(t, locs, uint32(0), "empty slots are left out")
}

func TestKeyLocationsPrefersFewestModifiers(t *testing.T) {
	// The same keysym on a plain level and behind AltGr: the plain key wins.
	keysyms := []uint32{
		'x', 'X', 'x', 'X', 'a', 0, 0,
		'a', 'A', 'a', 'A', 0, 0, 0,
	}
	locs := keyLocations(30, 7, keysyms)
	assert.Equal(t, keyLoc{code: 31}, locs['a'])
}

func TestKeyLocationsIgnoresGroupTwoOnlyKeysyms(t *testing.T) {
	keysyms := []uint32{'a', 'A', 0x3b1, 0x391, 0, 0, 0}
	locs := keyLocations(30, 7, keysyms)
	assert.NotContains(t, locs, normalizeKeysym(0x3b1), "a keysym only in group two is not typed through modifiers")
	assert.Contains(t, locs, uint32('a'))
}

func TestPlanKeyMods(t *testing.T) {
	tests := []struct {
		name        string
		need, held  modSet
		lift, press modSet
	}{
		{"nothing needed or held", 0, 0, 0, 0},
		{"viewer Shift lifted for a plain character", 0, modShift, modShift, 0},
		{"viewer AltGr lifted for a plain character", 0, modLevel3, modLevel3, 0},
		{"Shift pressed when the viewer has none", modShift, 0, 0, modShift},
		{"matching viewer Shift stays", modShift, modShift, 0, 0},
		{"AltGr needed and viewer holds Shift", modLevel3, modShift, modShift, modLevel3},
		{"viewer AltGr and Shift for a Shift character", modShift, modShift | modLevel3, modLevel3, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lift, press := planKeyMods(tt.need, tt.held)
			assert.Equal(t, tt.lift, lift, "lifted modifiers")
			assert.Equal(t, tt.press, press, "pressed modifiers")
		})
	}
}

func TestIsCharKeysym(t *testing.T) {
	assert.True(t, isCharKeysym('a'))
	assert.True(t, isCharKeysym(0xe4))
	assert.True(t, isCharKeysym(0x20ac))
	assert.True(t, isCharKeysym(0x01004e2d))
	assert.False(t, isCharKeysym(0xffe1), "Shift_L")
	assert.False(t, isCharKeysym(0xfe03), "ISO_Level3_Shift")
	assert.False(t, isCharKeysym(0xff0d), "Return")
}
