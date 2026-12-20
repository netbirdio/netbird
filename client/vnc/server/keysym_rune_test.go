package server

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestKeysymRuneNamesCharactersOnly(t *testing.T) {
	cases := []struct {
		keysym uint32
		want   rune
		ok     bool
	}{
		{'a', 'a', true},
		{0xe4, 'ä', true},
		{0x20ac, '€', true},
		{0x01004e2d, '中', true},
		{0x0101f600, 0x1f600, true},
		{0xff0d, 0, false}, // Return
		{0xffe1, 0, false}, // Shift_L
		{0x7f, 0, false},
		{0x01000000 + 0xe000, 0xe000, true}, // private use is a character on hosts that type it as text
		{0x01000000 + 0xd800, 0, false},     // surrogate half
		{0x01110000, 0, false},              // beyond Unicode
	}
	for _, c := range cases {
		got, ok := keysymRune(c.keysym)
		assert.Equal(t, c.ok, ok, "%#x", c.keysym)
		if ok {
			assert.Equal(t, c.want, got, "%#x", c.keysym)
		}
	}
}

// The macOS layout table leaves out the private-use code points that macOS
// gives to function keys, which the shared keysym decoder keeps.
func TestIsTypeableRuneExcludesPrivateUse(t *testing.T) {
	assert.True(t, isTypeableRune('a'))
	assert.False(t, isTypeableRune(0xf700), "macOS function key code point")
	assert.False(t, isTypeableRune(0xd800), "surrogate half")
	assert.False(t, isTypeableRune(0x7f), "delete")
}
