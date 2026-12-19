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
		{0x01000000 + 0xe000, 0, false}, // private use
	}
	for _, c := range cases {
		got, ok := keysymRune(c.keysym)
		assert.Equal(t, c.ok, ok, "%#x", c.keysym)
		if ok {
			assert.Equal(t, c.want, got, "%#x", c.keysym)
		}
	}
}
