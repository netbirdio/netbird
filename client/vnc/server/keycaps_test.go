package server

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCapsInvertsShift(t *testing.T) {
	// A German layout pairs ä with Ä; é sits on a digit key with no É.
	paired := func(lower, upper rune) bool { return lower == 'ä' && upper == 'Ä' || lower == 'а' && upper == 'А' }
	cases := []struct {
		keysym uint32
		caps   bool
		want   bool
	}{
		{'a', true, true},
		{'Z', true, true},
		{'a', false, false},
		{'1', true, false},
		{'@', true, false},
		{0xe4, true, true},
		{0xc4, true, true},
		{0xe4, false, false},
		{0x06c1, true, true}, // Cyrillic a as a legacy keysym
		{0xe9, true, false},
		{0xdf, true, false},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, capsInvertsShift(c.keysym, c.caps, paired), "keysym %#x caps %v", c.keysym, c.caps)
	}
}
