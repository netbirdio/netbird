package server

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCapsInvertsShift(t *testing.T) {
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
		{0xe4, true, false},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, capsInvertsShift(c.keysym, c.caps), "keysym %#x caps %v", c.keysym, c.caps)
	}
}
