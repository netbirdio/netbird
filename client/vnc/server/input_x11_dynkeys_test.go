//go:build (linux && !android) || freebsd

package server

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDynamicKeysReusesABinding(t *testing.T) {
	d := newDynamicKeys([]byte{250, 251})
	first, ok := d.assign(0xe4)
	assert.True(t, ok)
	got, found := d.lookup(0xe4)
	assert.True(t, found, "a bound keysym is found")
	assert.Equal(t, first, got)
}

func TestDynamicKeysRecyclesTheOldestBinding(t *testing.T) {
	d := newDynamicKeys([]byte{250, 251})
	a, _ := d.assign(0xe4)
	b, _ := d.assign(0xf6)
	assert.NotEqual(t, a, b)

	c, ok := d.assign(0xfc)
	assert.True(t, ok)
	assert.Equal(t, a, c, "the oldest keycode is taken over")
	_, found := d.lookup(0xe4)
	assert.False(t, found, "the keysym that lost its keycode is unbound")
	_, found = d.lookup(0xf6)
	assert.True(t, found, "the other binding stays")
}

func TestDynamicKeysNeverRecyclesAHeldKeycode(t *testing.T) {
	d := newDynamicKeys([]byte{250, 251})
	a, _ := d.assign(0xe4)
	b, _ := d.assign(0xf6)
	d.setHeld(a, true)
	d.setHeld(b, true)

	_, ok := d.assign(0xfc)
	assert.False(t, ok, "no keycode is free while both are held")

	d.setHeld(a, false)
	c, ok := d.assign(0xfc)
	assert.True(t, ok)
	assert.Equal(t, a, c, "the released keycode is free again")
}

func TestDynamicKeysWithoutSpareKeycodes(t *testing.T) {
	d := newDynamicKeys(nil)
	_, ok := d.assign(0xe4)
	assert.False(t, ok)
	d.setHeld(10, true)
	assert.Empty(t, d.held, "a keycode of the server's own keymap is not tracked")
}

func TestTypeableKeysym(t *testing.T) {
	for _, ks := range []uint32{'a', 0xe4, 0xdf, 0x20ac, 0x01000000 + 0x4e2d} {
		assert.True(t, typeableKeysym(ks), "%#x", ks)
	}
	for _, ks := range []uint32{0, 0x1f, 0x7f, 0xff0d, 0xffe1, 0xfe03, 0x1008ff11} {
		assert.False(t, typeableKeysym(ks), "%#x", ks)
	}
}

func TestUnicodeKeysym(t *testing.T) {
	assert.Equal(t, uint32(0xe4), unicodeKeysym('ä'), "Latin-1 keysyms equal the code point")
	assert.Equal(t, uint32(0x010020ac), unicodeKeysym('€'))
	assert.Equal(t, uint32(0x0101f600), unicodeKeysym(0x1f600))
}
