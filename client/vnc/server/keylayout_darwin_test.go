//go:build darwin && !ios

package server

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// germanLikeLayout models the parts of a German Mac layout that differ from US:
// Y and Z swapped, "-" and "ß" where US has "/" and "-", "@" on Option+L, a dead
// "^" key, and digits on both the main row and the keypad.
func germanLikeLayout(keycode uint16, modifiers uint32) (rune, bool) {
	type key struct {
		code uint16
		mods uint32
	}
	table := map[key]rune{
		{0x06, 0}:                        'y',
		{0x06, ucShiftKey}:               'Y',
		{0x10, 0}:                        'z',
		{0x10, ucShiftKey}:               'Z',
		{0x2C, 0}:                        '-',
		{0x2C, ucShiftKey}:               '_',
		{0x1B, 0}:                        'ß',
		{0x1B, ucShiftKey}:               '?',
		{0x25, 0}:                        'l',
		{0x25, ucOptionKey}:              '@',
		{0x25, ucShiftKey | ucOptionKey}: 'ﬂ',
		{0x12, 0}:                        '1',
		{0x53, 0}:                        '1',
		{0x43, 0}:                        '*',
		{0x1E, ucShiftKey}:               '*',
		{0x24, 0}:                        '\r',
		{0x7A, 0}:                        0xf704, // F1 types a private-use character
		{0x7A, ucShiftKey | ucOptionKey}: 0xf704,
		{0x31, 0}:                        ' ',
		{0x31, ucOptionKey}:              0xa0,
		{0x31, ucShiftKey | ucOptionKey}: 0xa0,
		{0x31, ucShiftKey}:               ' ',
		{0x0A, 0}:                        '<',
		{0x0A, ucShiftKey}:               '>',
		{0x2A, ucShiftKey | ucOptionKey}: '\'',
		{0x2A, ucOptionKey}:              '\'',
	}
	r, ok := table[key{keycode, modifiers}]
	return r, ok
}

func TestBuildLayoutKeysInvertsTheLayout(t *testing.T) {
	keys := buildLayoutKeys(germanLikeLayout)

	cases := []struct {
		char rune
		want layoutKey
	}{
		{'z', layoutKey{keycode: 0x10}},
		{'y', layoutKey{keycode: 0x06}},
		{'Z', layoutKey{keycode: 0x10, flags: kCGEventFlagMaskShift}},
		{'-', layoutKey{keycode: 0x2C}},
		{'ß', layoutKey{keycode: 0x1B}},
		{'?', layoutKey{keycode: 0x1B, flags: kCGEventFlagMaskShift}},
		{'@', layoutKey{keycode: 0x25, flags: kCGEventFlagMaskAlternate}},
		{'ﬂ', layoutKey{keycode: 0x25, flags: kCGEventFlagMaskShift | kCGEventFlagMaskAlternate}},
		{' ', layoutKey{keycode: 0x31}},
		{0xa0, layoutKey{keycode: 0x31, flags: kCGEventFlagMaskAlternate}},
	}
	for _, c := range cases {
		got, ok := keys[c.char]
		if assert.Truef(t, ok, "layout should have a key for %q", c.char) {
			assert.Equalf(t, c.want, got, "key for %q", c.char)
		}
	}
}

func TestBuildLayoutKeysPrefersMainKeysOverKeypad(t *testing.T) {
	keys := buildLayoutKeys(germanLikeLayout)

	// "1" is on the main row and the keypad with no modifier: the main row wins.
	assert.Equal(t, layoutKey{keycode: 0x12}, keys['1'], "digit should come from the main row")
	// "*" is unshifted on the keypad but needs Shift on the main row: the main
	// row still wins, because shortcuts and some apps treat keypad keys apart.
	assert.Equal(t, layoutKey{keycode: 0x1E, flags: kCGEventFlagMaskShift}, keys['*'],
		"character should come from the main keys when they can type it")
}

func TestBuildLayoutKeysPrefersFewerModifiers(t *testing.T) {
	keys := buildLayoutKeys(germanLikeLayout)

	// "'" is on Option and on Shift+Option of the same key: Option alone wins.
	assert.Equal(t, layoutKey{keycode: 0x2A, flags: kCGEventFlagMaskAlternate}, keys['\''],
		"the combination with fewer modifiers should win")
}

func TestBuildLayoutKeysSkipsControlAndPrivateUseCharacters(t *testing.T) {
	keys := buildLayoutKeys(germanLikeLayout)

	assert.NotContains(t, keys, '\r', "Return types a control character and stays on the keysym table")
	assert.NotContains(t, keys, rune(0xf704), "function keys type private-use characters")
	// The dead "^" key is reported as typing nothing, so "^" has no key and is
	// typed as literal text instead.
	assert.NotContains(t, keys, '^', "a dead key must not be used for its character")
}

func TestKeysymRune(t *testing.T) {
	cases := []struct {
		keysym uint32
		want   rune
		ok     bool
	}{
		{0x0061, 'a', true},
		{0x007a, 'z', true},
		{0x0040, '@', true},
		{0x00df, 'ß', true},
		{0x00e9, 'é', true},
		{0x20ac, '€', true},
		{0x01000444, 'ф', true},
		{0x0100263a, '☺', true},
		{0x01000009, 0, false}, // a control character as a Unicode keysym
		{0xff0d, 0, false},     // Return
		{0xffe1, 0, false},     // Shift_L
		{0x06c1, 'а', true},    // legacy Cyrillic keysym
		{0x08a2, 0, false},     // legacy keysym without an exact code point
		{0x007f, 0, false},
	}
	for _, c := range cases {
		got, ok := keysymRune(c.keysym)
		assert.Equalf(t, c.ok, ok, "keysym %#x decodes", c.keysym)
		if c.ok {
			assert.Equalf(t, c.want, got, "keysym %#x", c.keysym)
		}
	}
}

func TestRunOnMainThreadWithoutLoopDoesNotRun(t *testing.T) {
	ran := false
	assert.False(t, runOnMainThread(func() { ran = true }), "no loop is serving the main thread")
	assert.False(t, ran, "the function must not run without a main-thread loop")
}

// Alt_L makes a shortcut and keeps Option; Mode_switch, which shares its
// keycode, does not.
func TestKeyFlagsKeepsOptionForAltShortcuts(t *testing.T) {
	m := &MacInputInjector{}
	m.modifiers.Store(kCGEventFlagMaskAlternate)
	assert.Zero(t, m.keyFlags(0)&kCGEventFlagMaskAlternate, "Mode_switch")
	m.trackOption(0xffe9, true)
	assert.NotZero(t, m.keyFlags(0)&kCGEventFlagMaskAlternate, "Alt_L")
}
