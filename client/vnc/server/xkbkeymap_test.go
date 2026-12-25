package server

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The fixtures are keymaps resolved by xkbcomp for each layout, the same text
// a compositor sends its clients.
func loadKeymap(t *testing.T, layout string) *xkbKeymap {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", layout+".xkb"))
	require.NoError(t, err)
	km, err := parseXKBKeymap(string(data))
	require.NoError(t, err)
	return km
}

// Linux key codes used below.
const (
	kcLeftShift = 42
	kcRightAlt  = 100
	kcQ         = 16
	kcA         = 30
	kcY         = 21
	kcZ         = 44
	kcSpace     = 57
)

func chordOf(t *testing.T, km *xkbKeymap, r rune) keyChord {
	t.Helper()
	c, ok := km.lookup(uint32(r))
	require.True(t, ok, "%q is typeable", r)
	return c
}

func TestXKBKeymapUS(t *testing.T) {
	km := loadKeymap(t, "us")
	assert.Equal(t, keyChord{code: kcZ}, chordOf(t, km, 'z'))
	assert.Equal(t, keyChord{code: kcA}, chordOf(t, km, 'a'))
	assert.Equal(t, keyChord{code: kcA, mods: xkbShift}, chordOf(t, km, 'A'))
	assert.Equal(t, keyChord{code: 3, mods: xkbShift}, chordOf(t, km, '@'))
	assert.Equal(t, keyChord{code: 41}, chordOf(t, km, '`'))
	assert.Equal(t, keyChord{code: 41, mods: xkbShift}, chordOf(t, km, '~'))
	assert.Equal(t, keyChord{code: 2}, chordOf(t, km, '1'), "the digit row wins over the keypad")
	_, ok := km.lookup('€')
	assert.False(t, ok, "the US layout has no Euro sign")
	assert.Equal(t, int32(kcLeftShift), km.modKeyFor(xkbShift))
	assert.Equal(t, xkbShift, km.modOfKey(kcLeftShift))
	assert.Zero(t, km.modOfKey(29), "Control is never lifted for a character")
}

func TestXKBKeymapGerman(t *testing.T) {
	km := loadKeymap(t, "de")
	assert.Equal(t, int32(kcY), chordOf(t, km, 'z').code, "z sits where the US layout has y")
	assert.Equal(t, int32(kcZ), chordOf(t, km, 'y').code)
	assert.Equal(t, keyChord{code: kcQ, mods: xkbMod5}, chordOf(t, km, '@'), "@ is AltGr+q")
	for r, code := range map[rune]int32{'[': 9, ']': 10, '{': 8, '}': 11, '\\': 12, '|': 86, '~': 27, '€': 18} {
		assert.Equal(t, keyChord{code: code, mods: xkbMod5}, chordOf(t, km, r), "%q needs AltGr", r)
	}
	assert.Equal(t, keyChord{code: 12}, chordOf(t, km, 'ß'))
	assert.Equal(t, keyChord{code: 40}, chordOf(t, km, 'ä'))
	assert.Equal(t, keyChord{code: 39, mods: xkbShift}, chordOf(t, km, 'Ö'))
	assert.Equal(t, keyChord{code: 3, mods: xkbShift}, chordOf(t, km, '"'))

	caret := chordOf(t, km, '^')
	assert.True(t, caret.dead, "^ is behind a dead key")
	assert.Equal(t, keyChord{code: 41, dead: true, spaceCode: kcSpace}, caret)
	grave := chordOf(t, km, '`')
	assert.Equal(t, keyChord{code: 13, mods: xkbShift, dead: true, spaceCode: kcSpace}, grave)

	assert.Equal(t, int32(kcRightAlt), km.modKeyFor(xkbMod5), "AltGr is pressed on the physical key")
	assert.Equal(t, xkbMod5, km.modOfKey(kcRightAlt))
	assert.Equal(t, xkbMod5, km.modOfKey(84), "the virtual level-three key counts too")
}

func TestXKBKeymapFrench(t *testing.T) {
	km := loadKeymap(t, "fr")
	assert.Equal(t, int32(kcA), chordOf(t, km, 'q').code, "q sits where the US layout has a")
	assert.Equal(t, int32(kcQ), chordOf(t, km, 'a').code)
	assert.Equal(t, keyChord{code: 2, mods: xkbShift}, chordOf(t, km, '1'), "digits need Shift")
	assert.Equal(t, keyChord{code: 3}, chordOf(t, km, 'é'))
	assert.Equal(t, keyChord{code: 3, mods: xkbMod5}, chordOf(t, km, '~'))
}

func TestXKBKeymapItalian(t *testing.T) {
	km := loadKeymap(t, "it")
	assert.Equal(t, int32(kcZ), chordOf(t, km, 'z').code)
	c := chordOf(t, km, 'ù')
	assert.False(t, c.dead)
	assert.Equal(t, uint8(0), c.mods)
}

// US international has dead keys on the quote and tilde keys and the plain
// characters behind AltGr, which a direct entry preferred over a dead key.
func TestXKBKeymapUSInternational(t *testing.T) {
	km := loadKeymap(t, "us-intl")
	for _, r := range "'\"`~^" {
		_, ok := km.lookup(uint32(r))
		assert.True(t, ok, "%q is typeable", r)
	}
	assert.Equal(t, keyChord{code: 41, mods: xkbMod5 | xkbShift}, chordOf(t, km, '~'))
}

func TestXKBKeymapRejectsGarbage(t *testing.T) {
	_, err := parseXKBKeymap("not a keymap")
	assert.Error(t, err)
	_, err = parseXKBKeymap("xkb_keycodes \"x\" { <A> = 38;")
	assert.Error(t, err)
}

func TestNormalizeKeysym(t *testing.T) {
	assert.Equal(t, uint32(0xe4), normalizeKeysym(0x010000e4))
	assert.Equal(t, uint32(0x20ac), normalizeKeysym(0x010020ac))
	assert.Equal(t, uint32(0x01000416), normalizeKeysym(0x01000416))
}

// A compositor built on libxkbcommon writes keysyms and levels as numbers and
// leaves the types of most keys implicit.
func TestXKBKeymapLibxkbcommonForm(t *testing.T) {
	km := loadKeymap(t, "libxkbcommon-us")
	assert.Equal(t, keyChord{code: kcZ}, chordOf(t, km, 'z'))
	assert.Equal(t, keyChord{code: kcZ, mods: xkbShift}, chordOf(t, km, 'Z'))
	assert.Equal(t, keyChord{code: 3, mods: xkbShift}, chordOf(t, km, '@'))
	assert.Equal(t, keyChord{code: 2}, chordOf(t, km, '1'))
	assert.Equal(t, keyChord{code: kcSpace}, chordOf(t, km, ' '))
	assert.Equal(t, int32(kcLeftShift), km.modKeyFor(xkbShift))
}

// The German keymap as KWin and Mutter send it: AltGr is the level-three key
// Mod5 reaches through the virtual modifier, and ^ is a dead key.
func TestXKBKeymapLibxkbcommonGerman(t *testing.T) {
	km := loadKeymap(t, "libxkbcommon-de")
	assert.Equal(t, int32(kcY), chordOf(t, km, 'z').code)
	assert.Equal(t, keyChord{code: kcQ, mods: xkbMod5}, chordOf(t, km, '@'))
	assert.Equal(t, keyChord{code: 18, mods: xkbMod5}, chordOf(t, km, '€'))
	assert.Equal(t, keyChord{code: 41, dead: true, spaceCode: kcSpace}, chordOf(t, km, '^'))
	assert.Equal(t, int32(kcRightAlt), km.modKeyFor(xkbMod5))
	assert.Equal(t, xkbMod5, km.modOfKey(kcRightAlt))
}

// A media key below code 256 must not win over a regular key that carries the
// character behind AltGr.
func TestXKBKeymapPrefersARegularKeyToAMediaKey(t *testing.T) {
	km, err := parseXKBKeymap(`xkb_keymap {
xkb_keycodes { <AC01> = 38; <RALT> = 108; <I234> = 234; };
xkb_types {
	virtual_modifiers LevelThree=Mod5;
	type "ONE_LEVEL" { modifiers= none; };
	type "THREE" { modifiers= LevelThree; map[LevelThree]= 2; };
};
xkb_symbols {
	key <AC01> { type= "THREE", [ a, at ] };
	key <I234> { [ at ] };
	key <RALT> { [ ISO_Level3_Shift ] };
	modifier_map Mod5 { <RALT> };
};
};`)
	require.NoError(t, err)

	chord, ok := km.lookup('@')
	require.True(t, ok)
	assert.Equal(t, int32(30), chord.code, "the regular key behind AltGr")
}

// Keys that type no character stay out of the character table, so they keep the
// viewer's modifiers.
func TestXKBKeymapHasNoNavigationKeys(t *testing.T) {
	km := loadKeymap(t, "libxkbcommon-us")

	for _, sym := range []uint32{0xff51, 0xff15, 0xff0d} {
		_, ok := km.lookup(sym)
		assert.False(t, ok, "keysym %#x", sym)
	}
}
