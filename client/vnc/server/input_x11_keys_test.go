//go:build (linux && !android) || freebsd

package server

import (
	"testing"
	"time"

	"github.com/jezek/xgb/xproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	x11Q, x11Two, x11Seven, x11Space, x11A, x11Shift, x11AltGr, x11Ctrl = 24, 25, 26, 27, 28, 29, 30, 31
	x11KeysPer                                                          = 6
)

// x11TestKeymap is a German excerpt: @ is AltGr+Q, / is Shift+7.
func x11TestKeymap() []uint32 {
	rows := [][x11KeysPer]uint32{
		{'q', 'Q', 'q', 'Q', '@'},
		{'2', '"', '2', '"'},
		{'7', '/', '7', '/'},
		{' ', ' '},
		{0xe4, 0xc4, 0xe4, 0xc4}, // ä and its upper case
		{0xffe1},                 // Shift_L
		{0xfe03},                 // ISO_Level3_Shift
		{0xffe3},                 // Control_L
	}
	var out []uint32
	for _, r := range rows {
		out = append(out, r[:]...)
	}
	return out
}

func x11TestInjector() (*X11InputInjector, *[][2]int) {
	var events [][2]int
	x := &X11InputInjector{
		down:          map[byte]bool{},
		lastLiveCheck: time.Now().Add(time.Hour),
		capsState:     func() bool { return false },
		send: func(code byte, down bool) {
			events = append(events, [2]int{int(code), boolInt(down)})
		},
	}
	x.applyKeyboardMapping(x11Q, x11KeysPer, x11TestKeymap())
	return x, &events
}

func TestX11TypeTextUsesTheHostLayout(t *testing.T) {
	x, events := x11TestInjector()

	x.typeKeysym('@')
	x.typeKeysym('/')

	assert.Equal(t, [][2]int{
		{x11AltGr, 1}, {x11Q, 1}, {x11Q, 0}, {x11AltGr, 0},
		{x11Shift, 1}, {x11Seven, 1}, {x11Seven, 0}, {x11Shift, 0},
	}, *events)
}

func TestTypedKeysym(t *testing.T) {
	for r, want := range map[rune]uint32{'a': 'a', '\n': 0xff0d, '\t': 0xff09, 'ä': 0xe4, 'ą': 0x01000105} {
		got, ok := typedKeysym(r)
		assert.True(t, ok, "%q", r)
		assert.Equal(t, want, got, "%q", r)
	}
	_, ok := typedKeysym(0x07)
	assert.False(t, ok, "control character")
}

func TestX11ReleaseAllInput(t *testing.T) {
	x, events := x11TestInjector()
	x.InjectKey(0xffe3, true)
	x.InjectKey('q', true)
	*events = nil

	x.ReleaseAllInput()

	assert.ElementsMatch(t, [][2]int{{x11Ctrl, 0}, {x11Q, 0}}, *events)
	assert.Empty(t, x.down)
	assert.Empty(t, x.chars)
}

func TestX11SpaceKeepsViewerShift(t *testing.T) {
	x, events := x11TestInjector()

	x.InjectKey(0xffe1, true)
	x.InjectKey(' ', true)
	x.InjectKey(' ', false)

	assert.Equal(t, [][2]int{{x11Shift, 1}, {x11Space, 1}, {x11Space, 0}}, *events)
}

func TestX11CapsLockCorrectsUmlauts(t *testing.T) {
	x, events := x11TestInjector()
	x.capsState = func() bool { return true }

	x.InjectKey(0xc4, true)
	x.InjectKey(0xc4, false)

	assert.Equal(t, [][2]int{{x11A, 1}, {x11A, 0}}, *events, "Caps Lock alone gives the upper case")
}

func TestX11KeymapChangeKeepsHeldKeysAndBindings(t *testing.T) {
	x, events := x11TestInjector()
	rows := x11TestKeymap()
	rows = append(rows, make([]uint32, x11KeysPer)...)
	x.applyKeyboardMapping(x11Q, x11KeysPer, rows)
	const spare = x11Ctrl + 1
	code, ok := x.dyn.assign(0x01000105)
	assert.True(t, ok)
	assert.EqualValues(t, spare, code)
	x.InjectKey('q', true)

	// The layout now has z where q was; the binding is still in place.
	changed := append([]uint32(nil), rows...)
	copy(changed, []uint32{'z', 'Z', 'z', 'Z'})
	for i := len(changed) - x11KeysPer; i < len(changed); i++ {
		changed[i] = 0x01000105
	}
	x.applyKeyboardMapping(x11Q, x11KeysPer, changed)

	assert.EqualValues(t, x11Q, x.keysymToKeycode('z'))
	assert.Zero(t, x.keysymToKeycode(0x01000105), "a bound keycode stays out of the layout")
	bound, ok := x.dyn.lookup(0x01000105)
	assert.True(t, ok)
	assert.EqualValues(t, spare, bound)
	*events = nil
	x.InjectKey('q', false)
	assert.Equal(t, [][2]int{{x11Q, 0}}, *events, "the held key is still released")
}

// Only the notice for a keycode the injector has just bound is its own. A later
// one for the same keycode is another client remapping it.
func TestX11OwnMappingNotify(t *testing.T) {
	bound := xproto.MappingNotifyEvent{Request: xproto.MappingKeyboard, FirstKeycode: 200, Count: 1}
	assert.True(t, isOwnMappingNotify(bound, 200))
	assert.False(t, isOwnMappingNotify(bound, 0), "nothing was just bound")
	assert.False(t, isOwnMappingNotify(bound, 201))
	assert.False(t, isOwnMappingNotify(xproto.MappingNotifyEvent{Request: xproto.MappingKeyboard, FirstKeycode: 200, Count: 2}, 200))
}

// A re-read keymap keeps the bindings, and the free keycodes go out before one
// of them is recycled.
func TestRebindDynamicKeysAssignsFreeKeycodesFirst(t *testing.T) {
	d := newDynamicKeys([]byte{9, 8})
	code, ok := d.assign('a')
	require.True(t, ok)

	d = rebindDynamicKeys(d, 8, 1, []uint32{0, 'a'})
	next, ok := d.assign('b')

	require.True(t, ok)
	assert.NotEqual(t, code, next, "the kept binding is not recycled yet")
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Caps Lock state is a round trip to the server, so only a character it can
// affect asks for it.
func TestX11CapsLockQueriedForCasedCharactersOnly(t *testing.T) {
	x, _ := x11TestInjector()
	queries := 0
	x.capsState = func() bool { queries++; return false }

	x.InjectKey('2', true)
	x.InjectKey('2', false)
	assert.Zero(t, queries, "a digit is not affected by Caps Lock")

	x.InjectKey('q', true)
	x.InjectKey('q', false)
	assert.Equal(t, 1, queries, "a letter is")
}

// A viewer's Shift is lifted for a character the host layout types without it,
// and put back once that character is released.
func TestX11CharLiftsViewerShift(t *testing.T) {
	x, events := x11TestInjector()

	x.InjectKey(0xffe1, true)
	x.InjectKey('2', true)
	x.InjectKey('2', false)

	assert.Equal(t, [][2]int{
		{x11Shift, 1}, {x11Shift, 0}, {x11Two, 1}, {x11Two, 0}, {x11Shift, 1},
	}, *events)
}

// The other case of a held letter is the same key, so the first press ends
// before the second, and the late release of the first one has nothing left.
func TestX11CharHandsOverTheSameKey(t *testing.T) {
	x, events := x11TestInjector()

	x.InjectKey('Q', true)
	x.InjectKey('q', true)
	x.InjectKey('q', false)
	x.InjectKey('Q', false)

	assert.Equal(t, [][2]int{
		{x11Shift, 1}, {x11Q, 1},
		{x11Q, 0}, {x11Shift, 0},
		{x11Q, 1}, {x11Q, 0},
	}, (*events)[:6])
}
