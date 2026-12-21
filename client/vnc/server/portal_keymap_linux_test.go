//go:build linux && !android

package server

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func keymapInjector(t *testing.T, layout string) (*PortalInjector, *fakePortal) {
	t.Helper()
	km := loadKeymap(t, layout)
	f := &fakePortal{}
	return &PortalInjector{session: f, keymap: func() *xkbKeymap { return km }}, f
}

// On a German host a US viewer's z goes to the key the host calls z.
func TestPortalKeymapCharUsesTheHostLayout(t *testing.T) {
	p, f := keymapInjector(t, "de")

	p.InjectKey('z', true)
	p.InjectKey('z', false)
	p.InjectKey('y', true)
	p.InjectKey('y', false)

	assert.Equal(t, [][2]int32{{kcY, 1}, {kcY, 0}, {kcZ, 1}, {kcZ, 0}}, f.codes)
	assert.Empty(t, f.syms)
}

// @ is AltGr+q on the German host, and the viewer's Shift, pressed for its own
// layout, is lifted and put back.
func TestPortalKeymapCharPressesHostModifiersAndLiftsViewerShift(t *testing.T) {
	p, f := keymapInjector(t, "de")

	p.InjectKey(0xffe1, true) // Shift_L
	p.InjectKey('@', true)
	p.InjectKey('@', false)
	p.InjectKey(0xffe1, false)

	assert.Equal(t, [][2]int32{
		{kcLeftShift, 1},
		{kcLeftShift, 0}, // lifted: @ needs AltGr, not Shift
		{kcRightAlt, 1},
		{kcQ, 1},
		{kcQ, 0},
		{kcRightAlt, 0},
		{kcLeftShift, 1}, // the viewer still holds Shift
		{kcLeftShift, 0},
	}, f.codes)
}

// Shift the viewer holds stays down when the character needs it too.
func TestPortalKeymapCharKeepsViewerShiftItNeeds(t *testing.T) {
	p, f := keymapInjector(t, "us")

	p.InjectKey(0xffe1, true)
	p.InjectKey('A', true)
	p.InjectKey('A', false)

	assert.Equal(t, [][2]int32{{kcLeftShift, 1}, {kcA, 1}, {kcA, 0}}, f.codes)
}

// Without Shift held, one the character needs is pressed for it and released
// with it.
func TestPortalKeymapCharAddsShiftItNeeds(t *testing.T) {
	p, f := keymapInjector(t, "us")

	p.InjectKey('A', true)
	p.InjectKey('A', false)

	assert.Equal(t, [][2]int32{{kcLeftShift, 1}, {kcA, 1}, {kcA, 0}, {kcLeftShift, 0}}, f.codes)
}

// A viewer's AltGr is lifted for a character the host types without it.
func TestPortalKeymapCharLiftsViewerAltGr(t *testing.T) {
	p, f := keymapInjector(t, "de")

	p.InjectKeyScancode(0xe038, 0xfe03, true) // AltGr, as the viewer holds it
	p.InjectKey('a', true)
	p.InjectKey('a', false)
	p.InjectKeyScancode(0xe038, 0xfe03, false)

	assert.Equal(t, [][2]int32{
		{kcRightAlt, 1}, {kcRightAlt, 0}, {kcA, 1}, {kcA, 0}, {kcRightAlt, 1}, {kcRightAlt, 0},
	}, f.codes)
}

// ^ is a dead key on the German layout: the dead key then Space types the
// character itself.
func TestPortalKeymapDeadKeyCharIsFollowedBySpace(t *testing.T) {
	p, f := keymapInjector(t, "de")

	p.InjectKey('^', true)
	p.InjectKey('^', true) // auto-repeat
	p.InjectKey('^', false)

	assert.Equal(t, [][2]int32{{41, 1}, {41, 0}, {kcSpace, 1}, {kcSpace, 0}}, f.codes)
}

// ` is Shift+dead_acute on the German layout.
func TestPortalKeymapDeadKeyWithShift(t *testing.T) {
	p, f := keymapInjector(t, "de")

	p.InjectKey('`', true)
	p.InjectKey('`', false)

	assert.Equal(t, [][2]int32{
		{kcLeftShift, 1}, {13, 1}, {13, 0}, {kcLeftShift, 0}, {kcSpace, 1}, {kcSpace, 0},
	}, f.codes)
}

// A held key is not sent again, and a release under the other case ends it.
func TestPortalKeymapCharRepeatAndOtherCaseRelease(t *testing.T) {
	p, f := keymapInjector(t, "us")

	p.InjectKey('A', true)
	p.InjectKey('A', true)
	p.InjectKey('a', false)

	assert.Equal(t, [][2]int32{{kcLeftShift, 1}, {kcA, 1}, {kcA, 0}, {kcLeftShift, 0}}, f.codes)
	assert.Empty(t, p.chordKeys)
}

// Pressing the other case of a held letter ends the held one first.
func TestPortalKeymapCharOtherCaseEndsTheHeldLetter(t *testing.T) {
	p, f := keymapInjector(t, "us")

	p.InjectKey('K', true)
	p.InjectKey('k', true)
	p.InjectKey('k', false)

	assert.Equal(t, [][2]int32{
		{kcLeftShift, 1}, {37, 1}, {37, 0}, {kcLeftShift, 0}, {37, 1}, {37, 0},
	}, f.codes)
}

// A character the layout cannot type goes the way it did before.
func TestPortalKeymapFallsBackForUnknownCharacters(t *testing.T) {
	p, f := keymapInjector(t, "us")

	p.InjectKey('€', true)
	p.InjectKey('€', false)

	assert.Equal(t, [][2]int32{{0x20ac, 1}, {0x20ac, 0}}, f.syms)
}

func TestPortalKeymapReleaseAllInputLetsGoOfCharacterAndModifiers(t *testing.T) {
	p, f := keymapInjector(t, "de")

	p.InjectKey('@', true)
	p.ReleaseAllInput()

	assert.Equal(t, [][2]int32{{kcRightAlt, 1}, {kcQ, 1}}, f.codes[:2])
	released := map[int32]bool{}
	for _, c := range f.codes[2:] {
		require.Equal(t, int32(0), c[1])
		released[c[0]] = true
	}
	assert.True(t, released[kcQ] && released[kcRightAlt], "both keys are released")
	assert.Empty(t, p.chordKeys)
}

func TestPortalKeymapTypeText(t *testing.T) {
	p, f := keymapInjector(t, "de")

	p.InjectKey(0xffe3, true) // Control held by the viewer, as for Ctrl+V
	p.TypeText("z@^")
	p.InjectKey(0xffe3, false)

	assert.Equal(t, [][2]int32{
		{29, 1}, {29, 0}, // Control lifted for the text
		{kcY, 1}, {kcY, 0},
		{kcRightAlt, 1}, {kcQ, 1}, {kcQ, 0}, {kcRightAlt, 0},
		{41, 1}, {41, 0}, {kcSpace, 1}, {kcSpace, 0},
		{29, 1}, {29, 0},
	}, f.codes)
}

// Without a keymap, characters go the old way.
func TestPortalKeymapAbsentKeepsKeyPositions(t *testing.T) {
	f := &fakePortal{}
	p := &PortalInjector{session: f, keymap: func() *xkbKeymap { return nil }}

	p.InjectKey('z', true)
	p.InjectKey('z', false)

	assert.Equal(t, [][2]int32{{kcZ, 1}, {kcZ, 0}}, f.codes)
}

// Two characters held together share the modifier, which is released with the
// last of them.
func TestPortalKeymapOverlappingCharactersShareAModifier(t *testing.T) {
	p, f := keymapInjector(t, "de")

	p.InjectKey('@', true)
	p.InjectKey('[', true)
	p.InjectKey('@', false)
	p.InjectKey('[', false)

	var altGr []int32
	for _, c := range f.codes {
		if c[0] == kcRightAlt {
			altGr = append(altGr, c[1])
		}
	}
	assert.Equal(t, []int32{1, 0}, altGr)
}

// A character the host layout has no key for is typed through Unicode entry:
// Ctrl+Shift+U, the hex digits and Space, each on the key the host layout has
// for it, and the viewer's own modifiers stay out of it.
func TestPortalUnicodeEntryTypesACharacterTheLayoutLacks(t *testing.T) {
	p, f := keymapInjector(t, "us")
	p.unicodeEntry = true
	km := p.hostKeymap()
	key := func(r rune) int32 {
		chord, ok := km.lookup(uint32(r))
		require.True(t, ok, "the host layout types %q", r)
		return chord.code
	}

	p.InjectKey(0xffe1, true) // the viewer's Shift for its own layout
	p.InjectKey(0xe4, true)   // a with diaeresis, which a US layout lacks
	p.InjectKey(0xe4, false)
	p.InjectKey(0xffe1, false)

	assert.Equal(t, [][2]int32{
		{kcLeftShift, 1},
		{kcLeftShift, 0}, // lifted for the entry
		{keyLeftCtrl, 1},
		{keyLeftShift, 1},
		{key('u'), 1},
		{key('u'), 0},
		{keyLeftShift, 0},
		{keyLeftCtrl, 0},
		{key('e'), 1}, {key('e'), 0},
		{key('4'), 1}, {key('4'), 0},
		{kcSpace, 1}, {kcSpace, 0},
		{kcLeftShift, 1}, // the viewer still holds Shift
		{kcLeftShift, 0},
	}, f.codes)
	assert.Empty(t, f.syms)
}

func TestPortalUnicodeEntryIsOffByDefault(t *testing.T) {
	p, f := keymapInjector(t, "us")

	p.InjectKey(0xe4, true)
	p.InjectKey(0xe4, false)

	assert.Empty(t, f.codes, "nothing is typed through the entry keys")
	assert.Equal(t, [][2]int32{{0xe4, 1}, {0xe4, 0}}, f.syms, "the keysym goes to the compositor as before")
}

// Shift that this injector holds for a character that is still down must not
// reach the next character, which does not need it.
func TestPortalKeymapCharDoesNotInheritShiftHeldForAnotherCharacter(t *testing.T) {
	p, f := keymapInjector(t, "us")

	p.InjectKey('A', true) // the host adds Shift for it
	p.InjectKey('b', true) // needs no Shift
	p.InjectKey('b', false)
	p.InjectKey('A', false)

	assert.Equal(t, [][2]int32{
		{kcLeftShift, 1},
		{kcA, 1},
		{kcLeftShift, 0}, // lifted for b
		{48, 1},          // b
		{48, 0},
		{kcLeftShift, 1}, // put back for A, which is still down
		{kcA, 0},
		{kcLeftShift, 0},
	}, f.codes)
}

// With Caps Lock on the host, a letter needs the opposite Shift. The state
// follows the Caps Lock presses sent through any viewer's injector.
func TestPortalKeymapCharFollowsHostCapsLock(t *testing.T) {
	km := loadKeymap(t, "de")
	f := &fakePortal{}
	base := newPortalInjector(f)
	base.keymap = func() *xkbKeymap { return km }
	other := base.ForSession().(*PortalInjector)
	p := base.ForSession().(*PortalInjector)

	other.InjectKey(0xffe5, true)
	other.InjectKey(0xffe5, false)
	f.codes = nil
	p.InjectKey('A', true)
	p.InjectKey('A', false)
	p.InjectKey(0xc4, true)
	p.InjectKey(0xc4, false)
	p.TypeText("A")

	for _, c := range f.codes {
		assert.NotEqual(t, int32(kcLeftShift), c[0], "Caps Lock already gives the upper case")
	}
	assert.Len(t, f.codes, 6)
}

func TestPortalPositionPathFollowsHostCapsLock(t *testing.T) {
	f := &fakePortal{}
	p := newPortalInjector(f)

	p.InjectKey(0xffe5, true)
	p.InjectKey(0xffe5, false)
	f.codes = nil
	p.InjectKey('A', true)
	p.InjectKey('A', false)

	assert.Equal(t, [][2]int32{{kcA, 1}, {kcA, 0}}, f.codes)
}

// In a shortcut the viewer's modifiers stand: Ctrl+Shift+c stays Ctrl+Shift+C.
func TestPortalKeymapCharKeepsModifiersInShortcuts(t *testing.T) {
	p, f := keymapInjector(t, "us")

	p.InjectKey(0xffe3, true)
	p.InjectKey(0xffe1, true)
	p.InjectKey('c', true)
	p.InjectKey('c', false)

	assert.Equal(t, [][2]int32{{29, 1}, {kcLeftShift, 1}, {46, 1}, {46, 0}}, f.codes)
}

func TestPortalSpaceKeepsViewerShift(t *testing.T) {
	p, f := keymapInjector(t, "us")

	p.InjectKey(0xffe1, true)
	p.InjectKey(' ', true)
	p.InjectKey(' ', false)

	assert.Equal(t, [][2]int32{{kcLeftShift, 1}, {kcSpace, 1}, {kcSpace, 0}}, f.codes)
}

type stallingPortal struct{ fakePortal }

func (s *stallingPortal) KeySym(sym int32, down bool) error {
	s.syms = append(s.syms, [2]int32{sym, btoi(down)})
	return fmt.Errorf("NotifyKeyboardKeysym: %w", context.DeadlineExceeded)
}

// A keysym press that got no answer may still be applied, so it is released
// and not typed a second time by position.
func TestPortalTimedOutKeysymIsNotTypedTwice(t *testing.T) {
	f := &stallingPortal{}
	p := &PortalInjector{session: f, layoutKeysyms: true}

	p.InjectKey('a', true)
	p.InjectKey('a', false)

	assert.Equal(t, [][2]int32{{'a', 1}, {'a', 0}}, f.syms)
	assert.Empty(t, f.codes)
	assert.False(t, p.noLayoutKeysyms)

	f.syms = nil
	p.TypeText("b")
	assert.Equal(t, [][2]int32{{'b', 1}, {'b', 0}}, f.syms)
	assert.Empty(t, f.codes)
}

func TestPortalKeymapShiftLiftedForOneCharacterIsBackForTheNext(t *testing.T) {
	p, f := keymapInjector(t, "us")

	p.InjectKey(0xffe1, true)
	p.InjectKey('1', true) // lifts the viewer's Shift
	f.codes = nil
	p.InjectKey('B', true)

	assert.Equal(t, [][2]int32{{kcLeftShift, 1}, {48, 1}}, f.codes)

	p = &PortalInjector{session: f, keymap: p.keymap}
	p.InjectKey('A', true)
	p.InjectKey('b', true)
	f.codes = nil
	p.InjectKey('C', true)
	assert.Equal(t, [][2]int32{{kcLeftShift, 1}, {46, 1}}, f.codes)
}

func TestPortalKeymapDeadKeyKeepsViewerShift(t *testing.T) {
	p, f := keymapInjector(t, "de")

	p.InjectKey(0xffe1, true)
	f.codes = nil
	p.InjectKey('`', true)

	assert.Equal(t, [][2]int32{
		{13, 1}, {13, 0}, {kcLeftShift, 0}, {kcSpace, 1}, {kcSpace, 0}, {kcLeftShift, 1},
	}, f.codes)
}

func TestPortalKeymapTypeTextSuspendsModifiersOfHeldCharacters(t *testing.T) {
	p, f := keymapInjector(t, "us")

	p.InjectKey('A', true)
	f.codes = nil
	p.TypeText("b")

	assert.Equal(t, [][2]int32{{kcLeftShift, 0}, {48, 1}, {48, 0}, {kcLeftShift, 1}}, f.codes)
}

func TestPortalKeymapShortcutDropsModifiersOfHeldCharacters(t *testing.T) {
	p, f := keymapInjector(t, "us")

	p.InjectKey('A', true)
	p.InjectKey(0xffe3, true)
	f.codes = nil
	p.InjectKey('c', true)

	assert.Equal(t, [][2]int32{{kcLeftShift, 0}, {46, 1}}, f.codes)
}

func TestPortalKeymapReleaseAfterALayoutSwitch(t *testing.T) {
	p, f := keymapInjector(t, "us")
	us := p.hostKeymap()
	de := loadKeymap(t, "de")
	km := us
	p.keymap = func() *xkbKeymap { return km }

	p.InjectKey('Y', true)
	km = de
	f.codes = nil
	p.InjectKey('y', false)

	assert.Equal(t, [][2]int32{{kcY, 0}, {kcLeftShift, 0}}, f.codes)
	assert.Empty(t, p.chordKeys)
}

func TestPortalRepeatKeepsThePathOfTheFirstPress(t *testing.T) {
	p, f := keymapInjector(t, "de")
	de := p.hostKeymap()
	var km *xkbKeymap
	p.keymap = func() *xkbKeymap { return km }

	p.InjectKey('z', true)
	km = de
	p.InjectKey('z', true)
	p.InjectKey('z', false)

	assert.Equal(t, [][2]int32{{kcZ, 1}, {kcZ, 1}, {kcZ, 0}}, f.codes)
}

func TestPortalScancodeReleaseEndsALayoutPress(t *testing.T) {
	f := &fakePortal{layoutKeysyms: true}
	p := &PortalInjector{session: f, layoutKeysyms: true}

	p.InjectKey('A', true)
	p.InjectKeyScancode(0x1e, 'a', false)

	assert.Equal(t, [][2]int32{{'A', 1}, {'A', 0}}, f.syms)
	assert.Empty(t, p.layoutKeys)
}

func TestPortalPositionPathLiftsShiftUnderCapsLock(t *testing.T) {
	f := &fakePortal{}
	p := newPortalInjector(f)

	p.InjectKey(0xffe5, true)
	p.InjectKey(0xffe5, false)
	p.InjectKey(0xffe1, true)
	f.codes = nil
	p.InjectKey('A', true)

	assert.Equal(t, [][2]int32{{kcLeftShift, 0}, {kcA, 1}, {kcLeftShift, 1}}, f.codes)
}

type refusingPortal struct {
	fakePortal
	keysyms, codeErrs int
}

func (r *refusingPortal) KeySym(int32, bool) error {
	r.keysyms++
	return errors.New("keysyms not supported")
}

func (r *refusingPortal) KeyCode(c int32, down bool) error {
	if r.codeErrs > 0 {
		r.codeErrs--
		return errors.New("refused")
	}
	return r.fakePortal.KeyCode(c, down)
}

func TestPortalTypeTextStopsTryingARefusedKeysym(t *testing.T) {
	f := &refusingPortal{}
	p := &PortalInjector{session: f, layoutKeysyms: true}

	p.TypeText("ab")

	assert.Equal(t, 1, f.keysyms)
	assert.Len(t, f.codes, 4)
}

func TestPortalFailedCapsLockPressLeavesItOff(t *testing.T) {
	f := &refusingPortal{codeErrs: 1}
	p := newPortalInjector(f)

	p.InjectKey(0xffe5, true)

	assert.False(t, p.capsLockOn())
}

// A character held from an earlier layout keeps the modifier keys of that
// layout, whatever layout the next key is planned in.
func TestPortalModsFollowTheLayoutOfTheHeldChord(t *testing.T) {
	p, f := keymapInjector(t, "de")
	de := p.hostKeymap()
	us := loadKeymap(t, "us")
	chord, ok := de.lookup('@')
	require.True(t, ok, "the German layout types @")

	p.syncMods(us, &chordPress{mods: chord.mods, km: de})

	assert.Equal(t, [][2]int32{{keyRightAlt, 1}}, f.codes)
}
