//go:build linux

package server

import (
	"io"
	"os"
	"sort"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The kernel rejects a write whose length is not exactly sizeof(struct
// input_event), so the mirror has to track the platform's timeval: 24 bytes
// where a C long is 8, 16 where it is 4.
func TestInputEventMatchesKernelABI(t *testing.T) {
	const longSize = unsafe.Sizeof(uintptr(0))
	want := uintptr(2)*longSize + 2 + 2 + 4
	// The struct is aligned to its widest field, which is the long.
	if pad := want % longSize; pad != 0 {
		want += longSize - pad
	}
	if got := unsafe.Sizeof(inputEvent{}); got != want {
		t.Fatalf("sizeof(inputEvent) = %d, want %d for a %d-byte long", got, want, longSize)
	}
}

// uinput only delivers key events whose code was advertised with UI_SET_KEYBIT
// at device-creation time. Anything qemuToLinuxKey can produce therefore has to
// appear in buildUInputKeymap, or the kernel silently drops those keys.
func TestUInputKeymapAdvertisesEveryMappedScancode(t *testing.T) {
	advertised := make(map[uint16]struct{})
	for _, code := range buildUInputKeymap() {
		advertised[code] = struct{}{}
	}

	var missing []int
	for _, code := range qemuToLinuxKey {
		if code == 0 {
			continue
		}
		if _, ok := advertised[uint16(code)]; !ok {
			missing = append(missing, code)
		}
	}
	sort.Ints(missing)
	assert.Empty(t, missing, "KEY_ codes reachable through qemuToLinuxKey but never advertised to uinput")
}

// consoleInjector returns an injector that writes its events to a pipe, with
// a console keymap in which '<' is key 86 unshifted and '>' is key 86 shifted,
// as on a US console.
func consoleInjector(t *testing.T) (*UInputInjector, func() [][2]int32) {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
	u := &UInputInjector{
		fd: int(w.Fd()),
		keysymToKey: map[uint32]uint16{
			0xffe1: keyLeftShift, 0xffe3: keyLeftCtrl, 0xfe03: keyRightAlt,
		},
		console: map[rune]consoleKey{
			'<': {code: 86},
			'>': {code: 86, shift: true},
			'@': {code: 16, altGr: true},
			'q': {code: 16},
		},
	}
	read := func() [][2]int32 {
		_ = w.Close()
		var out [][2]int32
		buf := make([]byte, unsafe.Sizeof(inputEvent{}))
		for {
			if _, err := io.ReadFull(r, buf); err != nil {
				return out
			}
			ev := *(*inputEvent)(unsafe.Pointer(&buf[0]))
			if ev.Type == evKey {
				out = append(out, [2]int32{int32(ev.Code), ev.Value})
			}
		}
	}
	return u, read
}

// A US viewer types '<' with its Shift held. The console layout has '<' on
// the plain key, so the viewer's Shift is lifted for it and put back after.
func TestUInputCharLiftsViewerShiftTheConsoleLayoutDoesNotNeed(t *testing.T) {
	u, read := consoleInjector(t)

	u.InjectKey(0xffe1, true)
	u.InjectKey('<', true)
	u.InjectKey('<', false)
	u.InjectKey(0xffe1, false)

	assert.Equal(t, [][2]int32{
		{keyLeftShift, 1},
		{keyLeftShift, 0}, // lifted: '<' needs no Shift here
		{86, 1},
		{86, 0},
		{keyLeftShift, 1}, // the viewer still holds it
		{keyLeftShift, 0},
	}, read())
}

// '@' is AltGr+Q on this console layout whatever the viewer holds.
func TestUInputCharPressesAltGrTheConsoleLayoutNeeds(t *testing.T) {
	u, read := consoleInjector(t)

	u.InjectKey('@', true)
	u.InjectKey('@', false)

	assert.Equal(t, [][2]int32{
		{keyRightAlt, 1},
		{16, 1},
		{16, 0},
		{keyRightAlt, 0},
	}, read())
}

// Control held makes the key part of a shortcut, which is passed through.
func TestUInputCharPassesShortcutsThrough(t *testing.T) {
	u, read := consoleInjector(t)
	u.keysymToKey['q'] = 16

	u.InjectKey(0xffe3, true)
	u.InjectKey('q', true)
	u.InjectKey('q', false)
	u.InjectKey(0xffe3, false)

	assert.Equal(t, [][2]int32{{keyLeftCtrl, 1}, {16, 1}, {16, 0}, {keyLeftCtrl, 0}}, read())
}

// A character only a dead key gives is typed whole on the press: the accent
// key, then Space, with the viewer's own Shift kept out of it.
func TestUInputCharTypesDeadKeyCharacterWithSpace(t *testing.T) {
	u, read := consoleInjector(t)
	u.console['^'] = consoleKey{code: 41, dead: true}

	u.InjectKey(0xffe1, true) // a US viewer's Shift for ^
	u.InjectKey('^', true)
	u.InjectKey('^', false)
	u.InjectKey(0xffe1, false)

	assert.Equal(t, [][2]int32{
		{keyLeftShift, 1},
		{keyLeftShift, 0},
		{41, 1}, {41, 0},
		{keySpace, 1}, {keySpace, 0},
		{keyLeftShift, 1}, // restored after the character is complete
		{keyLeftShift, 0},
	}, read())
}

func TestConsoleDeadRune(t *testing.T) {
	r, ok := consoleDeadRune(0x0402)
	assert.True(t, ok)
	assert.Equal(t, '^', r, "dead circumflex")
	_, ok = consoleDeadRune(0x0006)
	assert.False(t, ok, "not a dead key entry")
}

func TestUInputReleaseAllInputReleasesCharacters(t *testing.T) {
	u, read := consoleInjector(t)
	u.InjectKey('@', true)

	u.ReleaseAllInput()

	events := read()
	require.Len(t, events, 4)
	assert.ElementsMatch(t, [][2]int32{{keyRightAlt, 0}, {16, 0}}, events[2:])
	assert.Empty(t, u.chars)
}

func TestUInputSpaceKeepsViewerShift(t *testing.T) {
	u, read := consoleInjector(t)
	u.console[' '] = consoleKey{code: keySpace}
	u.keysymToKey[' '] = keySpace

	u.InjectKey(0xffe1, true)
	u.InjectKey(' ', true)
	u.InjectKey(' ', false)

	assert.Equal(t, [][2]int32{{keyLeftShift, 1}, {keySpace, 1}, {keySpace, 0}}, read())
}

// With Caps Lock on the console, a letter entry needs the opposite Shift, both
// typed and pasted.
func TestUInputCapsLockInvertsShiftForLetters(t *testing.T) {
	u, read := consoleInjector(t)
	u.console['Q'] = consoleKey{code: 16, shift: true, letter: true}
	u.capsLock = func() bool { return true }

	u.InjectKey('Q', true)
	u.InjectKey('Q', false)
	u.TypeText("Q")

	assert.Equal(t, [][2]int32{{16, 1}, {16, 0}, {16, 1}, {16, 0}}, read())
}

// Debian's console binds Caps Lock to CtrlL_Lock, which no query reports, so
// the injector follows its own presses of the key.
func TestUInputTracksCapsKeyBoundToCtrlLock(t *testing.T) {
	u, read := consoleInjector(t)
	u.console['Q'] = consoleKey{code: 16, shift: true, letter: true}
	u.keysymToKey[0xffe5] = keyCapsLock
	u.followLockKey()

	u.InjectKey(0xffe5, true)
	u.InjectKey(0xffe5, true)
	u.InjectKey(0xffe5, false)
	u.InjectKey('Q', true)
	u.InjectKey('Q', false)
	got := read()

	require.NotEmpty(t, got)
	assert.Equal(t, [][2]int32{{16, 1}, {16, 0}}, got[len(got)-2:], "no Shift while the lock is on")
	assert.NotContains(t, got, [2]int32{keyLeftShift, 1}, "no Shift while the lock is on")
}

func TestCtrlLockSwapsCase(t *testing.T) {
	const lowerA, upperA, two, at = 0x0b61, 0x0b41, 0x0032, 0x0040
	assert.True(t, lockSwapsCase(lowerA, upperA, upperA), "a letter's plain entry")
	assert.True(t, lockSwapsCase(upperA, lowerA, lowerA), "a letter's Shift entry")
	assert.False(t, lockSwapsCase(two, two, at), "a digit is left alone")
	assert.False(t, lockSwapsCase(lowerA, lowerA, upperA), "an entry the lock does not change")
}

// Either logo key makes the next key part of a shortcut.
func TestUInputCharPassesRightMetaShortcutsThrough(t *testing.T) {
	u, read := consoleInjector(t)
	u.keysymToKey[0xffec] = keyRightMeta
	u.keysymToKey['@'] = 3

	u.InjectKey(0xffec, true)
	u.InjectKey('@', true)
	u.InjectKey('@', false)
	u.InjectKey(0xffec, false)

	assert.Equal(t, [][2]int32{{keyRightMeta, 1}, {3, 1}, {3, 0}, {keyRightMeta, 0}}, read())
}

// A dead key character is typed whole on the press, so a repeat must not press
// the accent key again: nothing would release it.
func TestUInputCharIgnoresDeadKeyRepeat(t *testing.T) {
	u, read := consoleInjector(t)
	u.console['^'] = consoleKey{code: 41, dead: true}

	u.InjectKey('^', true)
	u.InjectKey('^', true)
	u.InjectKey('^', false)

	assert.Equal(t, [][2]int32{{41, 1}, {41, 0}, {keySpace, 1}, {keySpace, 0}}, read())
}
