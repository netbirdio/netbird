//go:build linux && !android

package server

import (
	"errors"
	"image"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/vnc/pipewire"
	"github.com/netbirdio/netbird/client/vnc/portal"
)

// The tests build injectors through newPortalInjector, which asks the session
// bus whether GNOME Shell runs. They must not depend on the machine running
// them, so no desktop is reported.
func init() {
	gnomeShellOwner = func() bool { return false }
}

type fakePortal struct {
	stream    portal.Stream
	streams   []portal.Stream
	motionErr error
	devices   uint32
	motions   [][2]float64
	nodes     []uint32
	buttons   [][2]int32
	scrolls   []int32
	codes     [][2]int32
	syms      [][2]int32
	// layoutKeysyms makes the fake take printable ASCII keysyms, as a
	// compositor that resolves them through its layout does.
	layoutKeysyms bool
}

func (f *fakePortal) Stream() portal.Stream { return f.stream }
func (f *fakePortal) Streams() []portal.Stream {
	if f.streams != nil {
		return f.streams
	}
	return []portal.Stream{f.stream}
}
func (f *fakePortal) Devices() uint32 { return f.devices }
func (f *fakePortal) PointerMotionAbsoluteOn(node uint32, x, y float64) error {
	f.motions = append(f.motions, [2]float64{x, y})
	f.nodes = append(f.nodes, node)
	return f.motionErr
}
func (f *fakePortal) PointerButton(b int32, down bool) error {
	f.buttons = append(f.buttons, [2]int32{b, btoi(down)})
	return nil
}
func (f *fakePortal) PointerScroll(n int32) error { f.scrolls = append(f.scrolls, n); return nil }
func (f *fakePortal) KeyCode(c int32, down bool) error {
	f.codes = append(f.codes, [2]int32{c, btoi(down)})
	return nil
}
func (f *fakePortal) KeySym(s int32, down bool) error {
	if s >= 0x20 && s <= 0x7e && !f.layoutKeysyms {
		// A compositor that refuses character keysyms: the injector falls
		// back to key positions.
		return errors.New("keysyms not supported")
	}
	f.syms = append(f.syms, [2]int32{s, btoi(down)})
	return nil
}
func (f *fakePortal) SetClipboard(string) error { return nil }
func (f *fakePortal) Clipboard() string         { return "" }

// newTestPortalCapturer returns a capturer with one stream and no portal
// session or PipeWire stream behind it.
func newTestPortalCapturer() (*PortalCapturer, *portalStream) {
	ps := newPortalStream(1)
	return &PortalCapturer{first: 1, streams: map[uint32]*portalStream{1: ps}}, ps
}

func btoi(b bool) int32 {
	if b {
		return 1
	}
	return 0
}

func TestConvertFrameBGRxHonoursStrideAndForcesAlpha(t *testing.T) {
	// Two 2-pixel rows with 4 bytes of padding each: B, G, R, junk.
	src := []byte{
		1, 2, 3, 0x00, 4, 5, 6, 0x00, 9, 9, 9, 9,
		7, 8, 9, 0x00, 10, 11, 12, 0x00, 9, 9, 9, 9,
	}
	dst := make([]byte, 2*2*4)
	convertFrame(dst, pipewire.Frame{Width: 2, Height: 2, Stride: 12, Format: pipewire.FormatBGRx, Data: src})

	assert.Equal(t, []byte{
		3, 2, 1, 0xff, 6, 5, 4, 0xff,
		9, 8, 7, 0xff, 12, 11, 10, 0xff,
	}, dst, "channels swap to RGBA, padding is dropped, alpha is opaque")
}

func TestConvertFrameRGBxForcesAlpha(t *testing.T) {
	src := []byte{1, 2, 3, 0x00}
	dst := make([]byte, 4)
	convertFrame(dst, pipewire.Frame{Width: 1, Height: 1, Stride: 4, Format: pipewire.FormatRGBx, Data: src})
	assert.Equal(t, []byte{1, 2, 3, 0xff}, dst)
}

func TestPortalPointerScalesToStreamAndEdgesButtons(t *testing.T) {
	f := &fakePortal{stream: portal.Stream{Width: 640, Height: 400}}
	p := &PortalInjector{session: f}

	// The server is 1280x800 pixels, the stream's logical size 640x400.
	p.InjectPointer(0x01, 1000, 600, 1280, 800)
	assert.Equal(t, [][2]float64{{500, 300}}, f.motions)
	assert.Equal(t, [][2]int32{{0x110, 1}}, f.buttons, "left press")

	p.InjectPointer(0x01, 1000, 600, 1280, 800)
	assert.Len(t, f.buttons, 1, "a held button is not pressed again")

	p.InjectPointer(0x00, 1000, 600, 1280, 800)
	assert.Equal(t, [][2]int32{{0x110, 1}, {0x110, 0}}, f.buttons, "release")
}

func TestPortalPointerWithoutStreamSizeUsesServerSize(t *testing.T) {
	f := &fakePortal{}
	p := &PortalInjector{session: f}
	p.InjectPointer(0, 10, 20, 1280, 800)
	assert.Equal(t, [][2]float64{{10, 20}}, f.motions)
}

func TestPortalWheelScrollsOnPressEdgeOnly(t *testing.T) {
	f := &fakePortal{}
	p := &PortalInjector{session: f}

	p.InjectPointer(maskWheelUp, 1, 1, 100, 100)
	p.InjectPointer(maskWheelUp, 1, 1, 100, 100)
	p.InjectPointer(0, 1, 1, 100, 100)
	p.InjectPointer(maskWheelDown, 1, 1, 100, 100)

	assert.Equal(t, []int32{-1, 1}, f.scrolls, "one detent per press, up is negative")
	assert.Empty(t, f.buttons, "wheel bits are not buttons")
}

func TestPortalKeyScancodeFallsBackToKeysym(t *testing.T) {
	f := &fakePortal{}
	p := &PortalInjector{session: f}

	p.InjectKeyScancode(0x1e, 'a', true) // A
	assert.Equal(t, [][2]int32{{30, 1}}, f.codes, "known scancode goes as a Linux key code")
	assert.Empty(t, f.syms)

	p.InjectKeyScancode(0xfffff, 0x20ac, true) // EuroSign, no key on a US keyboard
	assert.Equal(t, [][2]int32{{0x20ac, 1}}, f.syms, "unknown scancode falls back to the keysym")
}

func TestPortalTypeText(t *testing.T) {
	f := &fakePortal{}
	p := &PortalInjector{session: f}
	p.TypeText("a\nü€")

	assert.Equal(t, [][2]int32{{30, 1}, {30, 0}, {28, 1}, {28, 0}}, f.codes,
		"ASCII and newline go as key codes")
	assert.Equal(t, [][2]int32{
		{0xfc, 1}, {0xfc, 0},
		{0x01000000 | 0x20ac, 1}, {0x01000000 | 0x20ac, 0},
	}, f.syms, "characters without a key keep their keysym, beyond Latin-1 in the Unicode keysym range")
}

func TestPortalInjectPointerIgnoresEmptyServerSize(t *testing.T) {
	f := &fakePortal{}
	(&PortalInjector{session: f}).InjectPointer(1, 1, 1, 0, 0)
	assert.Empty(t, f.motions)
}

func TestPortalCapturerReportsTheCursorSeparately(t *testing.T) {
	c, ps := newTestPortalCapturer()
	sprite := image.NewRGBA(image.Rect(0, 0, 2, 2))
	px := []byte{0, 0, 0, 0xff, 0, 0, 0, 0xff, 0, 0, 0, 0xff, 0, 0, 0, 0xff}
	frame := func(cur *pipewire.Cursor) pipewire.Frame {
		return pipewire.Frame{Width: 1, Height: 1, Stride: 4, Format: pipewire.FormatBGRx, Data: px[:4], Cursor: cur}
	}

	ps.onFrame(frame(&pipewire.Cursor{ID: 3, X: 10, Y: 20, HotX: 1, HotY: 1, Sprite: sprite}))
	img, hx, hy, serial, err := c.Cursor()
	require.NoError(t, err)
	assert.Same(t, sprite, img)
	assert.Equal(t, [2]int{1, 1}, [2]int{hx, hy}, "hotspot")
	first := serial
	x, y, err := c.CursorPos()
	require.NoError(t, err)
	assert.Equal(t, [2]int{10, 20}, [2]int{x, y})

	// The pointer moves without a new bitmap: position follows, sprite stays.
	// Mutter zeroes the hotspot in such position-only reports.
	ps.onFrame(frame(&pipewire.Cursor{ID: 3, X: 30, Y: 40}))
	img, hx, hy, _, err = c.Cursor()
	require.NoError(t, err)
	assert.Same(t, sprite, img, "a report without a bitmap keeps the shape already held")
	assert.Equal(t, [2]int{1, 1}, [2]int{hx, hy}, "the held shape keeps its own hotspot")
	_, _, _, serial, _ = c.Cursor()
	assert.Equal(t, first, serial, "no new bitmap, same shape")

	// A new bitmap with the same id is a new shape: KWin keeps id 1 for all.
	resize := image.NewRGBA(image.Rect(0, 0, 3, 3))
	ps.onFrame(frame(&pipewire.Cursor{ID: 3, X: 30, Y: 40, Sprite: resize}))
	img, _, _, serial, _ = c.Cursor()
	assert.Same(t, resize, img)
	assert.NotEqual(t, first, serial, "a new bitmap must change the serial so the client gets the shape")
	x, y, _ = c.CursorPos()
	assert.Equal(t, [2]int{30, 40}, [2]int{x, y})

	// No cursor in the frame: the pointer is hidden, so it is not drawn in.
	ps.onFrame(frame(nil))
	img, _, _, _, err = c.Cursor()
	require.NoError(t, err, "a hidden pointer is not an error: errors latch the source as failed")
	assert.Nil(t, img)
}

func TestPortalCapturerCursorOnlyFrameKeepsThePicture(t *testing.T) {
	c, ps := newTestPortalCapturer()
	ps.onFrame(pipewire.Frame{Width: 1, Height: 1, Stride: 4, Format: pipewire.FormatRGBx, Data: []byte{1, 2, 3, 0}})
	ps.onFrame(pipewire.Frame{Cursor: &pipewire.Cursor{ID: 1, X: 9, Y: 8}})

	// Read the kept frame directly: Capture would watch a stream this capturer
	// does not have.
	assert.Equal(t, []byte{1, 2, 3, 0xff}, ps.rgba, "a cursor-only frame must not touch the picture")
	x, y, _ := c.CursorPos()
	assert.Equal(t, [2]int{9, 8}, [2]int{x, y}, "a cursor-only frame moves the pointer")
}

// Capture runs on every encoded frame. Once the first frame arrived it must
// read the picture without watching the stream: this capturer has no stream,
// so any watch would dereference it.
func TestPortalCapturerCaptureAfterFirstFrameDoesNotWatchTheStream(t *testing.T) {
	c, ps := newTestPortalCapturer()
	ps.onFrame(pipewire.Frame{Width: 1, Height: 1, Stride: 4, Format: pipewire.FormatRGBx, Data: []byte{1, 2, 3, 0}})

	for range 100 {
		img, err := c.Capture()
		require.NoError(t, err)
		require.Equal(t, []byte{1, 2, 3, 0xff}, img.Pix)
	}
}

func TestFirstClosedFollowsEitherChannel(t *testing.T) {
	a, b := make(chan struct{}), make(chan struct{})
	done := firstClosed(a, b)
	select {
	case <-done:
		t.Fatal("closed before either input")
	default:
	}
	close(b)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("not closed after the second input closed")
	}
}

// A Caps Lock release the client never pressed (the disconnect cleanup sends
// one blindly) must not reach the compositor, which can treat it as a toggle.
func TestPortalDropsReleaseOfKeyNotPressed(t *testing.T) {
	f := &fakePortal{}
	p := newPortalInjector(f)

	p.InjectKey(0xffe5, false)
	p.InjectKeyScancode(0x3a, 0xffe5, false)
	assert.Empty(t, f.syms, "stray keysym release")
	assert.Empty(t, f.codes, "stray key code release")

	p.InjectKeyScancode(0x3a, 0xffe5, true)
	p.InjectKeyScancode(0x3a, 0xffe5, false)
	assert.Equal(t, [][2]int32{{58, 1}, {58, 0}}, f.codes, "a real press and release pass")
}

// A key pressed by scancode and released by keysym (the disconnect cleanup)
// is released by its key code.
func TestPortalKeysymReleaseFreesScancodePress(t *testing.T) {
	f := &fakePortal{}
	p := newPortalInjector(f)

	p.InjectKeyScancode(0x2a, 0xffe1, true) // Shift_L
	p.InjectKey(0xffe1, false)
	assert.Equal(t, [][2]int32{{42, 1}, {42, 0}}, f.codes)
	assert.Empty(t, f.syms)
}

// A keysym that needs Shift goes out as its key code wrapped in a Shift press
// and release, never as a keysym: KWin leaves Shift held after such a keysym.
func TestPortalKeysymNeedingShiftWrapsShift(t *testing.T) {
	f := &fakePortal{}
	p := newPortalInjector(f)

	p.InjectKey('B', true)
	p.InjectKey('B', false)
	p.InjectKey('>', true)
	p.InjectKey('>', false)
	assert.Equal(t, [][2]int32{
		{42, 1}, {48, 1}, {48, 0}, {42, 0},
		{42, 1}, {52, 1}, {52, 0}, {42, 0},
	}, f.codes)
	assert.Empty(t, f.syms)
}

// With Shift already held by the client, an uppercase keysym adds no second
// Shift and leaves the client's Shift held.
func TestPortalKeysymKeepsClientShift(t *testing.T) {
	f := &fakePortal{}
	p := newPortalInjector(f)

	p.InjectKey(0xffe1, true) // Shift_L
	p.InjectKey('B', true)
	p.InjectKey('B', false)
	assert.Equal(t, [][2]int32{{42, 1}, {48, 1}, {48, 0}}, f.codes)
}

// Auto-repeat sends further presses of the held keysym. The Shift added for
// the first press must still be released with the key, or every later key
// arrives shifted.
func TestPortalKeysymAutoRepeatReleasesAddedShift(t *testing.T) {
	f := &fakePortal{}
	p := newPortalInjector(f)

	p.InjectKey('A', true)
	p.InjectKey('A', true)
	p.InjectKey('A', false)
	p.InjectKey('b', true)
	p.InjectKey('b', false)
	assert.Equal(t, [][2]int32{
		{42, 1}, {30, 1}, {30, 1}, {30, 0}, {42, 0},
		{48, 1}, {48, 0},
	}, f.codes)
}

// A key pressed as 'A' can be released as 'a' when the client's view of Shift
// changed in between. The release still ends the press and its added Shift.
func TestPortalKeysymReleasedUnderOtherCaseEndsThePress(t *testing.T) {
	f := &fakePortal{}
	p := newPortalInjector(f)

	p.InjectKey('A', true)
	p.InjectKey('a', false)
	assert.Equal(t, [][2]int32{{42, 1}, {30, 1}, {30, 0}, {42, 0}}, f.codes)
}

// The client presses its own Shift while a keysym holds an added Shift. The
// keysym release must leave the client's Shift down until the client lifts it.
func TestPortalAddedShiftKeepsShiftThatClientPressedLater(t *testing.T) {
	f := &fakePortal{}
	p := newPortalInjector(f)

	p.InjectKey('A', true)
	p.InjectKeyScancode(0x2a, 0xffe1, true) // Shift_L
	p.InjectKey('A', false)
	p.InjectKeyScancode(0x2a, 0xffe1, false)
	assert.Equal(t, [][2]int32{{42, 1}, {30, 1}, {42, 1}, {30, 0}, {42, 0}}, f.codes)
}

// The client presses Right Shift while a keysym holds the Left Shift this
// injector added. Right Shift is a different key, so the added Left Shift is
// still released with the keysym.
func TestPortalAddedShiftReleasedWhenClientHoldsRightShift(t *testing.T) {
	f := &fakePortal{}
	p := newPortalInjector(f)

	p.InjectKey('A', true)
	p.InjectKeyScancode(0x36, 0xffe2, true) // Shift_R
	p.InjectKey('A', false)
	p.InjectKeyScancode(0x36, 0xffe2, false)
	assert.Equal(t, [][2]int32{{42, 1}, {30, 1}, {54, 1}, {30, 0}, {42, 0}, {54, 0}}, f.codes)
}

// A key pressed by keysym and released by scancode ends the keysym press,
// including the Shift added for it.
func TestPortalScancodeReleaseEndsKeysymPress(t *testing.T) {
	f := &fakePortal{}
	p := newPortalInjector(f)

	p.InjectKey('A', true)
	p.InjectKeyScancode(0x1e, 'a', false)
	p.InjectKey('b', true)
	p.InjectKey('b', false)
	assert.Equal(t, [][2]int32{
		{42, 1}, {30, 1}, {30, 0}, {42, 0},
		{48, 1}, {48, 0},
	}, f.codes)
}

// Pasted text keeps its tabs, and a CRLF line end types a single Return.
func TestPortalTypeTextTabAndLineEnds(t *testing.T) {
	f := &fakePortal{}
	p := newPortalInjector(f)

	p.TypeText("a\tb\r\n")
	assert.Equal(t, [][2]int32{
		{30, 1}, {30, 0},
		{15, 1}, {15, 0},
		{48, 1}, {48, 0},
		{28, 1}, {28, 0},
	}, f.codes)
	assert.Empty(t, f.syms, "no character may fall back to a raw keysym")
}

// Ctrl+V asks for a paste with Ctrl already down on the host. The typed text
// must not arrive as Ctrl shortcuts, and Ctrl must be held again afterwards so
// the client's own release still lands.
func TestPortalTypeTextReleasesHeldModifiers(t *testing.T) {
	f := &fakePortal{}
	p := newPortalInjector(f)

	p.InjectKeyScancode(0x1d, 0xffe3, true) // Control_L down
	p.TypeText("a")
	p.InjectKeyScancode(0x1d, 0xffe3, false)

	assert.Equal(t, [][2]int32{
		{29, 1},
		{29, 0}, {30, 1}, {30, 0}, {29, 1},
		{29, 0},
	}, f.codes, "Ctrl is lifted around the typed text and restored")
}

func TestPortalDialogRequired(t *testing.T) {
	for _, tc := range []struct {
		val  string
		want bool
	}{
		{"", false},
		{"true", true},
		{"1", true},
		{"false", false},
		{"bogus", true},
	} {
		t.Setenv(EnvVNCRequirePortalDialog, tc.val)
		assert.Equal(t, tc.want, portalDialogRequired(), "value %q", tc.val)
	}
}

// GNOME lets the user share the screen without allowing remote interaction.
// The session must then be served view-only rather than dropping input.
func TestPortalInputAllowedFollowsGrantedDevices(t *testing.T) {
	both := portal.DeviceKeyboard | portal.DevicePointer
	for _, tc := range []struct {
		devices uint32
		want    bool
	}{
		{0, false},
		{portal.DeviceKeyboard, false},
		{portal.DevicePointer, false},
		{both, true},
	} {
		p := newPortalInjector(&fakePortal{devices: tc.devices})
		assert.Equal(t, tc.want, p.InputAllowed(), "devices %#x", tc.devices)
		assert.Equal(t, tc.want, injectorAcceptsInput(p, log.WithField("test", t.Name())), "devices %#x", tc.devices)
	}
}

// Pasting while a keysym holds the Shift this injector added must type the
// pasted text unshifted, then put that Shift back for the held key.
func TestPortalTypeTextSuspendsAddedShift(t *testing.T) {
	f := &fakePortal{}
	p := newPortalInjector(f)

	p.InjectKey('A', true)
	f.codes = nil
	p.TypeText("b")
	assert.Equal(t, [][2]int32{{42, 0}, {48, 1}, {48, 0}, {42, 1}}, f.codes,
		"Shift is lifted around the pasted text and restored after it")

	f.codes = nil
	p.InjectKey('A', false)
	assert.Equal(t, [][2]int32{{30, 0}, {42, 0}}, f.codes, "the held key still ends with its Shift")
}

// Pasting a character the viewer is holding must not take over that key's
// record: the held key keeps its Shift, and its own release still lifts both.
func TestPortalTypeTextLeavesAHeldKeyAlone(t *testing.T) {
	f := &fakePortal{}
	p := newPortalInjector(f)

	p.InjectKey('A', true)
	f.codes = nil
	p.TypeText("A")
	assert.Equal(t, [][2]int32{
		{42, 0},
		{42, 1}, {30, 1}, {30, 0}, {42, 0},
		{42, 1},
	}, f.codes, "the pasted 'A' is shifted on its own and the held Shift is restored")

	f.codes = nil
	p.InjectKey('A', false)
	assert.Equal(t, [][2]int32{{30, 0}, {42, 0}}, f.codes, "the held key still ends with its Shift")

	f.codes = nil
	p.ReleaseAllInput()
	assert.Empty(t, f.codes, "nothing is left held after the viewer released its key")
}

// A viewer that disconnects while holding a key that needed Shift leaves
// neither the key nor the added Shift down.
func TestPortalReleaseAllInputLiftsAddedShift(t *testing.T) {
	f := &fakePortal{}
	p := newPortalInjector(f)

	p.InjectKey('A', true)
	p.InjectKeyScancode(0x1d, 0xffe3, true) // Control_L
	f.codes = nil
	p.ReleaseAllInput()
	assert.ElementsMatch(t, [][2]int32{{30, 0}, {29, 0}, {42, 0}}, f.codes)

	f.codes = nil
	p.InjectKey('b', true)
	p.InjectKey('b', false)
	assert.Equal(t, [][2]int32{{48, 1}, {48, 0}}, f.codes, "later typing is not shifted")
}

// Two viewers on one agent each own what they press: one releasing Ctrl it
// never pressed does not lift the other's Ctrl.
func TestPortalSessionsOwnTheirInput(t *testing.T) {
	f := &fakePortal{}
	shared := newPortalInjector(f)
	a := shared.ForSession()
	b := shared.ForSession()

	a.InjectKeyScancode(0x1d, 0xffe3, true)
	b.InjectKeyScancode(0x1d, 0xffe3, false)
	assert.Equal(t, [][2]int32{{29, 1}}, f.codes, "b's release of a key it never pressed is dropped")
}

// A printable character goes to the compositor as a keysym, which finds the key
// in the host's layout, so the character is right whatever layout the viewer
// has. The viewer's Shift is lifted around it and put back after.
func TestPortalLayoutCharGoesAsKeysymWithoutViewerShift(t *testing.T) {
	f := &fakePortal{layoutKeysyms: true}
	p := &PortalInjector{session: f, layoutKeysyms: true}

	p.InjectKey(0xffe1, true) // Shift_L, as noVNC sends it for '@'
	p.InjectKey('@', true)
	p.InjectKey('@', false)
	p.InjectKey(0xffe1, false)

	assert.Equal(t, [][2]int32{{'@', 1}, {'@', 0}}, f.syms, "the character is sent as a keysym")
	assert.Equal(t, [][2]int32{
		{keyLeftShift, 1}, // the viewer's Shift
		{keyLeftShift, 0}, // lifted for the character
		{keyLeftShift, 1}, // the viewer still holds it, so it is pressed again
		{keyLeftShift, 0}, // the viewer's release
	}, f.codes, "Shift is lifted around the character and restored while the viewer holds it")
}

// The viewer releases Shift before the character: nothing is pressed again.
func TestPortalLayoutCharDoesNotRestoreAReleasedShift(t *testing.T) {
	f := &fakePortal{layoutKeysyms: true}
	p := &PortalInjector{session: f, layoutKeysyms: true}

	p.InjectKey(0xffe1, true)
	p.InjectKey('K', true)
	p.InjectKey(0xffe1, false)
	p.InjectKey('K', false)

	pressed := 0
	for _, c := range f.codes {
		if c[0] == keyLeftShift && c[1] == 1 {
			pressed++
		}
	}
	assert.Equal(t, 1, pressed, "Shift is pressed only by the viewer")
	assert.Equal(t, [][2]int32{{'K', 1}, {'K', 0}}, f.syms)
}

// A held key repeats in the compositor, so a repeated press is not sent again.
func TestPortalLayoutCharRepeatIsNotResent(t *testing.T) {
	f := &fakePortal{layoutKeysyms: true}
	p := &PortalInjector{session: f, layoutKeysyms: true}

	p.InjectKey('x', true)
	p.InjectKey('x', true)
	p.InjectKey('x', true)
	p.InjectKey('x', false)

	assert.Equal(t, [][2]int32{{'x', 1}, {'x', 0}}, f.syms)
}

// Pressing the other case of a held letter ends the held one first, so a
// release that never comes cannot leave a key down.
func TestPortalLayoutCharOtherCaseEndsTheHeldLetter(t *testing.T) {
	f := &fakePortal{layoutKeysyms: true}
	p := &PortalInjector{session: f, layoutKeysyms: true}

	p.InjectKey('K', true)
	p.InjectKey('k', true)
	p.InjectKey('k', false)

	assert.Equal(t, [][2]int32{{'K', 1}, {'K', 0}, {'k', 1}, {'k', 0}}, f.syms)
}

// A release under the other case ends the press, as when 'A' is pressed under
// Shift and 'a' is released once Shift is up.
func TestPortalLayoutCharReleasedUnderOtherCase(t *testing.T) {
	f := &fakePortal{layoutKeysyms: true}
	p := &PortalInjector{session: f, layoutKeysyms: true}

	p.InjectKey('A', true)
	p.InjectKey('a', false)

	assert.Equal(t, [][2]int32{{'A', 1}, {'A', 0}}, f.syms)
}

func TestPortalLayoutCharsAreReleasedWithTheViewer(t *testing.T) {
	f := &fakePortal{layoutKeysyms: true}
	p := &PortalInjector{session: f, layoutKeysyms: true}

	p.InjectKey('q', true)
	p.ReleaseAllInput()

	assert.Equal(t, [][2]int32{{'q', 1}, {'q', 0}}, f.syms)
}

func TestPortalTypeTextUsesTheLayout(t *testing.T) {
	f := &fakePortal{layoutKeysyms: true}
	p := &PortalInjector{session: f, layoutKeysyms: true}

	p.TypeText("a@")

	assert.Equal(t, [][2]int32{{'a', 1}, {'a', 0}, {'@', 1}, {'@', 0}}, f.syms)
}

// Without Shift held, a Shift the compositor added for the character is
// released after it.
func TestPortalLayoutCharReleasesAnyShiftTheCompositorAdded(t *testing.T) {
	f := &fakePortal{layoutKeysyms: true}
	p := &PortalInjector{session: f, layoutKeysyms: true}

	p.InjectKey('A', true)
	p.InjectKey('A', false)

	assert.Equal(t, [][2]int32{{keyLeftShift, 0}, {keyRightShift, 0}}, f.codes)
}

// A compositor that refuses character keysyms is asked once, then characters
// go out by key position.
func TestPortalFallsBackToKeyPositionsWhenKeysymsAreRefused(t *testing.T) {
	f := &fakePortal{}
	p := &PortalInjector{session: f, layoutKeysyms: true}

	p.InjectKey('a', true)
	p.InjectKey('a', false)
	p.InjectKey('b', true)
	p.InjectKey('b', false)

	assert.Equal(t, [][2]int32{{30, 1}, {30, 0}, {48, 1}, {48, 0}}, f.codes)
	assert.True(t, p.noLayoutKeysyms)
}

// Where the compositor does not add modifiers, characters go by key position.
func TestPortalCharactersGoByPositionOnOtherDesktops(t *testing.T) {
	f := &fakePortal{layoutKeysyms: true}
	p := &PortalInjector{session: f}

	p.InjectKey('a', true)
	p.InjectKey('a', false)

	assert.Equal(t, [][2]int32{{30, 1}, {30, 0}}, f.codes)
	assert.Empty(t, f.syms)
}
