//go:build linux && !android

package server

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/netbirdio/netbird/client/vnc/pipewire"
	"github.com/netbirdio/netbird/client/vnc/portal"
)

type fakePortal struct {
	stream  portal.Stream
	motions [][2]float64
	buttons [][2]int32
	scrolls []int32
	codes   [][2]int32
	syms    [][2]int32
}

func (f *fakePortal) Stream() portal.Stream { return f.stream }
func (f *fakePortal) PointerMotionAbsolute(x, y float64) error {
	f.motions = append(f.motions, [2]float64{x, y})
	return nil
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
	f.syms = append(f.syms, [2]int32{s, btoi(down)})
	return nil
}
func (f *fakePortal) SetClipboard(string) error { return nil }
func (f *fakePortal) Clipboard() string         { return "" }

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

	p.InjectKeyScancode(0xfffff, 'x', true)
	assert.Equal(t, [][2]int32{{int32('x'), 1}}, f.syms, "unknown scancode falls back to the keysym")
}

func TestPortalTypeText(t *testing.T) {
	f := &fakePortal{}
	p := &PortalInjector{session: f}
	p.TypeText("a\nü€")

	assert.Equal(t, [][2]int32{
		{'a', 1}, {'a', 0},
		{0xff0d, 1}, {0xff0d, 0},
		{0xfc, 1}, {0xfc, 0},
		{0x01000000 | 0x20ac, 1}, {0x01000000 | 0x20ac, 0},
	}, f.syms, "Latin-1 keeps its keysym, newline is Return, the rest use the Unicode keysym range")
}

func TestPortalInjectPointerIgnoresEmptyServerSize(t *testing.T) {
	f := &fakePortal{}
	(&PortalInjector{session: f}).InjectPointer(1, 1, 1, 0, 0)
	assert.Empty(t, f.motions)
}
