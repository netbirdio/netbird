//go:build !js && !ios && !android

package server

import (
	"image"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMonitorDisplays(t *testing.T) {
	mons := []monitorInfo{
		{id: 2, name: "Built-in display", rect: image.Rect(0, 0, 1512, 982), primary: true},
		{id: 7, rect: image.Rect(-1920, -100, 0, 980)},
		// Dropped: empty, reserved ID, duplicate ID.
		{id: 9, rect: image.Rect(10, 10, 10, 20)},
		{id: DisplayAll, rect: image.Rect(0, 0, 100, 100)},
		{id: 7, rect: image.Rect(0, 0, 100, 100)},
	}
	got := monitorDisplays(mons)
	require.Len(t, got, 2, "invalid monitors are dropped")
	assert.Equal(t, Display{ID: 2, Name: "Built-in display", Width: 1512, Height: 982, Primary: true}, got[0])
	assert.Equal(t, Display{ID: 7, Name: "Display 2", X: -1920, Y: -100, Width: 1920, Height: 1080}, got[1],
		"unnamed monitor is labelled by position, negative origin kept")
}

func TestWindowsMonitorID(t *testing.T) {
	tests := []struct {
		device   string
		index    int
		wantID   DisplayID
		wantName string
	}{
		{`\\.\DISPLAY1`, 0, 1, "Display 1"},
		{`\\.\DISPLAY12`, 3, 12, "Display 12"},
		{`\\.\DISPLAY0`, 2, windowsFallbackIDBase + 2, "DISPLAY0"},
		{`\\.\DISPLAYX`, 1, windowsFallbackIDBase + 1, "DISPLAYX"},
		{`\\.\RDPDD`, 4, windowsFallbackIDBase + 4, "RDPDD"},
	}
	for _, tc := range tests {
		t.Run(tc.device, func(t *testing.T) {
			id, name := windowsMonitorID(tc.device, tc.index)
			assert.Equal(t, tc.wantID, id, "id")
			assert.Equal(t, tc.wantName, name, "name")
		})
	}
}

func TestPickDisplay(t *testing.T) {
	left := Display{ID: 1, Width: 1920, Height: 1080}
	main := Display{ID: 2, X: 1920, Width: 2560, Height: 1440, Primary: true}
	displays := []Display{left, main}

	d, ok := pickDisplay(displays, 1)
	assert.True(t, ok, "requested display exists")
	assert.Equal(t, left, d, "requested display")

	d, ok = pickDisplay(displays, DisplayAll)
	assert.False(t, ok, "nothing selected")
	assert.Equal(t, main, d, "defaults to primary")

	d, ok = pickDisplay(displays, 99)
	assert.False(t, ok, "selected display is gone")
	assert.Equal(t, main, d, "gone display falls back to primary")

	d, _ = pickDisplay([]Display{left}, 99)
	assert.Equal(t, left, d, "no primary falls back to first")

	d, ok = pickDisplay(nil, 1)
	assert.False(t, ok, "empty list")
	assert.Equal(t, Display{}, d, "empty list yields zero display")
}

func TestMapDesktopToFrame(t *testing.T) {
	right := Display{X: 1920, Y: -200, Width: 1280, Height: 1024}
	tests := []struct {
		name         string
		x, y, fw, fh int
		d            Display
		wantX, wantY int
	}{
		{"origin of display", 1920, -200, 1280, 1024, right, 0, 0},
		{"inside display", 2000, 100, 1280, 1024, right, 80, 300},
		{"left of display", 100, 0, 1280, 1024, right, -1820, 200},
		{"retina frame twice the points", 1924, -190, 2560, 2048, right, 8, 20},
		{"unknown size only offsets", 1930, -190, 0, 0, Display{X: 1920, Y: -200}, 10, 10},
		// A frame smaller than the display: one point left of and above the
		// display must stay outside the frame instead of rounding to 0.
		{"just outside a downscaled frame", 1919, -201, 640, 512, right, -1, -1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			x, y := mapDesktopToFrame(tc.x, tc.y, tc.fw, tc.fh, tc.d)
			assert.Equal(t, tc.wantX, x, "x")
			assert.Equal(t, tc.wantY, y, "y")
		})
	}
}

func TestMapPointerRoundTrip(t *testing.T) {
	// A framebuffer position mapped onto the desktop and back lands where it
	// started when the framebuffer has the display's size.
	d := Display{X: -1920, Y: 0, Width: 1920, Height: 1080}
	for _, p := range [][2]int{{0, 0}, {1919, 1079}, {960, 540}} {
		dx, dy := mapPointerToDisplay(p[0], p[1], d.Width, d.Height, d)
		fx, fy := mapDesktopToFrame(dx, dy, d.Width, d.Height, d)
		assert.Equal(t, p, [2]int{fx, fy}, "round trip of %v", p)
	}
}

func TestMapPointerToDisplayF(t *testing.T) {
	// Retina: 2880x1800 framebuffer on a 1440x900 point display left of main.
	d := Display{X: -1440, Y: 0, Width: 1440, Height: 900}
	x, y := mapPointerToDisplayF(1, 3, 2880, 1800, d)
	assert.InDelta(t, -1439.5, x, 1e-9, "x keeps the half point")
	assert.InDelta(t, 1.5, y, 1e-9, "y keeps the half point")
}

func TestNormalizeAbsoluteRoundTrips(t *testing.T) {
	// Windows turns a normalized value n back into origin + n*size/65536,
	// rounded down. Every pixel must survive the round trip.
	for _, span := range []struct{ origin, size int }{
		{0, 1920}, {-1920, 3840}, {0, 1366}, {-2560, 7040}, {-16384, 32767},
	} {
		for v := span.origin; v < span.origin+span.size; v++ {
			n := normalizeAbsolute(v, span.origin, span.size)
			back := span.origin + int(n)*span.size/65536
			if back != v {
				t.Fatalf("origin %d size %d: pixel %d normalized to %d maps back to %d",
					span.origin, span.size, v, n, back)
			}
		}
	}
}

func TestNormalizeAbsoluteClamps(t *testing.T) {
	assert.Equal(t, int32(0), normalizeAbsolute(-5000, -1920, 3840), "left of the span")
	assert.Equal(t, int32(65535), normalizeAbsolute(5000, -1920, 3840), "right of the span")
	assert.Equal(t, int32(0), normalizeAbsolute(10, 0, 0), "empty span")
}
