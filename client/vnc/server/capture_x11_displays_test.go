//go:build (linux && !android) || freebsd

package server

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestX11DisplaysListsMonitorsAfterAll(t *testing.T) {
	monitors := []x11Monitor{
		{name: 101, label: "DP-1", x: 0, y: 0, w: 1920, h: 1080, primary: true},
		{name: 102, label: "", x: 1920, y: 0, w: 1280, h: 1024},
	}
	got := x11Displays(monitors, 3200, 1080)
	want := []Display{
		{ID: DisplayAll, Name: allDisplaysName, Width: 3200, Height: 1080},
		{ID: 101, Name: "DP-1", Width: 1920, Height: 1080, Primary: true},
		{ID: 102, Name: "Monitor 2", X: 1920, Width: 1280, Height: 1024},
	}
	assert.Equal(t, want, got, "display list")
}

func TestX11DisplaysDropsMonitorsOutsideRoot(t *testing.T) {
	monitors := []x11Monitor{
		{name: 101, label: "A", w: 1920, h: 1080},
		{name: 102, label: "B", x: 1920, w: 1920, h: 1080},
		// Extends past the root: cropping there would make GetImage fail.
		{name: 103, label: "C", x: 3000, w: 1920, h: 1080},
		// Atom None cannot be echoed back as a distinct ID.
		{name: 0, label: "D", w: 10, h: 10},
	}
	got := x11Displays(monitors, 3840, 1080)
	ids := make([]DisplayID, 0, len(got))
	for _, d := range got {
		ids = append(ids, d.ID)
	}
	assert.Equal(t, []DisplayID{DisplayAll, 101, 102}, ids, "only monitors inside the root")
}

func TestX11DisplaysSingleMonitorIsNotAChoice(t *testing.T) {
	got := x11Displays([]x11Monitor{{name: 101, label: "A", w: 1920, h: 1080}}, 1920, 1080)
	assert.Len(t, got, 1, "one monitor only yields the whole-root entry")
	assert.Equal(t, DisplayAll, got[0].ID, "whole-root entry")
	assert.Len(t, x11Displays(nil, 1920, 1080), 1, "no RandR yields the whole-root entry")
}

func TestMapPointerToDisplay(t *testing.T) {
	right := Display{X: 1920, Y: 0, Width: 1280, Height: 1024}
	tests := []struct {
		name           string
		px, py, sw, sh int
		d              Display
		wantX, wantY   int
	}{
		{"whole root 1:1", 100, 50, 3200, 1080, Display{Width: 3200, Height: 1080}, 100, 50},
		{"origin of right monitor", 0, 0, 1280, 1024, right, 1920, 0},
		{"far corner of right monitor", 1279, 1023, 1280, 1024, right, 3199, 1023},
		{"client framebuffer scaled", 640, 512, 640, 512, right, 3200, 1024},
		{"negative origin", 10, 10, 100, 100, Display{X: -100, Y: -50, Width: 100, Height: 100}, -90, -40},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			x, y := mapPointerToDisplay(tc.px, tc.py, tc.sw, tc.sh, tc.d)
			assert.Equal(t, tc.wantX, x, "x")
			assert.Equal(t, tc.wantY, y, "y")
		})
	}
}
