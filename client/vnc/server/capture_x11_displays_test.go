//go:build (linux && !android) || freebsd

package server

import (
	"image"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

func TestDefaultX11Display(t *testing.T) {
	tests := []struct {
		name     string
		monitors []x11Monitor
		want     DisplayID
	}{
		{
			name: "primary monitor wins over the first",
			monitors: []x11Monitor{
				{name: 101, label: "DP-1", x: 0, w: 1920, h: 1080},
				{name: 102, label: "HDMI-1", x: 1920, w: 1920, h: 1080, primary: true},
			},
			want: 102,
		},
		{
			name: "first monitor without a primary",
			monitors: []x11Monitor{
				{name: 101, label: "left", x: 0, w: 640, h: 800},
				{name: 102, label: "right", x: 640, w: 640, h: 800},
			},
			want: 101,
		},
		{
			name:     "single monitor shows the whole root",
			monitors: []x11Monitor{{name: 101, label: "DP-1", w: 3840, h: 1080}},
			want:     DisplayAll,
		},
		{
			name: "no monitors shows the whole root",
			want: DisplayAll,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := defaultX11Display(x11Displays(tt.monitors, 3840, 1080))
			assert.Equal(t, tt.want, got, "default display")
		})
	}
}

// A root wider than the framebuffer limit cannot be shown whole: the list
// offers only the monitors, and a new viewer starts on the primary one.
func TestX11DisplaysOmitsAllOverFramebufferLimit(t *testing.T) {
	monitors := []x11Monitor{
		{name: 101, label: "DP-1", w: 3840, h: 2160},
		{name: 102, label: "DP-2", x: 3840, w: 3840, h: 2160, primary: true},
		{name: 103, label: "DP-3", x: 7680, w: 3840, h: 2160},
	}
	got := x11Displays(monitors, 11520, 2160)
	ids := make([]DisplayID, 0, len(got))
	for _, d := range got {
		ids = append(ids, d.ID)
	}
	assert.Equal(t, []DisplayID{101, 102, 103}, ids, "no whole-root entry")
	assert.Equal(t, DisplayID(102), defaultX11Display(got), "primary monitor is the default")
}

// A destination of the wrong size is refused before any X request, with an
// error the caller can tell apart from a failed capture.
func TestX11CaptureRegionIntoSizeMismatch(t *testing.T) {
	c := &X11Capturer{rootW: 3840, rootH: 1080}
	dst := image.NewRGBA(image.Rect(0, 0, 1920, 1080))
	err := c.CaptureRegionInto(dst, Display{X: 1920, Width: 1280, Height: 1024})
	assert.ErrorIs(t, err, errDstSizeMismatch, "size mismatch is reported as such")
}

// A root over the framebuffer limit with one usable monitor offers that
// monitor alone, so a session can start on it.
func TestX11DisplaysSingleMonitorOverLimitRoot(t *testing.T) {
	got := x11Displays([]x11Monitor{{name: 101, label: "A", w: 1920, h: 1080}}, 10000, 1080)
	require.Len(t, got, 1, "one entry")
	assert.Equal(t, DisplayID(101), got[0].ID, "the monitor, not the oversized root")
	assert.Equal(t, DisplayID(101), defaultX11Display(got), "a session starts on the monitor")
}

// A view handed a destination of the old size gets an error, and the poller
// keeps the capturer the other views share.
func TestX11ViewSizeMismatchKeepsSharedCapturer(t *testing.T) {
	d := Display{ID: 102, X: 1920, Width: 1280, Height: 1024}
	capt := &X11Capturer{rootW: 3200, rootH: 1080}
	p := &X11Poller{capturer: capt, layout: []Display{d}}
	v := &x11View{p: p, id: d.ID, last: d}

	err := v.CaptureInto(image.NewRGBA(image.Rect(0, 0, 1920, 1080)))
	assert.ErrorIs(t, err, errDstSizeMismatch, "the mismatch is reported")
	assert.Same(t, capt, p.capturer, "the shared capturer stays open")
	assert.True(t, p.initBackoffUntil.IsZero(), "no reopen backoff")
}

// XTest moves the pointer in signed 16-bit root coordinates, so a monitor that
// reaches past 32767 could be shown but not pointed at. It is left out.
func TestX11DisplaysDropsMonitorsPastPointerRange(t *testing.T) {
	monitors := []x11Monitor{
		{name: 101, label: "A", x: 0, w: 7680, h: 4320},
		{name: 102, label: "B", x: 7680, w: 7680, h: 4320},
		{name: 103, label: "E", x: 30720, w: 7680, h: 4320},
	}
	got := x11Displays(monitors, 38400, 4320)

	var ids []DisplayID
	for _, d := range got {
		ids = append(ids, d.ID)
	}
	assert.Equal(t, []DisplayID{101, 102}, ids, "only monitors the pointer can reach are offered")
}

// A monitor over the framebuffer limit cannot be opened, so it is never the
// default nor offered.
func TestX11DisplaysDropsMonitorsOverTheFramebufferLimit(t *testing.T) {
	monitors := []x11Monitor{
		{name: 201, label: "Huge", primary: true, w: maxFramebufferDim + 1, h: 1080},
		{name: 202, label: "A", x: maxFramebufferDim + 1, w: 1920, h: 1080},
		{name: 203, label: "B", x: maxFramebufferDim + 1 + 1920, w: 1920, h: 1080},
	}
	got := x11Displays(monitors, maxFramebufferDim+1+3840, 1080)

	var ids []DisplayID
	for _, d := range got {
		ids = append(ids, d.ID)
	}
	assert.Equal(t, []DisplayID{202, 203}, ids)
}

func TestAtomNameToUTF8(t *testing.T) {
	assert.Equal(t, "DP-1", atomNameToUTF8("DP-1"))
	assert.Equal(t, "Écran", atomNameToUTF8("\xc9cran"), "a Latin-1 name is converted")
	assert.Equal(t, "Écran", atomNameToUTF8("Écran"), "a UTF-8 name is kept")
}

// A crop that reaches past the shrunken root is rejected for the view alone.
func TestCheckRegionRejectsACropOutsideTheRoot(t *testing.T) {
	p := &X11Poller{capturer: &X11Capturer{rootW: 1920, rootH: 1080}}
	assert.NoError(t, p.checkRegionLocked(Display{Width: 1920, Height: 1080}))
	assert.NoError(t, p.checkRegionLocked(Display{X: 960, Width: 960, Height: 1080}))
	assert.Error(t, p.checkRegionLocked(Display{X: 1920, Width: 1920, Height: 1080}))
}
