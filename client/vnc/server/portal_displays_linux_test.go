//go:build linux && !android

package server

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/vnc/pipewire"
	"github.com/netbirdio/netbird/client/vnc/portal"
)

func TestPortalDisplaysNumbersStreams(t *testing.T) {
	got := portalDisplays([]portal.Stream{
		{NodeID: 57, Width: 1280, Height: 800},
		{NodeID: 58, X: 1280, Y: -100, Width: 1920, Height: 1080},
	})
	want := []Display{
		{ID: 57, Name: "Monitor 1", Width: 1280, Height: 800},
		{ID: 58, Name: "Monitor 2", X: 1280, Y: -100, Width: 1920, Height: 1080},
	}
	assert.Equal(t, want, got, "one display per stream, keyed by node")
	assert.True(t, portalHasStream([]portal.Stream{{NodeID: 3}}, 3), "known node")
	assert.False(t, portalHasStream([]portal.Stream{{NodeID: 3}}, 4), "unknown node")
}

// Each monitor keeps its own picture: a view of the second monitor reads
// its stream while the capturer's own methods keep reading the first.
func TestPortalViewsReadTheirOwnStream(t *testing.T) {
	c, first := newTestPortalCapturer()
	second := newPortalStream(2)
	second.views = 1
	c.streams[2] = second
	firstView := &portalView{c: c, ps: first}
	secondView := &portalView{c: c, ps: second}

	first.onFrame(pipewire.Frame{Width: 1, Height: 1, Stride: 4, Format: pipewire.FormatRGBx, Data: []byte{1, 2, 3, 0}})
	second.onFrame(pipewire.Frame{Width: 2, Height: 1, Stride: 8, Format: pipewire.FormatRGBx, Data: make([]byte, 8)})

	assert.Equal(t, 1, c.Width(), "the capturer reads the first monitor")
	assert.Equal(t, 1, firstView.Width(), "first view reads the first monitor")
	assert.Equal(t, 2, secondView.Width(), "second view reads its own monitor")
	assert.Equal(t, DisplayID(2), secondView.DisplayID(), "view reports its node")
}

// The stream of a monitor other than the first closes with its last view;
// the first monitor's stream stays for the capturer itself.
func TestPortalReleaseClosesOnlyUnviewedExtraStreams(t *testing.T) {
	c, first := newTestPortalCapturer()
	first.views = 1
	second := newPortalStream(2)
	second.views = 2
	c.streams[2] = second

	a, b := &portalView{c: c, ps: second}, &portalView{c: c, ps: second}
	a.Release()
	a.Release()
	assert.Contains(t, c.streams, uint32(2), "a second view keeps the stream, a repeated release counts once")
	b.Release()
	assert.NotContains(t, c.streams, uint32(2), "the last view closes the extra stream")

	(&portalView{c: c, ps: first}).Release()
	assert.Contains(t, c.streams, uint32(1), "the first monitor's stream stays open")
}

func TestPortalPointerOnDisplayUsesItsNodeAndSize(t *testing.T) {
	f := &fakePortal{stream: portal.Stream{NodeID: 57, Width: 1280, Height: 800}}
	p := &PortalInjector{session: f}
	p.InjectPointerOnDisplay(0, 480, 270, 960, 540, Display{ID: 58, Width: 1920, Height: 1080})
	require.Len(t, f.motions, 1)
	assert.Equal(t, [2]float64{960, 540}, f.motions[0], "scaled to the display's logical size")
	assert.Equal(t, []uint32{58}, f.nodes, "motion names the display's node")
}
