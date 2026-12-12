//go:build linux && !android

package server

import (
	"testing"

	"github.com/stretchr/testify/assert"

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

func TestPortalFramesOfReplacedStreamAreDropped(t *testing.T) {
	c := &PortalCapturer{ready: make(chan struct{})}
	oldTok, newTok := &streamToken{}, &streamToken{}
	oldHandler, newHandler := c.frameHandler(oldTok), c.frameHandler(newTok)
	c.active = newTok

	// A late frame from the stream being replaced must not overwrite the
	// picture or the size of the selected one.
	oldHandler(pipewire.Frame{Width: 2, Height: 1, Stride: 8, Format: pipewire.FormatRGBx, Data: make([]byte, 8)})
	assert.Equal(t, 0, c.Width(), "frame of the replaced stream ignored")

	newHandler(pipewire.Frame{Width: 1, Height: 1, Stride: 4, Format: pipewire.FormatRGBx, Data: []byte{1, 2, 3, 0}})
	assert.Equal(t, 1, c.Width(), "frame of the selected stream applied")
}
