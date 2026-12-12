// Package pipewire reads a screen-capture video stream from a PipeWire node.
//
// The portal hands out a PipeWire socket and a node id; Open speaks the
// PipeWire native protocol over that socket, in pure Go, and calls a handler
// for every frame. No PipeWire library and no cgo are needed. Platforms
// without PipeWire (see Available) get ErrUnavailable from Open.
package pipewire

import "errors"

// ErrUnavailable is returned by Open on platforms that have no PipeWire.
var ErrUnavailable = errors.New("pipewire is not available")

// PixelFormat is the layout of one pixel in a Frame.
type PixelFormat uint32

// Pixel formats a Stream negotiates. The X variants carry no alpha.
const (
	FormatUnknown PixelFormat = iota
	FormatRGBx
	FormatBGRx
	FormatRGBA
	FormatBGRA
)

// Frame is one captured picture. Data aliases memory shared with the PipeWire daemon and is
// valid only until the handler returns: copy what has to outlive the call.
type Frame struct {
	Width  int
	Height int
	// Stride is the length of one row in bytes, which can exceed Width*4.
	Stride int
	Format PixelFormat
	Data   []byte
}
