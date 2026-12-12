// Package pipewire reads a screen-capture video stream from a PipeWire node.
//
// The portal hands out a PipeWire socket and a node id; Open connects to that
// socket through libpipewire and calls a handler for every frame. libpipewire
// is loaded at run time, so the package needs no cgo. It is available only in
// builds that carry the pipewire tag (see Available); elsewhere Open returns
// ErrUnavailable.
package pipewire

import "errors"

// ErrUnavailable is returned by Open when this build cannot load libpipewire,
// or the library is missing on this host.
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

// Frame is one captured picture. Data aliases memory owned by PipeWire and is
// valid only until the handler returns: copy what has to outlive the call.
type Frame struct {
	Width  int
	Height int
	// Stride is the length of one row in bytes, which can exceed Width*4.
	Stride int
	Format PixelFormat
	Data   []byte
}
