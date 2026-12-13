//go:build linux && !android

// Package portal drives an xdg-desktop-portal RemoteDesktop session: screen
// capture through a PipeWire stream, keyboard and pointer injection, and the
// clipboard. It talks to the portal over the caller's session bus, so it must
// run as the user whose desktop it controls.
package portal

import (
	"errors"
	"fmt"

	"github.com/godbus/dbus/v5"
)

// Device types of the RemoteDesktop portal, a bit mask.
const (
	DeviceKeyboard uint32 = 1
	DevicePointer  uint32 = 2
)

// ErrDeviceNotGranted is returned when input is injected on a session whose
// user did not allow it.
var ErrDeviceNotGranted = errors.New("portal: the user did not allow remote input")

// ErrPortalStalled is returned for an input event sent while the portal is
// considered stalled because an earlier one got no answer in time.
var ErrPortalStalled = errors.New("portal: not answering input events")

// Stream describes the one monitor stream a session grants.
type Stream struct {
	NodeID uint32
	// Width and Height are the logical size the pointer coordinates refer to.
	// Zero when the portal did not report one.
	Width, Height int
}

// startResults is what the portal's Start response carries.
type startResults struct {
	devices          uint32
	clipboardEnabled bool
	restoreToken     string
	stream           Stream
}

// parseStartResults reads the a{sv} the Start response delivers. The values
// come from another process, so every type is checked.
func parseStartResults(res map[string]dbus.Variant) (startResults, error) {
	var r startResults
	if v, ok := res["devices"]; ok {
		d, ok := v.Value().(uint32)
		if !ok {
			return r, fmt.Errorf("devices has type %T", v.Value())
		}
		r.devices = d
	}
	if v, ok := res["clipboard_enabled"]; ok {
		r.clipboardEnabled, _ = v.Value().(bool)
	}
	if v, ok := res["restore_token"]; ok {
		r.restoreToken, _ = v.Value().(string)
	}

	v, ok := res["streams"]
	if !ok {
		return r, errors.New("no streams in the response")
	}
	streams, ok := v.Value().([][]any)
	if !ok || len(streams) == 0 || len(streams[0]) < 2 {
		return r, errors.New("empty or malformed streams in the response")
	}
	node, ok := streams[0][0].(uint32)
	if !ok {
		return r, fmt.Errorf("stream node id has type %T", streams[0][0])
	}
	r.stream.NodeID = node
	if props, ok := streams[0][1].(map[string]dbus.Variant); ok {
		r.stream.Width, r.stream.Height = parseStreamSize(props["size"])
	}
	return r, nil
}

// parseStreamSize reads a stream's (ii) size, which godbus decodes as a
// []any of two int32. It returns zeros when the value is absent or malformed.
func parseStreamSize(v dbus.Variant) (int, int) {
	size, ok := v.Value().([]any)
	if !ok || len(size) != 2 {
		return 0, 0
	}
	w, wok := size[0].(int32)
	h, hok := size[1].(int32)
	if !wok || !hok || w <= 0 || h <= 0 {
		return 0, 0
	}
	return int(w), int(h)
}
