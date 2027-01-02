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

// Stream describes one monitor stream a session grants.
type Stream struct {
	NodeID uint32
	// X and Y are the monitor's position in the compositor's logical space.
	// Zero when the portal did not report one.
	X, Y int
	// Width and Height are the logical size the pointer coordinates refer to.
	// Zero when the portal did not report one.
	Width, Height int
}

// startResults is what the portal's Start response carries.
type startResults struct {
	devices          uint32
	clipboardEnabled bool
	restoreToken     string
	// streams holds every granted monitor in the portal's order. Never
	// empty after a successful parse.
	streams []Stream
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
	if !ok || len(streams) == 0 {
		return r, errors.New("empty or malformed streams in the response")
	}
	for i, raw := range streams {
		st, err := parseStream(raw)
		if err != nil {
			return r, fmt.Errorf("stream %d: %w", i, err)
		}
		r.streams = append(r.streams, st)
	}
	return r, nil
}

// parseStream reads one (ua{sv}) stream entry.
func parseStream(raw []any) (Stream, error) {
	var st Stream
	if len(raw) < 2 {
		return st, errors.New("malformed stream")
	}
	node, ok := raw[0].(uint32)
	if !ok {
		return st, fmt.Errorf("stream node id has type %T", raw[0])
	}
	st.NodeID = node
	if props, ok := raw[1].(map[string]dbus.Variant); ok {
		st.Width, st.Height = parseStreamSize(props["size"])
		st.X, st.Y = parseStreamPosition(props["position"])
	}
	return st, nil
}

// parseStreamPosition reads a stream's (ii) position. It returns zeros when
// the value is absent or malformed.
func parseStreamPosition(v dbus.Variant) (int, int) {
	pos, ok := v.Value().([]any)
	if !ok || len(pos) != 2 {
		return 0, 0
	}
	x, xok := pos[0].(int32)
	y, yok := pos[1].(int32)
	if !xok || !yok {
		return 0, 0
	}
	return int(x), int(y)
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
