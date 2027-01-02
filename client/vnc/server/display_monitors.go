//go:build !js && !ios && !android

package server

import (
	"fmt"
	"image"
	"strconv"
	"strings"
)

// monitorInfo is one monitor as the platform API reports it, before it is
// turned into a Display. rect is in the platform's desktop coordinates.
type monitorInfo struct {
	id      DisplayID
	name    string
	rect    image.Rectangle
	primary bool
}

// monitorDisplays builds the display list from the platform's monitors.
// Monitors with an empty rect, the reserved ID DisplayAll or an ID already
// taken are dropped. A monitor without a name is labelled by its position
// in the list.
func monitorDisplays(mons []monitorInfo) []Display {
	out := make([]Display, 0, len(mons))
	seen := make(map[DisplayID]struct{}, len(mons))
	for _, m := range mons {
		if m.rect.Empty() || m.id == DisplayAll {
			continue
		}
		if _, dup := seen[m.id]; dup {
			continue
		}
		seen[m.id] = struct{}{}
		name := m.name
		if name == "" {
			name = fmt.Sprintf("Display %d", len(out)+1)
		}
		out = append(out, Display{
			ID:      m.id,
			Name:    name,
			X:       m.rect.Min.X,
			Y:       m.rect.Min.Y,
			Width:   m.rect.Dx(),
			Height:  m.rect.Dy(),
			Primary: m.primary,
		})
	}
	return out
}

// windowsDevicePrefix starts every GDI display device name.
const windowsDevicePrefix = `\\.\DISPLAY`

// windowsFallbackIDBase offsets the IDs of devices whose name carries no
// display number, keeping them clear of the numbered ones.
const windowsFallbackIDBase = 0x10000

// windowsMonitorID derives a display ID and label from a GDI device name
// such as `\\.\DISPLAY2`. The number Windows gives the device is the ID, so
// it stays the same while monitors come and go. A name without a number
// gets windowsFallbackIDBase plus index.
func windowsMonitorID(device string, index int) (DisplayID, string) {
	if rest, ok := strings.CutPrefix(device, windowsDevicePrefix); ok {
		if n, err := strconv.ParseUint(rest, 10, 16); err == nil && n > 0 {
			return DisplayID(n), fmt.Sprintf("Display %d", n)
		}
	}
	return DisplayID(windowsFallbackIDBase + index), strings.TrimPrefix(device, `\\.\`)
}

// normalizeAbsolute converts a desktop coordinate into the 0..65535 range
// SendInput takes for absolute pointer moves, spanning size pixels from
// origin. Windows maps a normalized value n back to origin+n*size/65536
// rounded down, so the value is rounded up to land on pixel v itself.
// Coordinates outside the span are clamped to it.
func normalizeAbsolute(v, origin, size int) int32 {
	if size <= 0 {
		return 0
	}
	off := v - origin
	if off <= 0 {
		return 0
	}
	n := (off*65536 + size - 1) / size
	if n > 65535 {
		n = 65535
	}
	return int32(n)
}
