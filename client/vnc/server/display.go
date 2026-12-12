//go:build !js && !ios && !android

package server

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// DisplayID identifies one display a capturer can show. The value is opaque
// to the client, which echoes it back in a select request.
type DisplayID uint32

// DisplayAll is the ID of the "every display" view on capturers whose
// framebuffer can span all monitors at once (X11 root window).
const DisplayAll DisplayID = 0

// Display describes one display a capturer can show. X and Y are the
// display's origin in the desktop coordinate space of the platform.
type Display struct {
	ID      DisplayID
	Name    string
	X, Y    int
	Width   int
	Height  int
	Primary bool
}

// errUnknownDisplay is returned by SelectDisplay for an ID the capturer does
// not currently offer.
var errUnknownDisplay = errors.New("unknown display")

// maxDisplayNameLen caps a display name on the wire; the length is one byte.
const maxDisplayNameLen = 255

// displayFlagPrimary marks the platform's primary display in the list.
const displayFlagPrimary = 0x01

// maxAdvertisedDisplays caps the number of entries sent to the client.
const maxAdvertisedDisplays = 32

// displaySelector is implemented by capturers that can show one of several
// displays. Selection is a property of the capturer, so every session sharing
// it follows a switch: Width and Height report the selected display, and the
// sessions pick the change up through the regular resize path.
type displaySelector interface {
	// Displays returns the displays on offer and the ID of the one shown.
	Displays() ([]Display, DisplayID, error)
	// SelectDisplay switches the capture to the display with the given ID.
	// Returns errUnknownDisplay when no such display exists.
	SelectDisplay(DisplayID) error
}

// pointerDisplaySetter is implemented by injectors that map framebuffer
// pointer coordinates onto the selected display rather than the whole
// desktop.
type pointerDisplaySetter interface {
	SetPointerDisplay(Display)
}

// handleSelectDisplay parses a clientNetbirdSelectDisplay message and
// switches the capturer to the requested display. An unknown ID or a
// capturer without display selection is ignored, keeping the session up.
func (s *session) handleSelectDisplay() error {
	var data [7]byte
	if _, err := io.ReadFull(s.conn, data[:]); err != nil {
		return fmt.Errorf("read SelectDisplay: %w", err)
	}
	id := DisplayID(binary.BigEndian.Uint32(data[3:7]))
	sel, ok := s.capturer.(displaySelector)
	if !ok {
		s.log.Debugf("select display %d ignored: capturer has a single display", id)
		return nil
	}
	if err := sel.SelectDisplay(id); err != nil {
		s.log.Warnf("select display %d: %v", id, err)
		return nil
	}
	displays, cur, err := sel.Displays()
	if err != nil {
		s.log.Warnf("list displays after select: %v", err)
		return nil
	}
	s.applyPointerDisplay(displays, cur)
	s.log.Infof("switched to display %d", cur)
	return s.sendDisplayList()
}

// applyPointerDisplay hands the selected display to an injector that maps
// pointer coordinates per display.
func (s *session) applyPointerDisplay(displays []Display, cur DisplayID) {
	setter, ok := s.injector.(pointerDisplaySetter)
	if !ok {
		return
	}
	for _, d := range displays {
		if d.ID == cur {
			setter.SetPointerDisplay(d)
			return
		}
	}
}

// sendDisplayList advertises the capturer's displays to a client that opted
// in with pseudoEncNetbirdDisplayList. Nothing is sent when the client did
// not opt in, or the capturer offers fewer than two displays.
func (s *session) sendDisplayList() error {
	s.encMu.RLock()
	supported := s.clientSupportsDisplayList
	s.encMu.RUnlock()
	if !supported {
		return nil
	}
	sel, ok := s.capturer.(displaySelector)
	if !ok {
		return nil
	}
	displays, cur, err := sel.Displays()
	if err != nil {
		s.log.Debugf("list displays: %v", err)
		return nil
	}
	if len(displays) < 2 {
		return nil
	}
	header := make([]byte, 4)
	header[0] = serverFramebufferUpdate
	binary.BigEndian.PutUint16(header[2:4], 1)
	body := encodeDisplayListBody(displays, cur)

	defer s.lockWrite()()
	defer s.markFBU(1)()
	if _, err := s.conn.Write(header); err != nil {
		return err
	}
	_, err = s.conn.Write(body)
	return err
}

// encodeDisplayListBody builds the pseudo-rect carrying the display list.
// See pseudoEncNetbirdDisplayList for the layout.
func encodeDisplayListBody(displays []Display, cur DisplayID) []byte {
	if len(displays) > maxAdvertisedDisplays {
		displays = displays[:maxAdvertisedDisplays]
	}
	buf := make([]byte, 12, 12+8+len(displays)*32)
	enc := int32(pseudoEncNetbirdDisplayList)
	binary.BigEndian.PutUint32(buf[8:12], uint32(enc))
	buf = binary.BigEndian.AppendUint32(buf, uint32(cur))
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(displays)))
	buf = binary.BigEndian.AppendUint16(buf, 0)
	for _, d := range displays {
		name := d.Name
		if len(name) > maxDisplayNameLen {
			name = strings.ToValidUTF8(name[:maxDisplayNameLen], "")
		}
		var flags byte
		if d.Primary {
			flags |= displayFlagPrimary
		}
		buf = binary.BigEndian.AppendUint32(buf, uint32(d.ID))
		buf = binary.BigEndian.AppendUint32(buf, uint32(int32(d.X)))
		buf = binary.BigEndian.AppendUint32(buf, uint32(int32(d.Y)))
		buf = binary.BigEndian.AppendUint16(buf, uint16(d.Width))
		buf = binary.BigEndian.AppendUint16(buf, uint16(d.Height))
		buf = append(buf, flags, byte(len(name)))
		buf = append(buf, name...)
	}
	return buf
}
