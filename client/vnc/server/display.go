//go:build !js && !ios && !android

package server

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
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

// displayRecheckInterval is how often the encoder compares the capturer's
// display layout with the one last applied to the session.
const displayRecheckInterval = 2 * time.Second

// displaySelectMinInterval is the shortest gap between two display switches
// a session gets honoured. Each switch rebuilds capture for every viewer.
const displaySelectMinInterval = 500 * time.Millisecond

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
	if s.viewOnly {
		s.log.Debugf("select display %d ignored: view-only session", id)
		return nil
	}
	sel, ok := s.capturer.(displaySelector)
	if !ok {
		s.log.Debugf("select display %d ignored: capturer has a single display", id)
		return nil
	}
	if since := time.Since(s.lastDisplaySelect); since < displaySelectMinInterval {
		s.log.Debugf("select display %d ignored: %v since the last switch", id, since)
		return nil
	}
	s.lastDisplaySelect = time.Now()
	if err := sel.SelectDisplay(id); err != nil {
		s.logSelectError(id, err)
		return nil
	}
	s.log.Infof("switched to display %d", id)
	return s.sendDisplayList()
}

// logSelectError reports a failed switch at Warn the first time and at Debug
// after that, so a client repeating a bad request cannot flood the log.
func (s *session) logSelectError(id DisplayID, err error) {
	if s.selectErrorLogged {
		s.log.Debugf("select display %d: %v", id, err)
		return
	}
	s.selectErrorLogged = true
	s.log.Warnf("select display %d: %v", id, err)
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

// recheckDisplays compares the capturer's display layout with the one last
// applied, at most once per displayRecheckInterval, and applies it again when
// it changed. This catches changes that keep the framebuffer size, such as a
// monitor added beside the captured one or another session switching the
// shared capturer to a display of the same size. Encoder goroutine only.
func (s *session) recheckDisplays() error {
	sel, ok := s.capturer.(displaySelector)
	if !ok {
		return nil
	}
	now := time.Now()
	if now.Sub(s.lastDisplayCheck) < displayRecheckInterval {
		return nil
	}
	s.lastDisplayCheck = now

	displays, cur, err := sel.Displays()
	if err != nil {
		s.log.Debugf("recheck displays: %v", err)
		return nil
	}
	s.displayMu.Lock()
	unchanged := cur == s.appliedDisplay && slices.Equal(displays, s.appliedDisplays)
	s.displayMu.Unlock()
	if unchanged {
		return nil
	}
	s.log.Infof("display layout changed: %d displays, showing %d", len(displays), cur)
	return s.applyDisplays(displays, cur)
}

// sendDisplayList syncs the injector with the capturer's selected display
// and advertises the displays to a client that opted in with
// pseudoEncNetbirdDisplayList.
func (s *session) sendDisplayList() error {
	sel, ok := s.capturer.(displaySelector)
	if !ok {
		return nil
	}
	displays, cur, err := sel.Displays()
	if err != nil {
		s.log.Debugf("list displays: %v", err)
		return nil
	}
	return s.applyDisplays(displays, cur)
}

// applyDisplays hands the selected display to the injector and sends the
// list to a client that opted in. A list goes out when there are at least
// two displays, or when an earlier list did, so the client learns that the
// choice is gone.
func (s *session) applyDisplays(displays []Display, cur DisplayID) error {
	s.applyPointerDisplay(displays, cur)

	s.encMu.RLock()
	supported := s.clientSupportsDisplayList
	s.encMu.RUnlock()

	s.displayMu.Lock()
	s.appliedDisplays = slices.Clone(displays)
	s.appliedDisplay = cur
	send := supported && (len(displays) >= 2 || s.advertisedDisplays)
	if send {
		s.advertisedDisplays = true
	}
	s.displayMu.Unlock()
	if !send {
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
	_, err := s.conn.Write(body)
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

func findDisplay(displays []Display, id DisplayID) (Display, bool) {
	for _, d := range displays {
		if d.ID == id {
			return d, true
		}
	}
	return Display{}, false
}

// pickDisplay returns the display with ID want, falling back to the primary
// display and then to the first one. The bool reports whether want itself
// was found. An empty list yields a zero Display.
func pickDisplay(displays []Display, want DisplayID) (Display, bool) {
	if d, ok := findDisplay(displays, want); ok {
		return d, true
	}
	for _, d := range displays {
		if d.Primary {
			return d, false
		}
	}
	if len(displays) > 0 {
		return displays[0], false
	}
	return Display{}, false
}

// mapPointerToDisplay converts a framebuffer position into desktop
// coordinates for a framebuffer that shows display d.
func mapPointerToDisplay(px, py, serverW, serverH int, d Display) (int, int) {
	return d.X + px*d.Width/serverW, d.Y + py*d.Height/serverH
}

// mapPointerToDisplayF is mapPointerToDisplay without rounding, for
// platforms that take fractional desktop coordinates.
func mapPointerToDisplayF(px, py, serverW, serverH int, d Display) (float64, float64) {
	return float64(d.X) + float64(px)*float64(d.Width)/float64(serverW),
		float64(d.Y) + float64(py)*float64(d.Height)/float64(serverH)
}

// mapDesktopToFrame converts a desktop position into the pixel grid of a
// frameW x frameH framebuffer showing display d. It is the inverse of
// mapPointerToDisplay. Positions outside d map outside the framebuffer.
func mapDesktopToFrame(x, y, frameW, frameH int, d Display) (int, int) {
	if d.Width <= 0 || d.Height <= 0 {
		return x - d.X, y - d.Y
	}
	return (x - d.X) * frameW / d.Width, (y - d.Y) * frameH / d.Height
}
