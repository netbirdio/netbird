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
	"unicode/utf8"

	log "github.com/sirupsen/logrus"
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

// errUnknownDisplay is returned by ViewDisplay for an ID the capturer does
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
// a session gets honoured. Each switch can open a new capture.
const displaySelectMinInterval = 500 * time.Millisecond

// displaySelector is implemented by capturers that can show one of several
// displays. Each session opens its own view of one display, so sessions on
// the same desktop can show different displays.
type displaySelector interface {
	// Displays returns the displays on offer and the one a new viewer
	// starts on.
	Displays() ([]Display, DisplayID, error)
	// ViewDisplay opens a capturer for the display with the given ID. The
	// caller releases it when done. Returns errUnknownDisplay when no such
	// display exists.
	ViewDisplay(DisplayID) (displayView, error)
}

// displayView is one session's capturer for a single display. Width and
// Height follow the display's current size.
type displayView interface {
	ScreenCapturer
	// DisplayID reports the display the view shows.
	DisplayID() DisplayID
	// Release frees what the view holds. The view is not used afterwards.
	Release()
}

// endingView is implemented by views whose capture source can end under
// them, such as a monitor stream that ends with its portal session.
type endingView interface {
	// Ended reports whether the view's source has ended for good.
	Ended() bool
}

// viewEnded reports whether v's capture source has ended.
func viewEnded(v displayView) bool {
	e, ok := v.(endingView)
	return ok && e.Ended()
}

// displayPointerInjector is implemented by injectors that place pointer
// events on a given display rather than across the whole desktop.
type displayPointerInjector interface {
	InjectPointerOnDisplay(buttonMask uint16, x, y, serverW, serverH int, d Display)
}

// handleSelectDisplay parses a clientNetbirdSelectDisplay message and queues
// a switch of this session's view to the requested display. The encoder
// applies it at the start of its next cycle. A capturer without display
// selection, a request for the display already shown, or a request arriving
// too soon after the last switch is ignored, keeping the session up.
func (s *session) handleSelectDisplay() error {
	var data [7]byte
	if _, err := io.ReadFull(s.conn, data[:]); err != nil {
		return fmt.Errorf("read SelectDisplay: %w", err)
	}
	id := DisplayID(binary.BigEndian.Uint32(data[3:7]))
	if _, ok := s.capturer.(displaySelector); !ok {
		s.log.Debugf("select display %d ignored: capturer has a single display", id)
		return nil
	}
	s.displayMu.Lock()
	shown := s.viewOpen && s.displayID == id && !s.hasPendingDisplay
	s.displayMu.Unlock()
	if shown {
		// Not a switch, so it does not count towards the switch limit.
		s.log.Debugf("select display %d ignored: already shown", id)
		return nil
	}
	if since := time.Since(s.lastDisplaySelect); since < displaySelectMinInterval {
		s.log.Debugf("select display %d ignored: %v since the last switch", id, since)
		return nil
	}
	s.lastDisplaySelect = time.Now()
	s.displayMu.Lock()
	s.pendingDisplay = id
	s.hasPendingDisplay = true
	s.pendingDisplayGen++
	s.displayMu.Unlock()
	return nil
}

// openInitialView opens the view a new session starts on, before the
// framebuffer size goes to the client in ServerInit. Without display
// selection, or when the view cannot be opened, the session captures from
// the capturer itself.
func (s *session) openInitialView() {
	view, displays, w, h := initialView(s.capturer, s.log)
	if view == nil {
		return
	}
	s.setView(view, displays)
	s.encMu.Lock()
	s.serverW, s.serverH = w, h
	s.encMu.Unlock()
}

// initialView opens a view of the capturer's default display and returns it
// with the display list and the framebuffer size a session starts with. The
// view is nil, and the size the capturer's, without display selection or
// when the view cannot be opened. The caller releases the view.
func initialView(c ScreenCapturer, l *log.Entry) (displayView, []Display, int, int) {
	w, h := c.Width(), c.Height()
	sel, ok := c.(displaySelector)
	if !ok {
		return nil, nil, w, h
	}
	displays, def, err := sel.Displays()
	if err != nil {
		l.Debugf("list displays, capturing the whole desktop: %v", err)
		return nil, nil, w, h
	}
	view, err := openView(sel, def)
	if err != nil {
		l.Debugf("open display %d, capturing the whole desktop: %v", def, err)
		return nil, nil, w, h
	}
	if vw, vh := view.Width(), view.Height(); vw > 0 && vh > 0 {
		w, h = vw, vh
	}
	return view, displays, w, h
}

// openView opens a view of display id, refusing one whose frames would not
// fit the framebuffer limit so the session keeps the view it has.
func openView(sel displaySelector, id DisplayID) (displayView, error) {
	view, err := sel.ViewDisplay(id)
	if err != nil {
		return nil, err
	}
	if w, h := view.Width(), view.Height(); w > maxFramebufferDim || h > maxFramebufferDim {
		view.Release()
		return nil, fmt.Errorf("display is %dx%d, over the %d pixel limit", w, h, maxFramebufferDim)
	}
	return view, nil
}

// setView makes view the session's display view and points pointer input at
// its display. The cursor state starts over because the new view's cursor
// source counts its own serials and failures. The caller releases the
// previous view.
func (s *session) setView(view displayView, displays []Display) {
	s.view = view
	id := view.DisplayID()
	s.displayMu.Lock()
	s.displayID = id
	s.viewOpen = true
	s.displayMu.Unlock()
	s.encMu.Lock()
	s.lastCursorSerial = 0
	s.cursorSourceFailed = false
	s.cursorSourceFailures = 0
	s.encMu.Unlock()
	s.pointToDisplay(displays, id, true)
}

// closeView releases the session's display view. Called once the encoder
// has stopped.
func (s *session) closeView() {
	if s.view == nil {
		return
	}
	s.view.Release()
	s.view = nil
	s.displayMu.Lock()
	s.viewOpen = false
	s.displayMu.Unlock()
}

// frameSource returns what the encoder captures from: the session's display
// view when it has one, else the capturer. Encoder goroutine only.
func (s *session) frameSource() ScreenCapturer {
	if s.view != nil {
		return s.view
	}
	return s.capturer
}

// canResizeTo reports whether the framebuffer can become w by h: it already is,
// or the client negotiated the DesktopSize encoding, the only resize
// notification the server sends, and learns of the change.
func (s *session) canResizeTo(w, h int) bool {
	s.encMu.RLock()
	defer s.encMu.RUnlock()
	if w == s.serverW && h == s.serverH {
		return true
	}
	return s.clientSupportsDesktopSize
}

// switchView opens a view of display id and replaces the session's view
// with it. With keepSize, a view whose size differs from the framebuffer is
// refused when the client cannot be told about a size change. Encoder
// goroutine only.
func (s *session) switchView(sel displaySelector, id DisplayID, displays []Display, keepSize bool) error {
	view, err := openView(sel, id)
	if err != nil {
		return err
	}
	if keepSize && !s.canResizeTo(view.Width(), view.Height()) {
		view.Release()
		return fmt.Errorf("display is %dx%d and the client did not negotiate a resize", view.Width(), view.Height())
	}
	old := s.view
	s.setView(view, displays)
	if old != nil {
		old.Release()
	}
	return nil
}

// applyPendingDisplay switches the session's view to a display the client
// asked for. Encoder goroutine only, so the view never changes under a
// capture.
func (s *session) applyPendingDisplay() error {
	s.displayMu.Lock()
	id, pending, gen := s.pendingDisplay, s.hasPendingDisplay, s.pendingDisplayGen
	s.displayMu.Unlock()
	if !pending {
		return nil
	}
	// The request stays pending while the switch runs, so a request for the
	// display still shown is not taken for a no-op meanwhile.
	defer s.finishPendingDisplay(gen)
	sel, ok := s.capturer.(displaySelector)
	if !ok {
		return nil
	}
	if s.view != nil && s.view.DisplayID() == id {
		s.log.Debugf("select display %d ignored: already shown", id)
		return nil
	}
	s.displayApplyMu.Lock()
	defer s.displayApplyMu.Unlock()
	displays, _, err := sel.Displays()
	if err != nil {
		s.logSelectError(id, err)
		return nil
	}
	if err := s.switchView(sel, id, displays, true); err != nil {
		s.logSelectError(id, err)
		return nil
	}
	s.log.Infof("switched to display %d", id)
	return s.applyDisplays(displays, id)
}

// finishPendingDisplay clears the pending switch request gen once the
// encoder handled it, unless the client made a newer request meanwhile,
// including one for the same display.
func (s *session) finishPendingDisplay(gen uint64) {
	s.displayMu.Lock()
	if s.hasPendingDisplay && s.pendingDisplayGen == gen {
		s.hasPendingDisplay = false
	}
	s.displayMu.Unlock()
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

// pointerTarget is where a session's pointer input lands.
type pointerTarget struct {
	// d is the display events are placed on while onDisplay is set; without
	// it they are placed across the whole desktop.
	d         Display
	onDisplay bool
	// blocked drops pointer input: the display the session shows is gone
	// and no other one is open yet.
	blocked bool
}

// pointToDisplay aims pointer input at display id of displays. With no view
// open the session shows the capturer's own frame, so input spans the whole
// desktop. A view whose display is missing from the list gets no input until
// the session shows a display that exists.
func (s *session) pointToDisplay(displays []Display, id DisplayID, viewOpen bool) {
	t := pointerTarget{}
	if viewOpen {
		if d, ok := findDisplay(displays, id); ok {
			t = pointerTarget{d: d, onDisplay: true}
		} else {
			t = pointerTarget{blocked: true}
		}
	}
	s.pointerMu.Lock()
	s.pointer = t
	s.pointerMu.Unlock()
}

// injectPointer places a pointer event on the target display when the
// injector supports per-display mapping, and across the whole desktop
// otherwise.
func (s *session) injectPointer(mask uint16, x, y, w, h int, t pointerTarget) {
	if t.blocked {
		return
	}
	if dp, ok := s.injector.(displayPointerInjector); ok && t.onDisplay {
		dp.InjectPointerOnDisplay(mask, x, y, w, h, t.d)
		return
	}
	s.injector.InjectPointer(mask, x, y, w, h)
}

// currentDisplay returns the display the session shows, or def when it has
// no view.
func (s *session) currentDisplay(def DisplayID) DisplayID {
	if s.view != nil {
		return s.view.DisplayID()
	}
	return def
}

// recheckDisplays compares the capturer's display layout with the one last
// applied, at most once per displayRecheckInterval, and applies it again when
// it changed. This catches changes that keep the framebuffer size, such as a
// monitor added beside the shown one. When the session's display is gone, the
// view moves to the default display; when its view ended but the display is
// still listed, a fresh view of it is opened. A session without a view tries
// to open one of the default display again. Encoder goroutine only.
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

	s.displayApplyMu.Lock()
	defer s.displayApplyMu.Unlock()
	displays, def, err := sel.Displays()
	if err != nil {
		s.log.Debugf("recheck displays: %v", err)
		return nil
	}
	cur := s.currentDisplay(def)
	switch _, found := findDisplay(displays, cur); {
	case s.view == nil:
		if err := s.switchView(sel, def, displays, false); err != nil {
			s.log.Debugf("open display %d, still capturing the whole desktop: %v", def, err)
		} else {
			s.log.Infof("showing display %d", def)
		}
	case viewEnded(s.view):
		target := def
		if found {
			target = cur
		}
		if err := s.switchView(sel, target, displays, false); err != nil {
			s.log.Warnf("display %d ended and display %d cannot be shown: %v", cur, target, err)
		} else {
			s.log.Infof("display %d ended, showing display %d", cur, target)
			cur = target
		}
	case !found && cur != def:
		if err := s.switchView(sel, def, displays, false); err != nil {
			s.log.Warnf("display %d is gone and display %d cannot be shown: %v", cur, def, err)
		} else {
			s.log.Infof("display %d is gone, showing display %d", cur, def)
			cur = def
		}
	}
	s.displayMu.Lock()
	unchanged := !s.displayListPending && s.viewOpen == s.appliedViewOpen &&
		cur == s.appliedDisplay && slices.Equal(displays, s.appliedDisplays)
	s.displayMu.Unlock()
	if unchanged {
		return nil
	}
	s.log.Infof("display layout changed: %d displays, showing %d", len(displays), cur)
	return s.applyDisplays(displays, cur)
}

// sendDisplayList advertises the displays to a client that opted in with
// pseudoEncNetbirdDisplayList, with this session's display as the selected
// one.
func (s *session) sendDisplayList() error {
	sel, ok := s.capturer.(displaySelector)
	if !ok {
		return nil
	}
	s.displayApplyMu.Lock()
	defer s.displayApplyMu.Unlock()
	displays, def, err := sel.Displays()
	if err != nil {
		// The recheck retries, so a client that opted in still gets a list.
		s.displayMu.Lock()
		s.displayListPending = true
		s.displayMu.Unlock()
		s.log.Debugf("list displays: %v", err)
		return nil
	}
	cur := def
	s.displayMu.Lock()
	if s.viewOpen {
		cur = s.displayID
	}
	s.displayMu.Unlock()
	return s.applyDisplays(displays, cur)
}

// applyDisplays points pointer input at the session's display and sends the
// list to a client that opted in. A list goes out when there are at least
// two displays, or when an earlier list did, so the client learns that the
// choice is gone. Caller holds displayApplyMu, so a list read before a
// switch cannot be applied after it.
func (s *session) applyDisplays(displays []Display, cur DisplayID) error {
	s.encMu.RLock()
	supported := s.clientSupportsDisplayList
	s.encMu.RUnlock()

	s.displayMu.Lock()
	viewOpen := s.viewOpen
	s.appliedDisplays = slices.Clone(displays)
	s.appliedDisplay = cur
	s.appliedViewOpen = viewOpen
	s.displayListPending = false
	send := supported && (len(displays) >= 2 || s.advertisedDisplays)
	if send {
		s.advertisedDisplays = true
	}
	s.displayMu.Unlock()
	s.pointToDisplay(displays, cur, viewOpen)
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

// capDisplays limits displays to maxAdvertisedDisplays, keeping the order. A
// current display past the cap takes the last slot, so the viewer can always
// resolve the selection it is told about.
func capDisplays(displays []Display, cur DisplayID) []Display {
	if len(displays) <= maxAdvertisedDisplays {
		return displays
	}
	capped := slices.Clone(displays[:maxAdvertisedDisplays])
	if slices.ContainsFunc(capped, func(d Display) bool { return d.ID == cur }) {
		return capped
	}
	if i := slices.IndexFunc(displays, func(d Display) bool { return d.ID == cur }); i >= 0 {
		capped[maxAdvertisedDisplays-1] = displays[i]
	}
	return capped
}

// displayNameUTF8 returns name as UTF-8 within maxDisplayNameLen bytes. A name
// that is not valid UTF-8, such as a Latin-1 X11 atom name, is read as Latin-1.
func displayNameUTF8(name string) string {
	if !utf8.ValidString(name) {
		runes := make([]rune, 0, len(name))
		for i := 0; i < len(name); i++ {
			runes = append(runes, rune(name[i]))
		}
		name = string(runes)
	}
	if len(name) <= maxDisplayNameLen {
		return name
	}
	name = name[:maxDisplayNameLen]
	return strings.ToValidUTF8(name, "")
}

// encodeDisplayListBody builds the pseudo-rect carrying the display list.
// See pseudoEncNetbirdDisplayList for the layout.
func encodeDisplayListBody(displays []Display, cur DisplayID) []byte {
	displays = capDisplays(displays, cur)
	buf := make([]byte, 12, 12+8+len(displays)*32)
	enc := int32(pseudoEncNetbirdDisplayList)
	binary.BigEndian.PutUint32(buf[8:12], uint32(enc))
	buf = binary.BigEndian.AppendUint32(buf, uint32(cur))
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(displays)))
	buf = binary.BigEndian.AppendUint16(buf, 0)
	for _, d := range displays {
		name := displayNameUTF8(d.Name)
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
	px, py = clampToFrame(px, py, serverW, serverH)
	return d.X + px*d.Width/serverW, d.Y + py*d.Height/serverH
}

// clampToFrame keeps a pointer position inside a w by h framebuffer, so a
// position on the far edge cannot map onto the neighbouring display.
func clampToFrame(px, py, w, h int) (int, int) {
	return max(0, min(px, w-1)), max(0, min(py, h-1))
}

// mapPointerToDisplayF is mapPointerToDisplay without rounding, for
// platforms that take fractional desktop coordinates.
func mapPointerToDisplayF(px, py, serverW, serverH int, d Display) (float64, float64) {
	px, py = clampToFrame(px, py, serverW, serverH)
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
	return floorDiv((x-d.X)*frameW, d.Width), floorDiv((y-d.Y)*frameH, d.Height)
}

// floorDiv divides a by a positive b, rounding towards negative infinity so
// a position left of or above a display never rounds onto its first pixel.
func floorDiv(a, b int) int {
	if a < 0 {
		return -((-a + b - 1) / b)
	}
	return a / b
}
