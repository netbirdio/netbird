//go:build !js && !ios && !android

package server

import (
	"encoding/binary"
	"errors"
	"image"
	"io"
	"net"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeDisplayCapturer offers a display list and hands out one view per
// ViewDisplay call, counting opened and released views.
type fakeDisplayCapturer struct {
	displays []Display
	def      DisplayID
	opened   int
	released int
	// failView makes ViewDisplay fail for these displays.
	failView map[DisplayID]bool
	// listErr makes Displays fail.
	listErr error
	// onView runs at the start of ViewDisplay, standing in for a slow open.
	onView func(DisplayID)
}

func (f *fakeDisplayCapturer) Width() int  { return f.lookup(f.def).Width }
func (f *fakeDisplayCapturer) Height() int { return f.lookup(f.def).Height }
func (f *fakeDisplayCapturer) Capture() (*image.RGBA, error) {
	return image.NewRGBA(image.Rect(0, 0, f.Width(), f.Height())), nil
}

func (f *fakeDisplayCapturer) lookup(id DisplayID) Display {
	d, _ := findDisplay(f.displays, id)
	return d
}

func (f *fakeDisplayCapturer) Displays() ([]Display, DisplayID, error) {
	if f.listErr != nil {
		return nil, 0, f.listErr
	}
	return f.displays, f.def, nil
}

func (f *fakeDisplayCapturer) ViewDisplay(id DisplayID) (displayView, error) {
	if f.onView != nil {
		f.onView(id)
	}
	if _, ok := findDisplay(f.displays, id); !ok {
		return nil, errUnknownDisplay
	}
	if f.failView[id] {
		return nil, errors.New("view unavailable")
	}
	f.opened++
	return &fakeDisplayView{c: f, id: id}, nil
}

// fakeDisplayView shows one display of a fakeDisplayCapturer.
type fakeDisplayView struct {
	c  *fakeDisplayCapturer
	id DisplayID
	// ended stands in for a view whose capture source went away.
	ended bool
}

func (v *fakeDisplayView) Ended() bool { return v.ended }

func (v *fakeDisplayView) Width() int           { return v.c.lookup(v.id).Width }
func (v *fakeDisplayView) Height() int          { return v.c.lookup(v.id).Height }
func (v *fakeDisplayView) DisplayID() DisplayID { return v.id }
func (v *fakeDisplayView) Release()             { v.c.released++ }
func (v *fakeDisplayView) Capture() (*image.RGBA, error) {
	return image.NewRGBA(image.Rect(0, 0, v.Width(), v.Height())), nil
}

// fakePointerInjector records the display each pointer event was placed on,
// and counts events placed across the whole desktop.
type fakePointerInjector struct {
	InputInjector
	display       Display
	events        int
	desktopEvents int
	// last holds the arguments of the last event placed on a display.
	lastX, lastY, lastW, lastH int
	lastMask                   uint16
}

func (f *fakePointerInjector) InjectPointerOnDisplay(mask uint16, x, y, w, h int, d Display) {
	f.display = d
	f.events++
	f.lastX, f.lastY, f.lastW, f.lastH = x, y, w, h
	f.lastMask = mask
}

func (f *fakePointerInjector) InjectPointer(uint16, int, int, int, int) {
	f.desktopEvents++
}

func (f *fakePointerInjector) InjectKey(uint32, bool) {
	// keys are not recorded
}

func twoMonitors() *fakeDisplayCapturer {
	return &fakeDisplayCapturer{
		displays: []Display{
			{ID: DisplayAll, Name: "All displays", Width: 3840, Height: 1080},
			{ID: 7, Name: "DP-1", Width: 1920, Height: 1080, Primary: true},
			{ID: 9, Name: "HDMI-1", X: 1920, Width: 1280, Height: 1024},
		},
		def: 7,
	}
}

func TestEncodeDisplayListBody(t *testing.T) {
	displays := []Display{
		{ID: 0, Name: "All", X: 0, Y: 0, Width: 3840, Height: 1080},
		{ID: 0x01020304, Name: "DP-1", X: -1920, Y: 5, Width: 1920, Height: 1080, Primary: true},
	}
	got := encodeDisplayListBody(displays, 0x01020304)

	want := []byte{
		0, 0, 0, 0, 0, 0, 0, 0, // x, y, w, h
		0xB1, 0xBD, 0xBC, 0x00, // -0x4E424400
		0x01, 0x02, 0x03, 0x04, // selected
		0x00, 0x02, // count
		0x00, 0x00, // reserved
		0, 0, 0, 0, // id
		0, 0, 0, 0, 0, 0, 0, 0, // x, y
		0x0F, 0x00, 0x04, 0x38, // 3840x1080
		0x00, 3, 'A', 'l', 'l',
		0x01, 0x02, 0x03, 0x04,
		0xFF, 0xFF, 0xF8, 0x80, // -1920
		0, 0, 0, 5,
		0x07, 0x80, 0x04, 0x38,
		0x01, 4, 'D', 'P', '-', '1',
	}
	assert.Equal(t, want, got, "display list wire bytes")
}

func TestEncodeDisplayListBodyTruncatesName(t *testing.T) {
	// 300 bytes of a two-byte rune: the cut must not split a rune.
	long := strings.Repeat("é", 150)
	got := encodeDisplayListBody([]Display{{ID: 1, Name: long}}, 1)
	nameLen := int(got[12+8+4+8+4+1])
	assert.LessOrEqual(t, nameLen, maxDisplayNameLen, "name length must fit one byte")
	assert.Equal(t, 0, nameLen%2, "truncated name must end on a rune boundary")
}

// pipeSession wires a session to one end of a pipe and returns the other.
func pipeSession(t *testing.T, c ScreenCapturer, inj InputInjector) (*session, net.Conn) {
	t.Helper()
	server, client := net.Pipe()
	t.Cleanup(func() {
		server.Close()
		client.Close()
	})
	s := &session{conn: server, capturer: c, injector: inj, log: log.WithField("test", t.Name())}
	// Sessions negotiate a resize unless a test says otherwise, as viewers do.
	s.clientSupportsDesktopSize = true
	return s, client
}

// readDisplayList reads one FramebufferUpdate carrying the display list and
// returns the selected ID and the display IDs.
func readDisplayList(t *testing.T, r io.Reader) (DisplayID, []DisplayID) {
	t.Helper()
	hdr := make([]byte, 4+12+8)
	_, err := io.ReadFull(r, hdr)
	require.NoError(t, err)
	require.Equal(t, byte(serverFramebufferUpdate), hdr[0], "message type")
	enc := int32(binary.BigEndian.Uint32(hdr[12:16]))
	require.Equal(t, int32(pseudoEncNetbirdDisplayList), enc, "rect encoding")
	cur := DisplayID(binary.BigEndian.Uint32(hdr[16:20]))
	n := int(binary.BigEndian.Uint16(hdr[20:22]))
	var ids []DisplayID
	for range n {
		entry := make([]byte, 18)
		_, err := io.ReadFull(r, entry)
		require.NoError(t, err)
		ids = append(ids, DisplayID(binary.BigEndian.Uint32(entry[0:4])))
		_, err = io.ReadFull(r, make([]byte, entry[17]))
		require.NoError(t, err)
	}
	return cur, ids
}

// writeSelect sends a SelectDisplay message for id from the client side.
func writeSelect(client net.Conn, id DisplayID) {
	msg := make([]byte, 7)
	binary.BigEndian.PutUint32(msg[3:], uint32(id))
	go func() { _, _ = client.Write(msg) }()
}

// sendPointer runs one PointerEvent at x, y through the session.
func sendPointer(t *testing.T, s *session, client net.Conn, x, y uint16) {
	t.Helper()
	sendPointerMask(t, s, client, 0, x, y)
}

// sendPointerMask runs one PointerEvent with button mask through the session.
func sendPointerMask(t *testing.T, s *session, client net.Conn, mask byte, x, y uint16) {
	t.Helper()
	msg := []byte{mask, byte(x >> 8), byte(x), byte(y >> 8), byte(y)}
	go func() { _, _ = client.Write(msg) }()
	require.NoError(t, s.handlePointerEvent())
}

func TestSelectDisplaySwitchesSessionView(t *testing.T) {
	c := twoMonitors()
	inj := &fakePointerInjector{}
	s, client := pipeSession(t, c, inj)
	s.openInitialView()
	require.Equal(t, DisplayID(7), s.view.DisplayID(), "session starts on the default display")
	s.clientSupportsDisplayList = true

	writeSelect(client, 9)
	require.NoError(t, s.handleSelectDisplay())
	assert.Equal(t, DisplayID(7), s.view.DisplayID(), "the switch waits for the encoder")

	listCh := make(chan [2]any, 1)
	go func() {
		cur, ids := readDisplayList(t, client)
		listCh <- [2]any{cur, ids}
	}()
	require.NoError(t, s.applyPendingDisplay())

	assert.Equal(t, DisplayID(9), s.view.DisplayID(), "view shows the requested display")
	assert.Equal(t, 1280, s.frameSource().Width(), "framebuffer width follows the display")
	assert.Equal(t, 1, c.released, "the previous view is released")

	select {
	case got := <-listCh:
		assert.Equal(t, DisplayID(9), got[0], "list reports the new selection")
		assert.Equal(t, []DisplayID{0, 7, 9}, got[1], "list carries every display")
	case <-time.After(2 * time.Second):
		t.Fatal("no display list after switch")
	}

	sendPointer(t, s, client, 0, 0)
	assert.Equal(t, 1920, inj.display.X, "pointer lands on the selected display")
}

// A client that negotiated no resize encoding keeps its framebuffer size, so a
// switch to a display of another size is refused and the view stays.
func TestSelectDisplayRefusedWithoutResizeSupport(t *testing.T) {
	c := twoMonitors()
	s, client := pipeSession(t, c, &fakePointerInjector{})
	s.clientSupportsDesktopSize = false
	s.openInitialView()
	s.encMu.Lock()
	s.serverW, s.serverH = s.view.Width(), s.view.Height()
	s.encMu.Unlock()

	writeSelect(client, 9)
	require.NoError(t, s.handleSelectDisplay())
	require.NoError(t, s.applyPendingDisplay())

	assert.Equal(t, DisplayID(7), s.view.DisplayID(), "the view must stay on a display that changes the size")
	assert.Equal(t, 1, c.released, "only the refused new view is released")
}

// Two viewers of one desktop pick different displays: each keeps its own
// view and its own pointer mapping on the shared injector.
func TestSelectDisplayIsPerSession(t *testing.T) {
	c := twoMonitors()
	inj := &fakePointerInjector{}
	s1, client1 := pipeSession(t, c, inj)
	s2, client2 := pipeSession(t, c, inj)
	s1.openInitialView()
	s2.openInitialView()

	writeSelect(client1, 9)
	require.NoError(t, s1.handleSelectDisplay())
	require.NoError(t, s1.applyPendingDisplay())

	assert.Equal(t, DisplayID(9), s1.view.DisplayID(), "first viewer switched")
	assert.Equal(t, DisplayID(7), s2.view.DisplayID(), "second viewer keeps its display")
	assert.Equal(t, 1920, s2.frameSource().Width(), "second viewer keeps its framebuffer size")

	sendPointer(t, s1, client1, 0, 0)
	assert.Equal(t, 1920, inj.display.X, "first viewer's pointer lands on HDMI-1")
	sendPointer(t, s2, client2, 0, 0)
	assert.Equal(t, 0, inj.display.X, "second viewer's pointer lands on DP-1")
}

func TestSelectDisplayUnknownIDKeepsSession(t *testing.T) {
	c := twoMonitors()
	s, client := pipeSession(t, c, &fakePointerInjector{})
	s.openInitialView()
	s.clientSupportsDisplayList = true

	writeSelect(client, 42)
	require.NoError(t, s.handleSelectDisplay())
	require.NoError(t, s.applyPendingDisplay(), "unknown ID must not end the session")
	assert.Equal(t, DisplayID(7), s.view.DisplayID(), "view unchanged")
	assert.True(t, s.selectErrorLogged, "failure is reported")
}

func TestSelectDisplayAllowedForViewOnly(t *testing.T) {
	// The selection only changes this viewer's picture, so a view-only
	// session may pick a display too.
	c := twoMonitors()
	s, client := pipeSession(t, c, &fakePointerInjector{})
	other, _ := pipeSession(t, c, &fakePointerInjector{})
	s.viewOnly = true
	s.openInitialView()
	other.openInitialView()

	writeSelect(client, 9)
	require.NoError(t, s.handleSelectDisplay())
	require.NoError(t, s.applyPendingDisplay())
	assert.Equal(t, DisplayID(9), s.view.DisplayID(), "view-only session switched")
	assert.Equal(t, DisplayID(7), other.view.DisplayID(), "other session unaffected")
}

func TestSelectDisplayThrottled(t *testing.T) {
	// A second select right after the first is dropped: each switch opens a
	// new capture.
	c := twoMonitors()
	s, client := pipeSession(t, c, &fakePointerInjector{})
	s.openInitialView()

	go func() {
		_, _ = client.Write([]byte{0, 0, 0, 0, 0, 0, 9})
		_, _ = client.Write([]byte{0, 0, 0, 0, 0, 0, 7})
	}()
	require.NoError(t, s.handleSelectDisplay())
	require.NoError(t, s.applyPendingDisplay())
	require.Equal(t, DisplayID(9), s.view.DisplayID(), "first select applies")
	require.NoError(t, s.handleSelectDisplay())
	require.NoError(t, s.applyPendingDisplay())
	assert.Equal(t, DisplayID(9), s.view.DisplayID(), "select within the minimum interval is dropped")

	s.lastDisplaySelect = time.Now().Add(-displaySelectMinInterval)
	writeSelect(client, 7)
	require.NoError(t, s.handleSelectDisplay())
	require.NoError(t, s.applyPendingDisplay())
	assert.Equal(t, DisplayID(7), s.view.DisplayID(), "select after the interval applies")
}

func TestSelectDisplayWithoutSelectorIsIgnored(t *testing.T) {
	s, client := pipeSession(t, &testCapturer{}, &fakePointerInjector{})
	writeSelect(client, 1)
	assert.NoError(t, s.handleSelectDisplay())
	assert.NoError(t, s.applyPendingDisplay())
}

func TestCloseViewReleases(t *testing.T) {
	c := twoMonitors()
	s, _ := pipeSession(t, c, &fakePointerInjector{})
	s.openInitialView()
	s.closeView()
	assert.Equal(t, 1, c.released, "the view is released when the session ends")
	assert.Nil(t, s.view, "no view after close")
}

func TestDisplayListOnlyAfterOptIn(t *testing.T) {
	c := twoMonitors()
	s, client := pipeSession(t, c, &fakePointerInjector{})
	s.openInitialView()

	// Not opted in: nothing may be written, or a stock client would fail
	// on the unknown encoding.
	require.NoError(t, s.sendDisplayList())

	enc := make([]byte, 4)
	listEnc := int32(pseudoEncNetbirdDisplayList)
	binary.BigEndian.PutUint32(enc, uint32(listEnc))
	go func() {
		msg := append([]byte{0, 0, 1}, enc...)
		_, _ = client.Write(msg)
	}()
	done := make(chan DisplayID, 1)
	go func() {
		cur, _ := readDisplayList(t, client)
		done <- cur
	}()
	require.NoError(t, s.handleSetEncodings())
	select {
	case cur := <-done:
		assert.Equal(t, DisplayID(7), cur, "initial selection is the session's display")
	case <-time.After(2 * time.Second):
		t.Fatal("no display list after opt-in")
	}
}

func TestDisplayListNeedsTwoDisplays(t *testing.T) {
	c := &fakeDisplayCapturer{displays: []Display{{ID: 1, Width: 10, Height: 10}}, def: 1}
	s, client := pipeSession(t, c, &fakePointerInjector{})
	s.clientSupportsDisplayList = true

	require.NoError(t, s.sendDisplayList())
	// Anything written would block on the unbuffered pipe above; check the
	// reader sees nothing either.
	require.NoError(t, client.SetReadDeadline(time.Now().Add(50*time.Millisecond)))
	n, _ := client.Read(make([]byte, 1))
	assert.Equal(t, 0, n, "single display must not be advertised")
}

// readDisplayListAsync reads one display list off the pipe in the background,
// because net.Pipe blocks the writer until the reader takes the bytes.
func readDisplayListAsync(t *testing.T, r io.Reader) <-chan [2]any {
	t.Helper()
	ch := make(chan [2]any, 1)
	go func() {
		cur, ids := readDisplayList(t, r)
		ch <- [2]any{cur, ids}
	}()
	return ch
}

func awaitDisplayList(t *testing.T, ch <-chan [2]any, msg string) (DisplayID, []DisplayID) {
	t.Helper()
	select {
	case got := <-ch:
		return got[0].(DisplayID), got[1].([]DisplayID)
	case <-time.After(2 * time.Second):
		t.Fatal(msg)
		return 0, nil
	}
}

// A monitor added beside the shown one keeps the framebuffer size, so the
// resize path never fires. The periodic recheck must still resend the list.
func TestRecheckDisplaysResendsOnSameSizeLayoutChange(t *testing.T) {
	c := twoMonitors()
	s, client := pipeSession(t, c, &fakePointerInjector{})
	s.openInitialView()
	s.clientSupportsDisplayList = true

	ch := readDisplayListAsync(t, client)
	require.NoError(t, s.sendDisplayList())
	awaitDisplayList(t, ch, "no initial display list")

	// Unchanged layout: the recheck writes nothing.
	s.lastDisplayCheck = time.Time{}
	require.NoError(t, s.recheckDisplays())

	c.displays = append(c.displays, Display{ID: 11, Name: "DP-2", X: 3200, Width: 1920, Height: 1080})
	// Within the interval the change is not looked at yet.
	s.lastDisplayCheck = time.Now()
	require.NoError(t, s.recheckDisplays())

	ch = readDisplayListAsync(t, client)
	s.lastDisplayCheck = time.Time{}
	require.NoError(t, s.recheckDisplays())
	_, ids := awaitDisplayList(t, ch, "no display list after the layout changed")
	assert.Equal(t, []DisplayID{0, 7, 9, 11}, ids, "the resent list carries the new monitor")
}

// A display that moves in the desktop keeps the framebuffer size. The
// recheck must move the session's pointer mapping with it, opted in or not.
func TestRecheckDisplaysUpdatesPointerGeometry(t *testing.T) {
	c := twoMonitors()
	inj := &fakePointerInjector{}
	s, client := pipeSession(t, c, inj)
	s.openInitialView()
	writeSelect(client, 9)
	require.NoError(t, s.handleSelectDisplay())
	require.NoError(t, s.applyPendingDisplay())

	c.displays[2].X = 2560
	s.lastDisplayCheck = time.Time{}
	require.NoError(t, s.recheckDisplays())
	sendPointer(t, s, client, 0, 0)
	assert.Equal(t, 2560, inj.display.X, "pointer follows the moved display")
}

// A view whose source ended, such as a monitor stream of a portal session
// that was replaced, is reopened on the same display when that display is
// still listed: the replacement session may list it under the same ID.
func TestRecheckDisplaysReopensAnEndedView(t *testing.T) {
	c := twoMonitors()
	s, _ := pipeSession(t, c, &fakePointerInjector{})
	s.openInitialView()
	shown := s.view.DisplayID()
	opened, released := c.opened, c.released

	s.view.(*fakeDisplayView).ended = true
	s.lastDisplayCheck = time.Time{}
	require.NoError(t, s.recheckDisplays())

	assert.Equal(t, opened+1, c.opened, "a fresh view must be opened")
	assert.Equal(t, released+1, c.released, "the ended view must be released")
	assert.Equal(t, shown, s.view.DisplayID(), "the session stays on its display")
	assert.False(t, s.view.(*fakeDisplayView).ended, "the new view is live")
}

// The display a session shows goes away: the session moves to the default
// display and tells an opted-in client.
func TestRecheckDisplaysFallsBackWhenDisplayGone(t *testing.T) {
	c := twoMonitors()
	s, client := pipeSession(t, c, &fakePointerInjector{})
	s.openInitialView()
	writeSelect(client, 9)
	require.NoError(t, s.handleSelectDisplay())
	require.NoError(t, s.applyPendingDisplay())
	s.clientSupportsDisplayList = true

	c.displays = c.displays[:2]
	ch := readDisplayListAsync(t, client)
	s.lastDisplayCheck = time.Time{}
	require.NoError(t, s.recheckDisplays())
	cur, ids := awaitDisplayList(t, ch, "no display list after the display went away")
	assert.Equal(t, DisplayID(7), s.view.DisplayID(), "view falls back to the default display")
	assert.Equal(t, DisplayID(7), cur, "list reports the fallback")
	assert.Equal(t, []DisplayID{0, 7}, ids, "list no longer carries the removed display")
}

// Once a client was shown a choice, losing the second monitor must reach it
// as a one-entry list so it can drop the picker.
func TestDisplayListSentWhenDroppingToOneDisplay(t *testing.T) {
	c := twoMonitors()
	s, client := pipeSession(t, c, &fakePointerInjector{})
	s.openInitialView()
	s.clientSupportsDisplayList = true

	ch := readDisplayListAsync(t, client)
	require.NoError(t, s.sendDisplayList())
	awaitDisplayList(t, ch, "no initial display list")

	c.displays = c.displays[1:2]
	ch = readDisplayListAsync(t, client)
	s.lastDisplayCheck = time.Time{}
	require.NoError(t, s.recheckDisplays())
	_, ids := awaitDisplayList(t, ch, "no display list after dropping to one display")
	assert.Equal(t, []DisplayID{7}, ids, "the client is told only one display is left")
}

func TestMapPointerToDisplay(t *testing.T) {
	right := Display{X: 1920, Y: 0, Width: 1280, Height: 1024}
	tests := []struct {
		name           string
		px, py, sw, sh int
		d              Display
		wantX, wantY   int
	}{
		{"whole root 1:1", 100, 50, 3200, 1080, Display{Width: 3200, Height: 1080}, 100, 50},
		{"origin of right monitor", 0, 0, 1280, 1024, right, 1920, 0},
		{"far corner of right monitor", 1279, 1023, 1280, 1024, right, 3199, 1023},
		{"client framebuffer scaled", 639, 511, 640, 512, right, 3198, 1022},
		{"past the far edge stays on the display", 1280, 1024, 1280, 1024, right, 3199, 1023},
		{"before the origin stays on the display", -5, -5, 1280, 1024, right, 1920, 0},
		{"negative origin", 10, 10, 100, 100, Display{X: -100, Y: -50, Width: 100, Height: 100}, -90, -40},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			x, y := mapPointerToDisplay(tc.px, tc.py, tc.sw, tc.sh, tc.d)
			assert.Equal(t, tc.wantX, x, "x")
			assert.Equal(t, tc.wantY, y, "y")
		})
	}
}

// IDs use all four bytes on the wire, as Windows fallback monitor IDs do.
func TestSelectDisplayWideID(t *testing.T) {
	c := &fakeDisplayCapturer{
		displays: []Display{
			{ID: 0x10000, Width: 1920, Height: 1080, Primary: true},
			{ID: 0x10001, X: 1920, Width: 1280, Height: 1024},
		},
		def: 0x10000,
	}
	s, client := pipeSession(t, c, &fakePointerInjector{})
	s.openInitialView()
	writeSelect(client, 0x10001)
	require.NoError(t, s.handleSelectDisplay())
	require.NoError(t, s.applyPendingDisplay())
	assert.Equal(t, DisplayID(0x10001), s.view.DisplayID(), "view shows the requested display")
}

// Selecting the display already shown is not a switch: it must not hold off
// a real switch right after it.
func TestSelectDisplayShownDoesNotThrottle(t *testing.T) {
	c := twoMonitors()
	s, client := pipeSession(t, c, &fakePointerInjector{})
	s.openInitialView()

	writeSelect(client, 7)
	require.NoError(t, s.handleSelectDisplay())
	require.NoError(t, s.applyPendingDisplay())
	writeSelect(client, 9)
	require.NoError(t, s.handleSelectDisplay())
	require.NoError(t, s.applyPendingDisplay())
	assert.Equal(t, DisplayID(9), s.view.DisplayID(), "switch right after a no-op select applies")
	assert.Equal(t, 2, c.opened, "the no-op select opens no view")
}

// A display too large for the framebuffer limit is refused: the session
// keeps the view it has instead of capturing into a buffer of the old size.
func TestSelectDisplayOverLimitKeepsView(t *testing.T) {
	c := twoMonitors()
	c.displays = append(c.displays, Display{ID: 11, X: 3200, Width: maxFramebufferDim + 1, Height: 1080})
	s, client := pipeSession(t, c, &fakePointerInjector{})
	s.openInitialView()

	writeSelect(client, 11)
	require.NoError(t, s.handleSelectDisplay())
	require.NoError(t, s.applyPendingDisplay())
	assert.Equal(t, DisplayID(7), s.view.DisplayID(), "view unchanged")
	assert.Equal(t, c.opened, c.released+1, "the refused view is released")
	assert.True(t, s.selectErrorLogged, "refusal is reported")
}

// A default display too large for the framebuffer limit leaves the session
// on the capturer, whose size the server already checked.
func TestOpenInitialViewOverLimitUsesCapturer(t *testing.T) {
	c := &fakeDisplayCapturer{
		displays: []Display{
			{ID: 1, Width: maxFramebufferDim + 1, Height: 1080, Primary: true},
			{ID: 2, Width: 1920, Height: 1080},
		},
		def: 1,
	}
	s, _ := pipeSession(t, c, &fakePointerInjector{})
	s.serverW, s.serverH = 100, 100
	s.openInitialView()
	assert.Nil(t, s.view, "no view of the oversized display")
	assert.Equal(t, 100, s.serverW, "framebuffer size unchanged")
	assert.Equal(t, 1, c.released, "the refused view is released")
}

// A client that drops the display list and opts in again gets the current
// list, even when the layout changed while it was not told.
func TestDisplayListResentAfterReOptIn(t *testing.T) {
	c := twoMonitors()
	s, client := pipeSession(t, c, &fakePointerInjector{})
	s.openInitialView()

	setEncodings := func(encs ...int32) {
		msg := []byte{0, 0, byte(len(encs))}
		for _, e := range encs {
			msg = binary.BigEndian.AppendUint32(msg, uint32(e))
		}
		go func() { _, _ = client.Write(msg) }()
		require.NoError(t, s.handleSetEncodings())
	}

	ch := readDisplayListAsync(t, client)
	setEncodings(pseudoEncNetbirdDisplayList)
	awaitDisplayList(t, ch, "no display list after opt-in")

	setEncodings(encRaw)
	c.displays = append(c.displays, Display{ID: 11, X: 3200, Width: 1920, Height: 1080})
	s.lastDisplayCheck = time.Time{}
	require.NoError(t, s.recheckDisplays())

	ch = readDisplayListAsync(t, client)
	setEncodings(pseudoEncNetbirdDisplayList)
	_, ids := awaitDisplayList(t, ch, "no display list after opting in again")
	assert.Equal(t, []DisplayID{0, 7, 9, 11}, ids, "the list carries the layout as it is now")
}

// The portal may not report a monitor's size. Pointer input must still go
// to that monitor, not across the desktop.
func TestPointerOnDisplayOfUnknownSize(t *testing.T) {
	c := &fakeDisplayCapturer{
		displays: []Display{{ID: 57, Width: 1280, Height: 800}, {ID: 58}},
		def:      57,
	}
	inj := &fakePointerInjector{}
	s, client := pipeSession(t, c, inj)
	s.openInitialView()
	writeSelect(client, 58)
	require.NoError(t, s.handleSelectDisplay())
	require.NoError(t, s.applyPendingDisplay())

	sendPointer(t, s, client, 1, 1)
	assert.Equal(t, 1, inj.events, "event placed on a display")
	assert.Equal(t, DisplayID(58), inj.display.ID, "event placed on the selected monitor")
	assert.Equal(t, 0, inj.desktopEvents, "no event across the desktop")
}

// Without a view the session shows the capturer's own frame, so pointer
// input spans the whole desktop even once the display list is known. The
// recheck then opens the default display and input follows it.
func TestPointerWithoutViewSpansDesktop(t *testing.T) {
	c := twoMonitors()
	c.failView = map[DisplayID]bool{7: true}
	inj := &fakePointerInjector{}
	s, client := pipeSession(t, c, inj)
	s.openInitialView()
	require.Nil(t, s.view, "the default display cannot be opened")

	require.NoError(t, s.sendDisplayList())
	sendPointer(t, s, client, 5, 5)
	assert.Equal(t, 1, inj.desktopEvents, "event placed across the desktop")
	assert.Equal(t, 0, inj.events, "no event on the primary monitor")

	c.failView = nil
	s.lastDisplayCheck = time.Time{}
	require.NoError(t, s.recheckDisplays())
	require.NotNil(t, s.view, "the recheck opens the default display")
	assert.Equal(t, DisplayID(7), s.view.DisplayID(), "view shows the default display")
	sendPointer(t, s, client, 5, 5)
	assert.Equal(t, 1, inj.events, "event placed on the default display")
}

// The shown display goes away and the default display cannot be opened:
// pointer input is dropped instead of landing in the vanished rectangle.
func TestPointerBlockedWhileDisplayGone(t *testing.T) {
	c := twoMonitors()
	inj := &fakePointerInjector{}
	s, client := pipeSession(t, c, inj)
	s.openInitialView()
	writeSelect(client, 9)
	require.NoError(t, s.handleSelectDisplay())
	require.NoError(t, s.applyPendingDisplay())

	c.displays = c.displays[:2]
	c.failView = map[DisplayID]bool{7: true}
	s.lastDisplayCheck = time.Time{}
	require.NoError(t, s.recheckDisplays())
	require.Equal(t, DisplayID(9), s.view.DisplayID(), "the fallback failed")

	sendPointer(t, s, client, 5, 5)
	assert.Equal(t, 0, inj.events+inj.desktopEvents, "no pointer event while the display is gone")

	c.failView = nil
	s.lastDisplayCheck = time.Time{}
	require.NoError(t, s.recheckDisplays())
	require.Equal(t, DisplayID(7), s.view.DisplayID(), "the fallback succeeds later")
	sendPointer(t, s, client, 5, 5)
	assert.Equal(t, 1, inj.events, "pointer input resumes on the default display")
}

// The release on disconnect replays the last event where it was placed, not
// on a display the session switched to afterwards.
func TestReleaseStickyInputUsesLastEventDisplay(t *testing.T) {
	c := twoMonitors()
	inj := &fakePointerInjector{}
	s, client := pipeSession(t, c, inj)
	s.openInitialView()
	s.serverW, s.serverH = 1920, 1080
	sendPointer(t, s, client, 100, 200)

	writeSelect(client, 9)
	require.NoError(t, s.handleSelectDisplay())
	require.NoError(t, s.applyPendingDisplay())
	s.serverW, s.serverH = 1280, 1024

	s.releaseStickyInput()
	assert.Equal(t, DisplayID(7), inj.display.ID, "release lands on the display of the last event")
	assert.Equal(t, [4]int{100, 200, 1920, 1080}, [4]int{inj.lastX, inj.lastY, inj.lastW, inj.lastH},
		"release uses the last event's position and framebuffer size")
}

// Without any pointer event no button can be held, so disconnect sends no
// pointer event that would warp the cursor.
func TestReleaseStickyInputWithoutPointerEvent(t *testing.T) {
	inj := &fakePointerInjector{}
	s, _ := pipeSession(t, twoMonitors(), inj)
	s.openInitialView()
	s.releaseStickyInput()
	assert.Equal(t, 0, inj.events+inj.desktopEvents, "no pointer event")
}

// The new view's cursor source counts its own serials and failures, so a
// switch starts both over.
func TestSwitchViewResetsCursorState(t *testing.T) {
	c := twoMonitors()
	s, client := pipeSession(t, c, &fakePointerInjector{})
	s.openInitialView()
	s.lastCursorSerial = 1
	s.cursorSourceFailed = true
	s.cursorSourceFailures = cursorSourceFailureLimit

	writeSelect(client, 9)
	require.NoError(t, s.handleSelectDisplay())
	require.NoError(t, s.applyPendingDisplay())
	assert.Zero(t, s.lastCursorSerial, "the next sprite is sent whatever its serial")
	assert.False(t, s.cursorSourceFailed, "the new source is sampled")
	assert.Zero(t, s.cursorSourceFailures, "failures start over")
}

// wideDesktop is a capturer whose own frame is the whole desktop, wider
// than the framebuffer limit, while each monitor fits.
type wideDesktop struct{ *fakeDisplayCapturer }

func (w wideDesktop) Width() int  { return 3 * 3840 }
func (w wideDesktop) Height() int { return 2160 }

// The size a session is admitted with is that of the display it starts on,
// so three 4K monitors side by side are served one at a time.
func TestInitialViewSizeIsTheDefaultDisplays(t *testing.T) {
	c := wideDesktop{&fakeDisplayCapturer{
		displays: []Display{
			{ID: 1, Width: 3840, Height: 2160},
			{ID: 2, X: 3840, Width: 3840, Height: 2160, Primary: true},
			{ID: 3, X: 7680, Width: 3840, Height: 2160},
		},
		def: 2,
	}}
	view, displays, w, h := initialView(c, log.WithField("test", t.Name()))
	require.NotNil(t, view, "the default display opens")
	assert.Equal(t, DisplayID(2), view.DisplayID(), "view shows the default display")
	assert.Len(t, displays, 3, "the display list comes along")
	assert.Equal(t, [2]int{3840, 2160}, [2]int{w, h}, "size is the default display's")

	c.failView = map[DisplayID]bool{2: true}
	view, _, w, h = initialView(c, log.WithField("test", t.Name()))
	assert.Nil(t, view, "no view when the default display cannot open")
	assert.Equal(t, [2]int{3 * 3840, 2160}, [2]int{w, h}, "size falls back to the capturer's")
}

// A request for the display still shown, arriving while a switch away from
// it is still opening, is a real request: the session ends up back on it.
func TestSelectDisplayDuringSwitchIsKept(t *testing.T) {
	c := twoMonitors()
	s, client := pipeSession(t, c, &fakePointerInjector{})
	s.openInitialView()

	writeSelect(client, 9)
	require.NoError(t, s.handleSelectDisplay())
	c.onView = func(id DisplayID) {
		if id != 9 {
			return
		}
		// The viewer changes its mind while display 9 opens.
		s.lastDisplaySelect = time.Time{}
		writeSelect(client, 7)
		require.NoError(t, s.handleSelectDisplay())
	}
	require.NoError(t, s.applyPendingDisplay())
	require.Equal(t, DisplayID(9), s.view.DisplayID(), "the first switch completes")

	require.NoError(t, s.applyPendingDisplay())
	assert.Equal(t, DisplayID(7), s.view.DisplayID(), "the request made during the switch applies next")
}

// A repeated request for a display whose first open fails stays pending, so
// the encoder retries it instead of dropping it with the failed attempt.
func TestSelectSameDisplayDuringFailedSwitchIsRetried(t *testing.T) {
	c := twoMonitors()
	s, client := pipeSession(t, c, &fakePointerInjector{})
	s.openInitialView()

	writeSelect(client, 9)
	require.NoError(t, s.handleSelectDisplay())
	c.failView = map[DisplayID]bool{9: true}
	c.onView = func(id DisplayID) {
		c.onView = nil
		// The viewer asks for display 9 again while the first open runs.
		s.lastDisplaySelect = time.Time{}
		writeSelect(client, 9)
		require.NoError(t, s.handleSelectDisplay())
	}
	require.NoError(t, s.applyPendingDisplay())
	require.Equal(t, DisplayID(7), s.view.DisplayID(), "the failed open keeps the current view")

	c.failView = nil
	require.NoError(t, s.applyPendingDisplay())
	assert.Equal(t, DisplayID(9), s.view.DisplayID(), "the repeated request is retried")
}

// A display list that could not be built when the client opted in goes out
// at the next recheck, even though the layout did not change.
func TestDisplayListRetriedAfterListError(t *testing.T) {
	c := twoMonitors()
	s, client := pipeSession(t, c, &fakePointerInjector{})
	s.openInitialView()
	// The layout is applied before the client opts in, as a recheck would.
	require.NoError(t, s.sendDisplayList())
	s.clientSupportsDisplayList = true

	c.listErr = errors.New("enumeration failed")
	require.NoError(t, s.sendDisplayList())

	c.listErr = nil
	ch := readDisplayListAsync(t, client)
	s.lastDisplayCheck = time.Time{}
	require.NoError(t, s.recheckDisplays())
	_, ids := awaitDisplayList(t, ch, "no display list after the failed attempt")
	assert.Equal(t, []DisplayID{0, 7, 9}, ids, "the pending list goes out")
}

// While pointer input is blocked, a button release still reaches the
// injector, at the last event's position and display, and nothing else does.
func TestBlockedPointerStillReleasesButtons(t *testing.T) {
	c := twoMonitors()
	inj := &fakePointerInjector{}
	s, client := pipeSession(t, c, inj)
	s.openInitialView()
	s.serverW, s.serverH = 1920, 1080
	sendPointerMask(t, s, client, 0x01, 100, 200)
	require.Equal(t, 1, inj.events)

	s.pointToDisplay(c.displays, 42, true)
	sendPointerMask(t, s, client, 0x05, 300, 300)
	assert.Equal(t, 1, inj.events, "motion and a new press are dropped")

	sendPointerMask(t, s, client, 0x00, 300, 300)
	assert.Equal(t, 2, inj.events, "the release is injected")
	assert.Equal(t, uint16(0), inj.lastMask, "left button released")
	assert.Equal(t, [2]int{100, 200}, [2]int{inj.lastX, inj.lastY}, "release at the last position, no motion")
	assert.Equal(t, DisplayID(7), inj.display.ID, "release on the last event's display")

	sendPointerMask(t, s, client, 0x00, 400, 400)
	assert.Equal(t, 2, inj.events, "nothing more once no button is held")
}

// A wheel bit in the last event is not held state: while input is blocked,
// an event keeping that bit set must not replay a scroll step.
func TestBlockedPointerDropsWheelSteps(t *testing.T) {
	c := twoMonitors()
	inj := &fakePointerInjector{}
	s, client := pipeSession(t, c, inj)
	s.openInitialView()
	s.serverW, s.serverH = 1920, 1080
	sendPointerMask(t, s, client, 0x09, 100, 200)
	require.Equal(t, 1, inj.events)

	s.pointToDisplay(c.displays, 42, true)
	sendPointerMask(t, s, client, 0x08, 100, 200)
	assert.Equal(t, 2, inj.events, "the left button release is injected")
	assert.Equal(t, uint16(0), inj.lastMask, "the release carries no wheel bit")

	sendPointerMask(t, s, client, 0x08, 100, 200)
	assert.Equal(t, 2, inj.events, "a wheel step alone is dropped")
}

func TestCapDisplaysKeepsTheCurrentDisplay(t *testing.T) {
	var all []Display
	for i := 1; i <= maxAdvertisedDisplays+5; i++ {
		all = append(all, Display{ID: DisplayID(i)})
	}

	within := capDisplays(all, 3)
	require.Len(t, within, maxAdvertisedDisplays)
	assert.Equal(t, DisplayID(maxAdvertisedDisplays), within[len(within)-1].ID, "order is kept when the current display fits")

	past := capDisplays(all, DisplayID(maxAdvertisedDisplays+3))
	require.Len(t, past, maxAdvertisedDisplays)
	assert.Equal(t, DisplayID(maxAdvertisedDisplays+3), past[len(past)-1].ID, "a current display past the cap takes the last slot")
	assert.Equal(t, DisplayID(1), past[0].ID)
}

// Only the DesktopSize encoding is sent, so a client that offers just the
// extended form cannot be switched to a display of another size.
func TestCanResizeToNeedsDesktopSize(t *testing.T) {
	s := &session{serverW: 1920, serverH: 1080}
	assert.True(t, s.canResizeTo(1920, 1080), "same size needs no resize")
	assert.False(t, s.canResizeTo(1280, 1024))
	s.clientSupportsExtendedDesktopSize = true
	assert.False(t, s.canResizeTo(1280, 1024), "the extended form is not sent")
	s.clientSupportsDesktopSize = true
	assert.True(t, s.canResizeTo(1280, 1024))
}

func TestEncodeDisplayListBodyNamesAreUTF8(t *testing.T) {
	got := encodeDisplayListBody([]Display{{ID: 1, Name: "bad\xc9name", Width: 1, Height: 1}}, 1)
	assert.True(t, utf8.Valid(got[len(got)-len("badÉname")-8:]), "a short invalid name is repaired")
	assert.Contains(t, string(got), "badÉname", "the stray byte is read as Latin-1")
}

func TestDisplayNameUTF8(t *testing.T) {
	assert.Equal(t, "Écran", displayNameUTF8("\xc9cran"), "a Latin-1 name is converted, not stripped")
	assert.Equal(t, "Écran", displayNameUTF8("Écran"), "a UTF-8 name is kept")
	long := strings.Repeat("é", 200)
	got := displayNameUTF8(long)
	assert.LessOrEqual(t, len(got), maxDisplayNameLen, "a long name is cut to the wire limit")
	assert.True(t, utf8.ValidString(got), "the cut does not split a character")
}
