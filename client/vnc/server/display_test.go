//go:build !js && !ios && !android

package server

import (
	"encoding/binary"
	"image"
	"io"
	"net"
	"strings"
	"testing"
	"time"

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
	return f.displays, f.def, nil
}

func (f *fakeDisplayCapturer) ViewDisplay(id DisplayID) (displayView, error) {
	if _, ok := findDisplay(f.displays, id); !ok {
		return nil, errUnknownDisplay
	}
	f.opened++
	return &fakeDisplayView{c: f, id: id}, nil
}

// fakeDisplayView shows one display of a fakeDisplayCapturer.
type fakeDisplayView struct {
	c  *fakeDisplayCapturer
	id DisplayID
}

func (v *fakeDisplayView) Width() int           { return v.c.lookup(v.id).Width }
func (v *fakeDisplayView) Height() int          { return v.c.lookup(v.id).Height }
func (v *fakeDisplayView) DisplayID() DisplayID { return v.id }
func (v *fakeDisplayView) Release()             { v.c.released++ }
func (v *fakeDisplayView) Capture() (*image.RGBA, error) {
	return image.NewRGBA(image.Rect(0, 0, v.Width(), v.Height())), nil
}

// fakePointerInjector records the display each pointer event was placed on.
type fakePointerInjector struct {
	InputInjector
	display Display
	events  int
}

func (f *fakePointerInjector) InjectPointerOnDisplay(_ uint16, _, _, _, _ int, d Display) {
	f.display = d
	f.events++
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
func writeSelect(client net.Conn, id byte) {
	go func() { _, _ = client.Write([]byte{0, 0, 0, 0, 0, 0, id}) }()
}

// sendPointer runs one PointerEvent at x, y through the session.
func sendPointer(t *testing.T, s *session, client net.Conn, x, y uint16) {
	t.Helper()
	msg := []byte{0, byte(x >> 8), byte(x), byte(y >> 8), byte(y)}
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
		{"client framebuffer scaled", 640, 512, 640, 512, right, 3200, 1024},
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
