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

// fakeDisplayCapturer offers a fixed display list and records selections.
type fakeDisplayCapturer struct {
	displays []Display
	cur      DisplayID
}

func (f *fakeDisplayCapturer) Width() int  { return f.selected().Width }
func (f *fakeDisplayCapturer) Height() int { return f.selected().Height }
func (f *fakeDisplayCapturer) Capture() (*image.RGBA, error) {
	return image.NewRGBA(image.Rect(0, 0, f.Width(), f.Height())), nil
}

func (f *fakeDisplayCapturer) selected() Display {
	for _, d := range f.displays {
		if d.ID == f.cur {
			return d
		}
	}
	return Display{}
}

func (f *fakeDisplayCapturer) Displays() ([]Display, DisplayID, error) {
	return f.displays, f.cur, nil
}

func (f *fakeDisplayCapturer) SelectDisplay(id DisplayID) error {
	for _, d := range f.displays {
		if d.ID == id {
			f.cur = id
			return nil
		}
	}
	return errUnknownDisplay
}

// fakePointerInjector records the display handed to SetPointerDisplay.
type fakePointerInjector struct {
	InputInjector
	display Display
	set     int
}

func (f *fakePointerInjector) SetPointerDisplay(d Display) {
	f.display = d
	f.set++
}

func twoMonitors() *fakeDisplayCapturer {
	return &fakeDisplayCapturer{
		displays: []Display{
			{ID: DisplayAll, Name: "All displays", Width: 3840, Height: 1080},
			{ID: 7, Name: "DP-1", Width: 1920, Height: 1080, Primary: true},
			{ID: 9, Name: "HDMI-1", X: 1920, Width: 1920, Height: 1080},
		},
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

func TestSelectDisplaySwitchesCapturerAndInjector(t *testing.T) {
	c := twoMonitors()
	inj := &fakePointerInjector{}
	s, client := pipeSession(t, c, inj)
	s.clientSupportsDisplayList = true

	go func() {
		msg := []byte{0, 0, 0, 0, 0, 0, 9}
		_, _ = client.Write(msg)
	}()
	listCh := make(chan [2]any, 1)
	go func() {
		cur, ids := readDisplayList(t, client)
		listCh <- [2]any{cur, ids}
	}()

	require.NoError(t, s.handleSelectDisplay())

	assert.Equal(t, DisplayID(9), c.cur, "capturer must switch to the requested display")
	assert.Equal(t, 1920, c.Width(), "framebuffer width follows the selected display")
	assert.Equal(t, 1, inj.set, "injector must be told about the new display")
	assert.Equal(t, 1920, inj.display.X, "injector gets the selected display's origin")

	select {
	case got := <-listCh:
		assert.Equal(t, DisplayID(9), got[0], "list reports the new selection")
		assert.Equal(t, []DisplayID{0, 7, 9}, got[1], "list carries every display")
	case <-time.After(2 * time.Second):
		t.Fatal("no display list after switch")
	}
}

func TestSelectDisplayUnknownIDKeepsSession(t *testing.T) {
	c := twoMonitors()
	inj := &fakePointerInjector{}
	s, client := pipeSession(t, c, inj)
	s.clientSupportsDisplayList = true

	go func() { _, _ = client.Write([]byte{0, 0, 0, 0, 0, 0, 42}) }()
	require.NoError(t, s.handleSelectDisplay(), "unknown ID must not end the session")
	assert.Equal(t, DisplayAll, c.cur, "selection unchanged")
	assert.Equal(t, 0, inj.set, "injector untouched")
}

func TestSelectDisplayIgnoredForViewOnly(t *testing.T) {
	// The selection is shared by every session on the desktop, so a viewer
	// limited to watching must not change what the others see.
	c := twoMonitors()
	inj := &fakePointerInjector{}
	s, client := pipeSession(t, c, inj)
	s.clientSupportsDisplayList = true
	s.viewOnly = true

	go func() { _, _ = client.Write([]byte{0, 0, 0, 0, 0, 0, 9}) }()
	require.NoError(t, s.handleSelectDisplay())
	assert.Equal(t, DisplayAll, c.cur, "view-only session must not switch the display")
	assert.Equal(t, 0, inj.set, "injector untouched")
}

func TestSelectDisplayThrottled(t *testing.T) {
	// A second select right after the first is dropped: each switch rebuilds
	// capture for every viewer of the desktop.
	c := twoMonitors()
	s, client := pipeSession(t, c, &fakePointerInjector{})

	go func() {
		_, _ = client.Write([]byte{0, 0, 0, 0, 0, 0, 9})
		_, _ = client.Write([]byte{0, 0, 0, 0, 0, 0, 7})
	}()
	require.NoError(t, s.handleSelectDisplay())
	require.Equal(t, DisplayID(9), c.cur, "first select applies")
	require.NoError(t, s.handleSelectDisplay())
	assert.Equal(t, DisplayID(9), c.cur, "select within the minimum interval is dropped")

	s.lastDisplaySelect = time.Now().Add(-displaySelectMinInterval)
	go func() { _, _ = client.Write([]byte{0, 0, 0, 0, 0, 0, 7}) }()
	require.NoError(t, s.handleSelectDisplay())
	assert.Equal(t, DisplayID(7), c.cur, "select after the interval applies")
}

func TestSelectDisplayWithoutSelectorIsIgnored(t *testing.T) {
	s, client := pipeSession(t, &testCapturer{}, &fakePointerInjector{})
	go func() { _, _ = client.Write([]byte{0, 0, 0, 0, 0, 0, 1}) }()
	assert.NoError(t, s.handleSelectDisplay())
}

func TestDisplayListOnlyAfterOptIn(t *testing.T) {
	c := twoMonitors()
	s, client := pipeSession(t, c, &fakePointerInjector{})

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
		assert.Equal(t, DisplayAll, cur, "initial selection")
	case <-time.After(2 * time.Second):
		t.Fatal("no display list after opt-in")
	}
}

func TestDisplayListNeedsTwoDisplays(t *testing.T) {
	c := &fakeDisplayCapturer{displays: []Display{{ID: 1, Width: 10, Height: 10}}, cur: 1}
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
func readDisplayListAsync(t *testing.T, r io.Reader) <-chan []DisplayID {
	t.Helper()
	ch := make(chan []DisplayID, 1)
	go func() {
		_, ids := readDisplayList(t, r)
		ch <- ids
	}()
	return ch
}

func awaitDisplayList(t *testing.T, ch <-chan []DisplayID, msg string) []DisplayID {
	t.Helper()
	select {
	case ids := <-ch:
		return ids
	case <-time.After(2 * time.Second):
		t.Fatal(msg)
		return nil
	}
}

// A monitor added beside the captured one keeps the framebuffer size, so the
// resize path never fires. The periodic recheck must still resend the list.
func TestRecheckDisplaysResendsOnSameSizeLayoutChange(t *testing.T) {
	c := twoMonitors()
	s, client := pipeSession(t, c, &fakePointerInjector{})
	s.clientSupportsDisplayList = true

	ch := readDisplayListAsync(t, client)
	require.NoError(t, s.sendDisplayList())
	awaitDisplayList(t, ch, "no initial display list")

	// Unchanged layout: the recheck writes nothing.
	s.lastDisplayCheck = time.Time{}
	require.NoError(t, s.recheckDisplays())

	c.displays = append(c.displays, Display{ID: 11, Name: "DP-2", X: 3840, Width: 1920, Height: 1080})
	// Within the interval the change is not looked at yet.
	s.lastDisplayCheck = time.Now()
	require.NoError(t, s.recheckDisplays())

	ch = readDisplayListAsync(t, client)
	s.lastDisplayCheck = time.Time{}
	require.NoError(t, s.recheckDisplays())
	ids := awaitDisplayList(t, ch, "no display list after the layout changed")
	assert.Equal(t, []DisplayID{0, 7, 9, 11}, ids, "the resent list carries the new monitor")
}

// Another viewer switching the shared capturer to a display of the same size
// leaves Width and Height alone. A session that never opted into the list
// must still move its pointer mapping to the new display.
func TestRecheckDisplaysMovesPointerWithoutOptIn(t *testing.T) {
	c := twoMonitors()
	c.cur = 7
	inj := &fakePointerInjector{}
	s, _ := pipeSession(t, c, inj)

	require.NoError(t, s.recheckDisplays())
	require.Equal(t, 0, inj.display.X, "pointer starts on DP-1")

	require.NoError(t, c.SelectDisplay(9))
	s.lastDisplayCheck = time.Time{}
	require.NoError(t, s.recheckDisplays())
	assert.Equal(t, 1920, inj.display.X, "pointer follows the switch to HDMI-1")
}

// Once a client was shown a choice, losing the second monitor must reach it
// as a one-entry list so it can drop the picker.
func TestDisplayListSentWhenDroppingToOneDisplay(t *testing.T) {
	c := twoMonitors()
	s, client := pipeSession(t, c, &fakePointerInjector{})
	s.clientSupportsDisplayList = true

	ch := readDisplayListAsync(t, client)
	require.NoError(t, s.sendDisplayList())
	awaitDisplayList(t, ch, "no initial display list")

	c.displays = c.displays[1:2]
	c.cur = 7
	ch = readDisplayListAsync(t, client)
	s.lastDisplayCheck = time.Time{}
	require.NoError(t, s.recheckDisplays())
	ids := awaitDisplayList(t, ch, "no display list after dropping to one display")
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
