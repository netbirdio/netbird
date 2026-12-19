//go:build linux && !android

package server

import (
	"errors"
	"image"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/vnc/pipewire"
	"github.com/netbirdio/netbird/client/vnc/portal"
)

func TestPortalDisplaysNumbersStreams(t *testing.T) {
	got := portalDisplays([]portal.Stream{
		{NodeID: 57, Width: 1280, Height: 800},
		{NodeID: 58, X: 1280, Y: -100, Width: 1920, Height: 1080},
	})
	want := []Display{
		{ID: 57, Name: "Monitor 1", Width: 1280, Height: 800},
		{ID: 58, Name: "Monitor 2", X: 1280, Y: -100, Width: 1920, Height: 1080},
	}
	assert.Equal(t, want, got, "one display per stream, keyed by node")
	assert.True(t, portalHasStream([]portal.Stream{{NodeID: 3}}, 3), "known node")
	assert.False(t, portalHasStream([]portal.Stream{{NodeID: 3}}, 4), "unknown node")
}

// Each monitor keeps its own picture: a view of the second monitor reads
// its stream while the capturer's own methods keep reading the first.
func TestPortalViewsReadTheirOwnStream(t *testing.T) {
	c, first := newTestPortalCapturer()
	second := newPortalStream(2)
	second.views = 1
	c.streams[2] = second
	firstView := &portalView{c: c, ps: first}
	secondView := &portalView{c: c, ps: second}

	first.onFrame(pipewire.Frame{Width: 1, Height: 1, Stride: 4, Format: pipewire.FormatRGBx, Data: []byte{1, 2, 3, 0}})
	second.onFrame(pipewire.Frame{Width: 2, Height: 1, Stride: 8, Format: pipewire.FormatRGBx, Data: []byte{10, 20, 30, 0, 40, 50, 60, 0}})

	assert.Equal(t, 1, c.Width(), "the capturer reads the first monitor")
	assert.Equal(t, 1, firstView.Width(), "first view reads the first monitor")
	assert.Equal(t, 2, secondView.Width(), "second view reads its own monitor")
	assert.Equal(t, DisplayID(2), secondView.DisplayID(), "view reports its node")

	want := []byte{10, 20, 30, 0xff, 40, 50, 60, 0xff}
	img, err := secondView.Capture()
	require.NoError(t, err)
	assert.Equal(t, want, img.Pix, "Capture returns the second monitor's pixels")
	dst := image.NewRGBA(image.Rect(0, 0, 2, 1))
	require.NoError(t, secondView.CaptureInto(dst))
	assert.Equal(t, want, dst.Pix, "CaptureInto returns the second monitor's pixels")

	img, err = firstView.Capture()
	require.NoError(t, err)
	assert.Equal(t, []byte{1, 2, 3, 0xff}, img.Pix, "the first view keeps the first monitor's pixels")
}

// A monitor other than the first whose stream ends, as when it is
// unplugged, leaves the display list, is not handed to new viewers, and
// stops serving its last frame. It stays gone after its last view closes.
func TestPortalEndedStreamIsDropped(t *testing.T) {
	c, _ := newTestPortalCapturer()
	second := newPortalStream(2)
	done := make(chan struct{})
	second.done = done
	second.views = 1
	c.streams[2] = second
	second.onFrame(pipewire.Frame{Width: 1, Height: 1, Stride: 4, Format: pipewire.FormatRGBx, Data: make([]byte, 4)})
	view := &portalView{c: c, ps: second}
	granted := func() []portal.Stream { return []portal.Stream{{NodeID: 1}, {NodeID: 2}} }

	assert.Len(t, c.liveStreams(granted()), 2, "a live stream is listed")
	_, err := view.Capture()
	require.NoError(t, err, "a live stream serves its frame")

	close(done)
	assert.Equal(t, []portal.Stream{{NodeID: 1}}, c.liveStreams(granted()), "the ended monitor leaves the list")
	_, err = view.Capture()
	assert.Error(t, err, "the last frame of an ended stream is not served")
	ps, ok, err := c.claimStream(2)
	assert.False(t, ok, "an ended stream is not handed out")
	assert.Nil(t, ps, "no stream for an ended monitor")
	assert.Error(t, err, "claiming an ended stream fails")

	view.Release()
	assert.NotContains(t, c.streams, uint32(2), "the last view closes the ended stream")
	assert.Equal(t, []portal.Stream{{NodeID: 1}}, c.liveStreams(granted()), "the monitor stays off the list")
	_, _, err = c.claimStream(2)
	assert.Error(t, err, "the monitor is not reopened")
}

// A stream whose connection failed before it delivered a frame says nothing
// about the monitor, so the monitor stays listed and can be tried again.
func TestPortalStreamEndedBeforeAFrameDoesNotRemoveTheMonitor(t *testing.T) {
	c, _ := newTestPortalCapturer()
	second := newPortalStream(2)
	done := make(chan struct{})
	second.done = done
	second.views = 1
	c.streams[2] = second
	close(done)
	granted := []portal.Stream{{NodeID: 1}, {NodeID: 2}}

	(&portalView{c: c, ps: second}).Release()

	assert.NotContains(t, c.streams, uint32(2), "the failed stream is closed with its last view")
	assert.Len(t, c.liveStreams(granted), 2, "the monitor stays on the list")
	_, ok, err := c.claimStream(2)
	assert.False(t, ok)
	assert.NoError(t, err, "the monitor can be opened again")
}

// A stream's views share one termination waiter, however often viewers
// switch to it.
func TestPortalViewsShareTheEndedChannel(t *testing.T) {
	c, _ := newTestPortalCapturer()
	c.session = &portal.Session{}
	second := newPortalStream(2)
	done := make(chan struct{})
	second.done = done
	a, b := &portalView{c: c, ps: second}, &portalView{c: c, ps: second}

	ended := a.endedCh()
	assert.Equal(t, ended, b.endedCh(), "views of one stream share the channel")
	close(done)
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("ended channel not closed after the stream ended")
	}
}

// The stream of a monitor other than the first closes with its last view;
// the first monitor's stream stays for the capturer itself.
func TestPortalReleaseClosesOnlyUnviewedExtraStreams(t *testing.T) {
	c, first := newTestPortalCapturer()
	first.views = 1
	second := newPortalStream(2)
	second.views = 2
	c.streams[2] = second

	a, b := &portalView{c: c, ps: second}, &portalView{c: c, ps: second}
	a.Release()
	a.Release()
	assert.Contains(t, c.streams, uint32(2), "a second view keeps the stream, a repeated release counts once")
	b.Release()
	assert.NotContains(t, c.streams, uint32(2), "the last view closes the extra stream")

	(&portalView{c: c, ps: first}).Release()
	assert.Contains(t, c.streams, uint32(1), "the first monitor's stream stays open")
}

func TestPortalPointerOnDisplayUsesItsNodeAndSize(t *testing.T) {
	f := &fakePortal{
		stream:  portal.Stream{NodeID: 57, Width: 1280, Height: 800},
		streams: []portal.Stream{{NodeID: 57}, {NodeID: 58}},
	}
	p := &PortalInjector{session: f}
	p.InjectPointerOnDisplay(0, 480, 270, 960, 540, Display{ID: 58, Width: 1920, Height: 1080})
	require.Len(t, f.motions, 1)
	assert.Equal(t, [2]float64{960, 540}, f.motions[0], "scaled to the display's logical size")
	assert.Equal(t, []uint32{58}, f.nodes, "motion names the display's node")
}

// A viewer still holding a view of a replaced portal session sends the node of
// that session. Its motion and buttons are dropped, not applied to this one.
func TestPortalPointerDropsANodeOfAnotherSession(t *testing.T) {
	f := &fakePortal{stream: portal.Stream{NodeID: 57, Width: 1280, Height: 800}}
	p := &PortalInjector{session: f}
	p.InjectPointerOnDisplay(1, 10, 10, 960, 540, Display{ID: 58, Width: 1920, Height: 1080})
	assert.Empty(t, f.motions, "no motion to a node this session did not grant")
	assert.Empty(t, f.buttons, "no button press either")
}

// A view of the first monitor ends with its portal session, and the lazy
// capturer stops handing out a session that ended, so a display recheck
// opens the next view on the replacement session instead of the dead one.
func TestPortalViewEndsWithItsSession(t *testing.T) {
	c, first := newTestPortalCapturer()
	ended := make(chan struct{})
	c.doneOnce.Do(func() { c.done = ended })
	v := &portalView{c: c, ps: first}
	lazy := &LazyPortalCapturer{portal: &lazyPortal{capturer: c}}

	assert.False(t, v.Ended(), "a view of a live session has not ended")
	assert.Same(t, c, lazy.liveSession(), "a live session is handed out")

	close(ended)
	assert.True(t, v.Ended(), "the view ends with its session")
	assert.Nil(t, lazy.liveSession(), "an ended session is not handed out")
}

// A press whose motion failed is not sent and not remembered as held, so the
// next event with the button still down delivers the press.
func TestPortalPressAfterFailedMotionIsDeliveredLater(t *testing.T) {
	f := &fakePortal{stream: portal.Stream{NodeID: 57, Width: 100, Height: 100}, motionErr: errors.New("no motion")}
	p := &PortalInjector{session: f}
	d := Display{ID: 57, Width: 100, Height: 100}

	p.InjectPointerOnDisplay(1, 10, 10, 100, 100, d)
	assert.Empty(t, f.buttons, "a press whose motion failed is not sent")

	f.motionErr = nil
	p.InjectPointerOnDisplay(1, 11, 10, 100, 100, d)
	assert.Equal(t, [][2]int32{{int32(portalButtons[0].code), 1}}, f.buttons, "the press goes out once motion works")
}
