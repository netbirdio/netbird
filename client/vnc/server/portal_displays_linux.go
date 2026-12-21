//go:build linux && !android

package server

import (
	"context"
	"errors"
	"fmt"
	"image"
	"slices"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/vnc/pipewire"
	"github.com/netbirdio/netbird/client/vnc/portal"
)

// portalOpenTimeout bounds the portal call that hands out a PipeWire socket
// for another monitor's stream.
const portalOpenTimeout = 10 * time.Second

// portalStream is one monitor's PipeWire stream and the latest frame and
// pointer it delivered.
//
// The compositor sends a frame only when something changes, so the latest one
// is kept and served for as long as the screen stays still.
type portalStream struct {
	node uint32
	// seq orders the streams opened by a capturer and failed marks that its
	// failed open has been counted, both guarded by the capturer's mu.
	seq    uint64
	failed bool
	// stream is nil only in tests. views counts the open views of the
	// monitor; both are guarded by the capturer's mu.
	stream *pipewire.Stream
	views  int
	// done is the stream's Done channel, nil without a stream.
	done <-chan struct{}
	// ended is closed when the stream can deliver no more frames, created
	// once so the views of one stream share a single waiter.
	endedOnce sync.Once
	ended     <-chan struct{}

	mu     sync.Mutex
	rgba   []byte
	width  int
	height int
	ready  chan struct{}
	once   sync.Once
	// cursor is the pointer the compositor last reported, kept apart from
	// the picture so the session can send it as a sprite or draw it in.
	cursor cursorState
}

func newPortalStream(node uint32) *portalStream {
	return &portalStream{node: node, ready: make(chan struct{})}
}

// onFrame is the stream's frame callback.
func (ps *portalStream) onFrame(f pipewire.Frame) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.updateCursorLocked(f.Cursor)
	if f.Data == nil {
		return
	}
	if f.Width != ps.width || f.Height != ps.height || len(ps.rgba) != f.Width*f.Height*4 {
		ps.width, ps.height = f.Width, f.Height
		ps.rgba = make([]byte, f.Width*f.Height*4)
	}
	convertFrame(ps.rgba, f)
	ps.once.Do(func() { close(ps.ready) })
}

// updateCursorLocked folds a frame's cursor report into the kept state. A frame
// without one means the compositor reports no pointer. A report without a new
// bitmap keeps the sprite already held for the same shape.
func (ps *portalStream) updateCursorLocked(rep *pipewire.Cursor) {
	if rep == nil {
		ps.cursor.visible = false
		return
	}
	if !ps.cursor.reported {
		ps.cursor.reported = true
		log.Debugf("portal: first cursor report on node %d: id %d at %d,%d, bitmap %v",
			ps.node, rep.ID, rep.X, rep.Y, rep.Sprite != nil)
	}
	ps.cursor.visible = true
	ps.cursor.x, ps.cursor.y = rep.X, rep.Y
	// A compositor sends a bitmap only when the shape changes, and may keep
	// the same id across shapes, so every bitmap is a new shape. The hotspot
	// belongs to the shape: Mutter zeroes it in position-only reports.
	if rep.Sprite != nil {
		ps.cursor.hotX, ps.cursor.hotY = rep.HotX, rep.HotY
		if ps.cursor.sprite == nil {
			log.Debugf("portal: first cursor sprite %dx%d", rep.Sprite.Rect.Dx(), rep.Sprite.Rect.Dy())
		}
		ps.cursor.sprite = rep.Sprite
		ps.cursor.serial++
	}
}

// size returns the frame size, zero before the first frame.
func (ps *portalStream) size() (int, int) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return ps.width, ps.height
}

// cursorSprite implements cursorSource. A hidden pointer is a nil sprite, not
// an error: the session counts errors towards giving up on the source for
// good.
func (ps *portalStream) cursorSprite() (*image.RGBA, int, int, uint64, error) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if !ps.cursor.visible {
		return nil, 0, 0, 0, nil
	}
	return ps.cursor.sprite, ps.cursor.hotX, ps.cursor.hotY, ps.cursor.serial, nil
}

// cursorPos implements cursorPositionSource.
func (ps *portalStream) cursorPos() (int, int, error) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return ps.cursor.x, ps.cursor.y, nil
}

// hasFrame reports whether the stream delivered a frame.
func (ps *portalStream) hasFrame() bool {
	select {
	case <-ps.ready:
		return true
	default:
		return false
	}
}

// waitFirstFrame waits for the stream's first frame, or until the channel
// ended returns closes. ended is only called when there is no frame yet.
func (ps *portalStream) waitFirstFrame(ended func() <-chan struct{}) error {
	select {
	case <-ps.ready:
		return nil
	default:
	}

	timer := time.NewTimer(firstFrameWait)
	defer timer.Stop()
	select {
	case <-ps.ready:
		return nil
	case <-ended():
		return ps.endedError()
	case <-timer.C:
		return errors.New("no frame from the compositor yet")
	}
}

func (ps *portalStream) endedError() error {
	if ps.stream != nil {
		if err := ps.stream.Err(); err != nil {
			return fmt.Errorf("screen capture ended: %w", err)
		}
	}
	return errors.New("screen sharing session ended")
}

// capture returns a copy of the latest frame.
func (ps *portalStream) capture(ended func() <-chan struct{}) (*image.RGBA, error) {
	if err := ps.waitFirstFrame(ended); err != nil {
		return nil, err
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	img := image.NewRGBA(image.Rect(0, 0, ps.width, ps.height))
	copy(img.Pix, ps.rgba)
	return img, nil
}

// captureInto copies the latest frame into dst, which must match its size.
func (ps *portalStream) captureInto(dst *image.RGBA, ended func() <-chan struct{}) error {
	if err := ps.waitFirstFrame(ended); err != nil {
		return err
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	b := dst.Bounds()
	if b.Dx() != ps.width || b.Dy() != ps.height {
		return fmt.Errorf("destination is %dx%d, frame is %dx%d", b.Dx(), b.Dy(), ps.width, ps.height)
	}
	rowLen := ps.width * 4
	for y := 0; y < ps.height; y++ {
		copy(dst.Pix[y*dst.Stride:y*dst.Stride+rowLen], ps.rgba[y*rowLen:(y+1)*rowLen])
	}
	return nil
}

// Displays reports the monitors the portal session grants, each identified
// by its PipeWire node, and the first one, which a new viewer starts on. A
// monitor whose stream ended is left out.
func (c *PortalCapturer) Displays() ([]Display, DisplayID, error) {
	return c.listedDisplays(c.session.Streams()), DisplayID(c.first), nil
}

// ViewDisplay returns a view of the monitor stream with the given node.
// Viewers of one monitor share its stream. A monitor other than the first
// gets a stream of its own on a fresh PipeWire socket, closed once nobody
// views it. The view is returned once the stream delivered a frame, so a
// monitor that cannot be captured fails here.
func (c *PortalCapturer) ViewDisplay(id DisplayID) (displayView, error) {
	node := uint32(id)
	if !portalHasStream(c.liveStreams(c.session.Streams()), node) {
		return nil, errUnknownDisplay
	}
	return c.viewMonitor(node)
}

// viewMonitor opens a view of the granted monitor node, counting the opens
// that fail before the monitor delivered a frame.
func (c *PortalCapturer) viewMonitor(node uint32) (displayView, error) {
	c.mu.Lock()
	startSeq := c.streamSeq
	c.mu.Unlock()
	ps, err := c.acquireStream(node)
	if err != nil {
		if node != c.first && c.countsAsOpenFailure(node, err) {
			c.noteOpenError(node, startSeq)
		}
		return nil, err
	}
	if node != c.first {
		if err := ps.waitFirstFrame(func() <-chan struct{} { return c.endedFor(ps) }); err != nil {
			c.releaseStream(ps)
			c.noteOpenFailure(ps)
			return nil, fmt.Errorf("monitor %d: %w", node, err)
		}
		c.clearOpenFailures(ps)
	}
	return &portalView{c: c, ps: ps}, nil
}

// acquireStream adds a view to the stream of node, opening the stream when
// none is open.
func (c *PortalCapturer) acquireStream(node uint32) (*portalStream, error) {
	// An open stream is joined without waiting behind another monitor's open.
	if ps, ok, err := c.claimStream(node); ok || err != nil {
		return ps, err
	}
	c.openMu.Lock()
	defer c.openMu.Unlock()
	if ps, ok, err := c.claimStream(node); ok || err != nil {
		return ps, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), portalOpenTimeout)
	defer cancel()
	fd, err := c.session.OpenPipeWireFD(ctx)
	if err != nil {
		return nil, err
	}
	ps := newPortalStream(node)
	stream, err := pipewire.Open(fd, node, ps.onFrame)
	if err != nil {
		return nil, fmt.Errorf("open pipewire stream for node %d: %w", node, err)
	}
	ps.stream = stream
	ps.done = stream.Done()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		stream.Close()
		return nil, errors.New("portal capturer closed")
	}
	ps.views = 1
	c.streamSeq++
	ps.seq = c.streamSeq
	c.streams[node] = ps
	c.mu.Unlock()
	log.Infof("portal: capturing node %d", node)
	return ps, nil
}

// claimStream adds a view to the open stream of node. ok is false when no
// stream is open for it. A stream that ended is not handed out again.
func (c *PortalCapturer) claimStream(node uint32) (ps *portalStream, ok bool, err error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, false, errors.New("portal capturer closed")
	}
	if c.isGoneLocked(node) {
		c.mu.Unlock()
		return nil, false, fmt.Errorf("the stream of monitor %d ended", node)
	}
	ps = c.streams[node]
	if ps == nil {
		c.mu.Unlock()
		return nil, false, nil
	}
	if c.endedOnItsOwnLocked(ps) {
		// The end proves nothing about the monitor: a PipeWire connection can
		// drop while the portal still grants the node. The entry goes, so the
		// next open starts a stream, and a monitor that is really gone fails
		// that open.
		delete(c.streams, node)
		c.mu.Unlock()
		if ps.stream != nil {
			ps.stream.Close()
		}
		return nil, false, nil
	}
	ps.views++
	c.mu.Unlock()
	return ps, true, nil
}

// releaseStream drops a view of ps and closes its stream when it was the
// last view of a monitor other than the first.
func (c *PortalCapturer) releaseStream(ps *portalStream) {
	c.mu.Lock()
	ps.views--
	closeIt := ps.views <= 0 && ps.node != c.first
	if closeIt && c.streams[ps.node] == ps {
		delete(c.streams, ps.node)
	}
	c.mu.Unlock()
	if closeIt && ps.stream != nil {
		log.Infof("portal: closing the stream of node %d, nobody views it", ps.node)
		ps.stream.Close()
	}
}

// endedOnItsOwnLocked reports whether the stream of ps, a monitor other than
// the first, ended while still in use. The first monitor's stream ending
// ends the capturer instead. A stream that ended before its first frame is
// not taken for a removed monitor: its connection may have failed while the
// monitor is still there, so the monitor stays selectable. Caller holds c.mu.
func (c *PortalCapturer) endedOnItsOwnLocked(ps *portalStream) bool {
	if ps.node == c.first || ps.done == nil || !ps.hasFrame() {
		return false
	}
	select {
	case <-ps.done:
		return true
	default:
		return false
	}
}

// openFailuresBeforeGone is how many opens of a monitor in a row may fail
// before its first frame until the monitor leaves the list. One failure can be
// a dropped connection; the portal still grants the node.
const openFailuresBeforeGone = 2

// noteOpenFailure counts the failed open of the stream ps, once however many
// viewers waited on it, and drops the monitor once openFailuresBeforeGone
// opens in a row failed. A report from a stream that a newer, successful open
// has replaced is ignored.
func (c *PortalCapturer) noteOpenFailure(ps *portalStream) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ps.failed || ps.seq < c.openedSeq[ps.node] || ps.hasFrame() {
		return
	}
	ps.failed = true
	c.countOpenFailureLocked(ps.node)
}

// noteOpenError counts a failure to start a stream for node, before any
// stream exists. startSeq is the stream count when the attempt began.
func (c *PortalCapturer) noteOpenError(node uint32, startSeq uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// A stream of this node that delivered a frame after the attempt began
	// shows the monitor works, so the late error says nothing about it.
	if c.openedSeq[node] > startSeq {
		return
	}
	c.countOpenFailureLocked(node)
}

func (c *PortalCapturer) countOpenFailureLocked(node uint32) {
	if c.openFailures == nil {
		c.openFailures = make(map[uint32]int)
	}
	c.openFailures[node]++
	if c.openFailures[node] >= openFailuresBeforeGone {
		c.markGoneLocked(node)
	}
}

// countsAsOpenFailure reports whether err from acquiring a stream says
// something about the monitor, as opposed to the capturer or the portal
// session having closed.
func (c *PortalCapturer) countsAsOpenFailure(node uint32, err error) bool {
	if err == nil {
		return false
	}
	c.mu.Lock()
	closed := c.closed
	gone := c.isGoneLocked(node)
	c.mu.Unlock()
	if closed || gone {
		return false
	}
	if c.session != nil {
		select {
		case <-c.session.Closed():
			return false
		default:
		}
	}
	return !errors.Is(err, errUnknownDisplay)
}

// clearOpenFailures forgets the failed opens of the node of ps after its open
// succeeded.
func (c *PortalCapturer) clearOpenFailures(ps *portalStream) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.openedSeq == nil {
		c.openedSeq = make(map[uint32]uint64)
	}
	if ps.seq > c.openedSeq[ps.node] {
		c.openedSeq[ps.node] = ps.seq
	}
	delete(c.openFailures, ps.node)
}

// markGoneLocked records that the monitor of node can no longer be
// captured. Caller holds c.mu.
func (c *PortalCapturer) markGoneLocked(node uint32) {
	if c.isGoneLocked(node) {
		return
	}
	if c.gone == nil {
		c.gone = make(map[uint32]time.Time)
	}
	c.gone[node] = time.Now()
	log.Infof("portal: node %d did not open again, dropping the monitor", node)
}

// goneRetryAfter is how long a monitor that failed to open again stays out of
// the display list. The portal gives no sign of a removed monitor apart from
// its stream failing, which a dropped connection does too, so the monitor
// is offered again after this time.
const goneRetryAfter = 30 * time.Second

// isGoneLocked reports whether the monitor of node is left out of the display
// list. An entry older than goneRetryAfter is forgotten, with its failure
// count, so the monitor gets a fresh try. Caller holds c.mu.
func (c *PortalCapturer) isGoneLocked(node uint32) bool {
	at, gone := c.gone[node]
	if !gone {
		return false
	}
	if time.Since(at) < goneRetryAfter {
		return true
	}
	delete(c.gone, node)
	delete(c.openFailures, node)
	return false
}

// liveStreams returns the granted streams without the monitors that failed to
// open again.
func (c *PortalCapturer) liveStreams(streams []portal.Stream) []portal.Stream {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.DeleteFunc(streams, func(st portal.Stream) bool {
		return c.isGoneLocked(st.NodeID)
	})
}

// endedFor returns the channel closed when ps can deliver no more frames.
// Every call for one stream returns the same channel.
func (c *PortalCapturer) endedFor(ps *portalStream) <-chan struct{} {
	ps.endedOnce.Do(func() {
		if ps.node == c.first || ps.done == nil {
			ps.ended = c.Done()
			return
		}
		ps.ended = firstClosed(ps.done, c.session.Closed())
	})
	return ps.ended
}

// checkLive returns an error once the stream of ps or the portal session
// ended, so its last frame is not served as if the monitor were still
// there.
func (c *PortalCapturer) checkLive(ps *portalStream) error {
	c.mu.Lock()
	ended := c.endedOnItsOwnLocked(ps)
	c.mu.Unlock()
	if ended {
		return ps.endedError()
	}
	if c.session == nil {
		return nil
	}
	if ps.node == c.first {
		select {
		case <-c.Done():
			return ps.endedError()
		default:
		}
		return nil
	}
	select {
	case <-c.session.Closed():
		return ps.endedError()
	default:
	}
	return nil
}

// portalView is one session's view of a single monitor stream.
type portalView struct {
	c        *PortalCapturer
	ps       *portalStream
	released bool
}

// endedCh returns the channel closed when the view's stream ends.
func (v *portalView) endedCh() <-chan struct{} {
	return v.c.endedFor(v.ps)
}

// Width returns the monitor's width in pixels, or 0 before its first frame.
func (v *portalView) Width() int {
	w, _ := v.ps.size()
	return w
}

// Height returns the monitor's height in pixels, or 0 before its first
// frame.
func (v *portalView) Height() int {
	_, h := v.ps.size()
	return h
}

// Capture returns a copy of the monitor's latest frame.
func (v *portalView) Capture() (*image.RGBA, error) {
	if err := v.c.checkLive(v.ps); err != nil {
		return nil, err
	}
	return v.ps.capture(v.endedCh)
}

// CaptureInto copies the monitor's latest frame into dst.
func (v *portalView) CaptureInto(dst *image.RGBA) error {
	if err := v.c.checkLive(v.ps); err != nil {
		return err
	}
	return v.ps.captureInto(dst, v.endedCh)
}

// Cursor implements cursorSource for the view's monitor.
func (v *portalView) Cursor() (*image.RGBA, int, int, uint64, error) {
	return v.ps.cursorSprite()
}

// CursorPos implements cursorPositionSource for the view's monitor.
func (v *portalView) CursorPos() (int, int, error) {
	return v.ps.cursorPos()
}

// DisplayID reports the monitor's PipeWire node.
func (v *portalView) DisplayID() DisplayID { return DisplayID(v.ps.node) }

// Ended implements endingView: the view's stream ended, on its own or with
// its portal session.
func (v *portalView) Ended() bool {
	select {
	case <-v.endedCh():
		return true
	default:
		return false
	}
}

// Release drops the view's claim on its stream.
func (v *portalView) Release() {
	if v.released {
		return
	}
	v.released = true
	v.c.releaseStream(v.ps)
}

func portalHasStream(streams []portal.Stream, node uint32) bool {
	for _, st := range streams {
		if st.NodeID == node {
			return true
		}
	}
	return false
}

// listedDisplays returns the display list without the gone monitors. Names are
// numbered over all granted streams, so they stay put when one is left out.
func (c *PortalCapturer) listedDisplays(streams []portal.Stream) []Display {
	all := portalDisplays(streams)
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.DeleteFunc(all, func(d Display) bool {
		return c.isGoneLocked(uint32(d.ID))
	})
}

// portalDisplays turns the granted streams into the display list. The
// portal reports no monitor names, so they are numbered in its order.
func portalDisplays(streams []portal.Stream) []Display {
	out := make([]Display, 0, len(streams))
	for i, st := range streams {
		out = append(out, Display{
			ID:     DisplayID(st.NodeID),
			Name:   fmt.Sprintf("Monitor %d", i+1),
			X:      st.X,
			Y:      st.Y,
			Width:  st.Width,
			Height: st.Height,
		})
	}
	return out
}

var (
	_ displaySelector      = (*PortalCapturer)(nil)
	_ displayView          = (*portalView)(nil)
	_ captureIntoer        = (*portalView)(nil)
	_ cursorSource         = (*portalView)(nil)
	_ cursorPositionSource = (*portalView)(nil)
	_ endingView           = (*portalView)(nil)
)
