//go:build linux && !android

package server

import (
	"context"
	"errors"
	"fmt"
	"image"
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
	// stream is nil only in tests. views counts the open views of the
	// monitor; both are guarded by the capturer's mu.
	stream *pipewire.Stream
	views  int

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
// by its PipeWire node, and the first one, which a new viewer starts on.
func (c *PortalCapturer) Displays() ([]Display, DisplayID, error) {
	return portalDisplays(c.session.Streams()), DisplayID(c.first), nil
}

// ViewDisplay returns a view of the monitor stream with the given node.
// Viewers of one monitor share its stream. A monitor other than the first
// gets a stream of its own on a fresh PipeWire socket, closed once nobody
// views it.
func (c *PortalCapturer) ViewDisplay(id DisplayID) (displayView, error) {
	node := uint32(id)
	if !portalHasStream(c.session.Streams(), node) {
		return nil, errUnknownDisplay
	}
	c.openMu.Lock()
	defer c.openMu.Unlock()
	if ps, err := c.claimStream(node); ps != nil || err != nil {
		if err != nil {
			return nil, err
		}
		return &portalView{c: c, ps: ps}, nil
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

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		stream.Close()
		return nil, errors.New("portal capturer closed")
	}
	ps.views = 1
	c.streams[node] = ps
	c.mu.Unlock()
	log.Infof("portal: capturing node %d", node)
	return &portalView{c: c, ps: ps}, nil
}

// claimStream adds a view to the open stream of node, returning nil when no
// stream is open for it.
func (c *PortalCapturer) claimStream(node uint32) (*portalStream, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, errors.New("portal capturer closed")
	}
	ps := c.streams[node]
	if ps != nil {
		ps.views++
	}
	return ps, nil
}

// releaseStream drops a view of ps and closes its stream when it was the
// last view of a monitor other than the first.
func (c *PortalCapturer) releaseStream(ps *portalStream) {
	c.mu.Lock()
	ps.views--
	closeIt := ps.views <= 0 && ps.node != c.first && c.streams[ps.node] == ps
	if closeIt {
		delete(c.streams, ps.node)
	}
	c.mu.Unlock()
	if closeIt && ps.stream != nil {
		log.Infof("portal: closing the stream of node %d, nobody views it", ps.node)
		ps.stream.Close()
	}
}

// endedFor returns the channel closed when ps can deliver no more frames.
func (c *PortalCapturer) endedFor(ps *portalStream) <-chan struct{} {
	if ps.node == c.first || ps.stream == nil {
		return c.Done()
	}
	return firstClosed(ps.stream.Done(), c.session.Closed())
}

// portalView is one session's view of a single monitor stream.
type portalView struct {
	c        *PortalCapturer
	ps       *portalStream
	ended    <-chan struct{}
	released bool
}

// endedCh returns the channel closed when the view's stream ends, created on
// first use.
func (v *portalView) endedCh() <-chan struct{} {
	if v.ended == nil {
		v.ended = v.c.endedFor(v.ps)
	}
	return v.ended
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
	return v.ps.capture(v.endedCh)
}

// CaptureInto copies the monitor's latest frame into dst.
func (v *portalView) CaptureInto(dst *image.RGBA) error {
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
)
