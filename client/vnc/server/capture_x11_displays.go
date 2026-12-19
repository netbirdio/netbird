//go:build (linux && !android) || freebsd

package server

import (
	"errors"
	"fmt"
	"image"
	"math"
	"slices"

	log "github.com/sirupsen/logrus"

	"github.com/jezek/xgb/randr"
	"github.com/jezek/xgb/xproto"
)

// allDisplaysName labels the entry that shows the whole X11 root window.
const allDisplaysName = "All displays"

// x11Monitor is the part of a RandR monitor the display list needs.
type x11Monitor struct {
	name    xproto.Atom
	label   string
	x, y    int
	w, h    int
	primary bool
}

// displays returns the "All displays" entry followed by every active RandR
// monitor. Without RandR 1.5 only the "All displays" entry is returned.
// Caller holds c.mu.
func (c *X11Capturer) displaysLocked() []Display {
	monitors, err := c.monitorsLocked()
	if err != nil {
		log.Debugf("X11 monitor list unavailable: %v", err)
	}
	return x11Displays(monitors, c.rootW, c.rootH)
}

// monitorsLocked queries the active RandR monitors. Caller holds c.mu.
func (c *X11Capturer) monitorsLocked() ([]x11Monitor, error) {
	if !c.randrOK {
		if c.randrErr != nil {
			return nil, c.randrErr
		}
		if err := randr.Init(c.conn); err != nil {
			c.randrErr = fmt.Errorf("init RandR: %w", err)
			return nil, c.randrErr
		}
		ver, err := randr.QueryVersion(c.conn, 1, 5).Reply()
		if err != nil {
			c.randrErr = fmt.Errorf("query RandR version: %w", err)
			return nil, c.randrErr
		}
		if ver.MajorVersion < 1 || (ver.MajorVersion == 1 && ver.MinorVersion < 5) {
			c.randrErr = fmt.Errorf("RandR %d.%d lacks monitors (need 1.5)", ver.MajorVersion, ver.MinorVersion)
			return nil, c.randrErr
		}
		c.randrOK = true
	}
	reply, err := randr.GetMonitors(c.conn, c.screen.Root, true).Reply()
	if err != nil {
		return nil, fmt.Errorf("get RandR monitors: %w", err)
	}
	out := make([]x11Monitor, 0, len(reply.Monitors))
	for _, m := range reply.Monitors {
		label := ""
		if name, err := xproto.GetAtomName(c.conn, m.Name).Reply(); err == nil {
			label = name.Name
		}
		out = append(out, x11Monitor{
			name: m.Name, label: label,
			x: int(m.X), y: int(m.Y), w: int(m.Width), h: int(m.Height),
			primary: m.Primary,
		})
	}
	return out, nil
}

// rootSizeLocked queries the root window's current size, which grows and
// shrinks as monitors come and go. Caller holds c.mu.
func (c *X11Capturer) rootSizeLocked() (int, int, error) {
	g, err := xproto.GetGeometry(c.conn, xproto.Drawable(c.screen.Root)).Reply()
	if err != nil {
		return 0, 0, fmt.Errorf("get root geometry: %w", err)
	}
	return int(g.Width), int(g.Height), nil
}

// setRegionLocked points capture at d, which must lie inside the root
// window. Caller holds c.mu.
func (c *X11Capturer) setRegionLocked(d Display) {
	c.ox, c.oy, c.w, c.h = d.X, d.Y, d.Width, d.Height
}

// Displays reports the root window and its RandR monitors, and the display
// a new viewer starts on: the primary monitor, else the first one.
func (p *X11Poller) Displays() ([]Display, DisplayID, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.ensureCapturerLocked(); err != nil {
		return nil, 0, err
	}
	if err := p.reopenOnRootResizeLocked(); err != nil {
		return nil, 0, err
	}
	p.refreshLayoutLocked()
	displays := slices.Clone(p.layout)
	return displays, defaultX11Display(displays), nil
}

// ViewDisplay returns a view cropped to the monitor with the given ID, or
// showing the whole root window for DisplayAll.
func (p *X11Poller) ViewDisplay(id DisplayID) (displayView, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.ensureCapturerLocked(); err != nil {
		return nil, err
	}
	d, ok := findDisplay(p.layout, id)
	if !ok {
		p.refreshLayoutLocked()
		if d, ok = findDisplay(p.layout, id); !ok {
			return nil, errUnknownDisplay
		}
	}
	return &x11View{p: p, id: id, last: d}, nil
}

// refreshLayoutLocked queries the monitors of the open capturer. Caller holds
// p.mu and p.capturer is open.
func (p *X11Poller) refreshLayoutLocked() {
	p.capturer.mu.Lock()
	p.layout = p.capturer.displaysLocked()
	p.capturer.mu.Unlock()
}

// reopenOnRootResizeLocked reopens the capturer when the root window changed
// size since it was opened. The capture buffers and the monitor bounds check
// are sized from the root at open time, so a grown root would otherwise hide
// new monitors and a shrunk one would leave crops outside it. Caller holds
// p.mu and p.capturer is open.
func (p *X11Poller) reopenOnRootResizeLocked() error {
	c := p.capturer
	c.mu.Lock()
	w, h, err := c.rootSizeLocked()
	oldW, oldH := c.rootW, c.rootH
	c.mu.Unlock()
	if err != nil {
		log.Debugf("X11 root size check: %v", err)
		return nil
	}
	if w == oldW && h == oldH {
		return nil
	}
	log.Infof("X11 root window resized from %dx%d to %dx%d, reopening capture", oldW, oldH, w, h)
	c.Close()
	p.capturer = nil
	p.lastFrame = nil
	return p.ensureCapturerLocked()
}

// x11View is one session's view of a single X11 display. Views share the
// poller's capturer and crop it per capture, so they hold nothing of their
// own.
type x11View struct {
	p  *X11Poller
	id DisplayID
	// last is the display's geometry when it was last listed, kept while
	// the display is missing so the view stays consistent until the session
	// moves to another one. Guarded by p.mu.
	last Display
}

// displayLocked returns the view's current geometry. Caller holds p.mu.
func (v *x11View) displayLocked() Display {
	if d, ok := findDisplay(v.p.layout, v.id); ok {
		v.last = d
	}
	return v.last
}

// Width returns the width of the view's display.
func (v *x11View) Width() int {
	v.p.mu.Lock()
	defer v.p.mu.Unlock()
	_ = v.p.ensureCapturerLocked()
	return v.displayLocked().Width
}

// Height returns the height of the view's display.
func (v *x11View) Height() int {
	v.p.mu.Lock()
	defer v.p.mu.Unlock()
	_ = v.p.ensureCapturerLocked()
	return v.displayLocked().Height
}

// Capture returns a fresh frame of the view's display.
func (v *x11View) Capture() (*image.RGBA, error) {
	p := v.p
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.ensureCapturerLocked(); err != nil {
		return nil, err
	}
	img, err := p.capturer.CaptureRegion(v.displayLocked())
	if err != nil {
		p.dropCapturerLocked()
		return nil, fmt.Errorf("x11 capture: %w", err)
	}
	return img, nil
}

// CaptureInto fills dst with the view's display.
func (v *x11View) CaptureInto(dst *image.RGBA) error {
	p := v.p
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.ensureCapturerLocked(); err != nil {
		return err
	}
	err := p.capturer.CaptureRegionInto(dst, v.displayLocked())
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errDstSizeMismatch):
		// The display changed size since the session sized dst. The shared
		// connection is fine; the session picks up the new size and retries.
		return fmt.Errorf("x11 capture: %w", err)
	default:
		p.dropCapturerLocked()
		return fmt.Errorf("x11 capture: %w", err)
	}
}

// Cursor forwards to the poller: the sprite does not depend on the display.
func (v *x11View) Cursor() (*image.RGBA, int, int, uint64, error) {
	return v.p.Cursor()
}

// CursorPos returns the cursor position relative to the view's display.
func (v *x11View) CursorPos() (int, int, error) {
	x, y, err := v.p.CursorPos()
	if err != nil {
		return 0, 0, err
	}
	v.p.mu.Lock()
	d := v.displayLocked()
	v.p.mu.Unlock()
	return x - d.X, y - d.Y, nil
}

// DisplayID reports the display the view shows.
func (v *x11View) DisplayID() DisplayID { return v.id }

// Release is a no-op: the view holds no resources of its own.
func (v *x11View) Release() {
	// nothing to free, crops share the poller's capturer
}

// xtestPointerRange is the part of the root window XTest can move the pointer
// to: its coordinates are signed 16-bit.
var xtestPointerRange = image.Rect(0, 0, math.MaxInt16+1, math.MaxInt16+1)

// x11Displays builds the display list from the root size and RandR
// monitors. Monitors that do not fit inside the root window are dropped, so
// a crop never asks the X server for pixels outside it, and so are monitors
// reaching past xtestPointerRange, where the pointer cannot follow, or over
// the framebuffer limit, which no session could open. With fewer than two
// usable monitors only the whole-root entry is returned, unless the root
// is over the framebuffer limit and a single monitor is usable, which is then
// the only entry. With two or more, the whole-root entry leads the list when
// the root fits the framebuffer limit.
func x11Displays(monitors []x11Monitor, rootW, rootH int) []Display {
	all := Display{ID: DisplayAll, Name: allDisplaysName, Width: rootW, Height: rootH}
	root := image.Rect(0, 0, rootW, rootH)
	var out []Display
	for _, m := range monitors {
		r := image.Rect(m.x, m.y, m.x+m.w, m.y+m.h)
		if m.name == 0 || r.Empty() || !r.In(root) || !r.In(xtestPointerRange) ||
			m.w > maxFramebufferDim || m.h > maxFramebufferDim {
			continue
		}
		name := m.label
		if name == "" {
			name = fmt.Sprintf("Monitor %d", len(out)+1)
		}
		out = append(out, Display{
			ID: DisplayID(m.name), Name: name,
			X: m.x, Y: m.y, Width: m.w, Height: m.h,
			Primary: m.primary,
		})
	}
	rootFits := rootW <= maxFramebufferDim && rootH <= maxFramebufferDim
	switch {
	case len(out) == 0 || (len(out) == 1 && rootFits):
		return []Display{all}
	case !rootFits:
		return out
	default:
		return append([]Display{all}, out...)
	}
}

// defaultX11Display picks the display shown before a client chooses one: the
// primary monitor, else the first monitor. The whole root window is the
// default only when it is the sole entry, so a multi-monitor desktop does not
// open as one wide framebuffer.
func defaultX11Display(displays []Display) DisplayID {
	var monitors []Display
	for _, d := range displays {
		if d.ID != DisplayAll {
			monitors = append(monitors, d)
		}
	}
	if len(monitors) == 0 {
		return DisplayAll
	}
	d, _ := pickDisplay(monitors, DisplayAll)
	return d.ID
}

var (
	_ displaySelector      = (*X11Poller)(nil)
	_ displayView          = (*x11View)(nil)
	_ captureIntoer        = (*x11View)(nil)
	_ cursorSource         = (*x11View)(nil)
	_ cursorPositionSource = (*x11View)(nil)
)
