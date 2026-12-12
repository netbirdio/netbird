//go:build (linux && !android) || freebsd

package server

import (
	"fmt"
	"image"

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

// X11 display selection lives on the poller so it survives the capturer
// being closed when the last client leaves and reopened on the next.

// Displays reports the root window and its RandR monitors, and the ID of
// the one being captured.
func (p *X11Poller) Displays() ([]Display, DisplayID, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.ensureCapturerLocked(); err != nil {
		return nil, 0, err
	}
	if err := p.reopenOnRootResizeLocked(); err != nil {
		return nil, 0, err
	}
	p.capturer.mu.Lock()
	displays := p.capturer.displaysLocked()
	p.capturer.mu.Unlock()
	if _, ok := findDisplay(displays, p.selected); !ok {
		if !p.selectionChosen {
			log.Infof("X11 display %d is no longer listed, picking the default", p.selected)
		}
		p.restoreSelectionLocked()
	}
	return displays, p.selected, nil
}

// reopenOnRootResizeLocked reopens the capturer when the root window changed
// size since it was opened. The capture buffers and the monitor bounds check
// are sized from the root at open time, so a grown root would otherwise hide
// new monitors and a shrunk one would leave the crop outside it. Caller holds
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

// SelectDisplay crops capture to the monitor with the given ID, or shows the
// whole root window for DisplayAll.
func (p *X11Poller) SelectDisplay(id DisplayID) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.ensureCapturerLocked(); err != nil {
		return err
	}
	if !p.applySelectionLocked(id) {
		return errUnknownDisplay
	}
	p.selected = id
	p.selectionChosen = true
	return nil
}

// applySelectionLocked crops the open capturer to display id and reports
// whether it exists. Caller holds p.mu and p.capturer is open.
func (p *X11Poller) applySelectionLocked(id DisplayID) bool {
	c := p.capturer
	c.mu.Lock()
	defer c.mu.Unlock()
	d, ok := findDisplay(c.displaysLocked(), id)
	if !ok {
		return false
	}
	c.setRegionLocked(d)
	p.w, p.h = d.Width, d.Height
	p.lastFrame = nil
	return true
}

// restoreSelectionLocked re-applies the remembered selection to a freshly
// opened capturer. Before any client chose, or when the chosen monitor is
// gone, it applies the default from defaultX11Display. Caller holds p.mu.
func (p *X11Poller) restoreSelectionLocked() {
	if p.selectionChosen && p.applySelectionLocked(p.selected) {
		return
	}
	p.capturer.mu.Lock()
	id := defaultX11Display(p.capturer.displaysLocked())
	p.capturer.mu.Unlock()
	if p.selectionChosen {
		log.Infof("X11 display %d is gone, showing display %d", p.selected, id)
		p.selectionChosen = false
	}
	if !p.applySelectionLocked(id) {
		id = DisplayAll
	}
	p.selected = id
}

// x11Displays builds the display list from the root size and RandR
// monitors. Monitors that do not fit inside the root window are dropped, so
// a crop never asks the X server for pixels outside it. With fewer than two
// usable monitors only the whole-root entry is returned.
func x11Displays(monitors []x11Monitor, rootW, rootH int) []Display {
	all := Display{ID: DisplayAll, Name: allDisplaysName, Width: rootW, Height: rootH}
	out := []Display{all}
	root := image.Rect(0, 0, rootW, rootH)
	for _, m := range monitors {
		r := image.Rect(m.x, m.y, m.x+m.w, m.y+m.h)
		if m.name == 0 || r.Empty() || !r.In(root) {
			continue
		}
		name := m.label
		if name == "" {
			name = fmt.Sprintf("Monitor %d", len(out))
		}
		out = append(out, Display{
			ID: DisplayID(m.name), Name: name,
			X: m.x, Y: m.y, Width: m.w, Height: m.h,
			Primary: m.primary,
		})
	}
	if len(out) < 3 {
		return []Display{all}
	}
	return out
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
