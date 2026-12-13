//go:build linux && !android

package server

import (
	"context"
	"errors"
	"fmt"
	"image"
	"sync"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/vnc/pipewire"
)

var errNoPortalSession = errors.New("no desktop portal session open")

// lazyPortal opens the desktop portal session when a connection is about to be
// served, not when the server is built: opening may wait minutes for the user
// to answer a consent dialog, which must not hold up whoever builds the server.
// A session that has ended is replaced by the next connection.
type lazyPortal struct {
	open func(ctx context.Context) (*PortalCapturer, *PortalInjector, error)

	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	capturer *PortalCapturer
	injector *PortalInjector
	closed   bool
}

// LazyPortalCapturer is the ScreenCapturer of a portal session that is opened
// on the first connection.
type LazyPortalCapturer struct {
	portal *lazyPortal
}

// LazyPortalInjector is the InputInjector of the portal session its
// LazyPortalCapturer opens.
type LazyPortalInjector struct {
	portal *lazyPortal
}

// NewLazyPortalBackend returns a capturer and an injector over a desktop portal
// session of the session this process runs in, opened when the first
// connection is served rather than here. tokenPath is where the restore token
// is kept, as for NewPortalBackend. It fails at once when there is no PipeWire
// client to read the screen with.
func NewLazyPortalBackend(tokenPath string) (*LazyPortalCapturer, *LazyPortalInjector, error) {
	if !pipewire.Available() {
		return nil, nil, fmt.Errorf("start portal session: %w", pipewire.ErrUnavailable)
	}
	l := newLazyPortal(func(ctx context.Context) (*PortalCapturer, *PortalInjector, error) {
		return NewPortalBackend(ctx, tokenPath)
	})
	return &LazyPortalCapturer{portal: l}, &LazyPortalInjector{portal: l}, nil
}

func newLazyPortal(open func(ctx context.Context) (*PortalCapturer, *PortalInjector, error)) *lazyPortal {
	ctx, cancel := context.WithCancel(context.Background())
	return &lazyPortal{open: open, ctx: ctx, cancel: cancel}
}

// ensure returns the open session, opening one when there is none or the last
// one has ended. Concurrent callers wait for one open.
func (l *lazyPortal) ensure() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return errors.New("portal backend closed")
	}
	if l.capturer != nil {
		select {
		case <-l.capturer.Done():
			log.Info("VNC: desktop portal session ended, opening a new one for this connection")
			l.capturer.Close()
			l.capturer, l.injector = nil, nil
		default:
			return nil
		}
	}
	capturer, injector, err := l.open(l.ctx)
	if err != nil {
		return err
	}
	l.capturer, l.injector = capturer, injector
	log.Info("VNC: opened the desktop portal session")
	return nil
}

// current returns the open session without opening one, or nils.
func (l *lazyPortal) current() (*PortalCapturer, *PortalInjector) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.capturer, l.injector
}

// close cancels an open in progress and ends the session. Safe to call twice.
func (l *lazyPortal) close() {
	l.cancel()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	if l.capturer != nil {
		l.capturer.Close()
	}
	l.capturer, l.injector = nil, nil
}

// PrepareCapture implements capturePreparer: it opens the portal session for
// the connection about to be served, showing the consent dialog if the desktop
// asks for one.
func (c *LazyPortalCapturer) PrepareCapture() error {
	return c.portal.ensure()
}

// Width returns the captured width, or 0 when no session is open.
func (c *LazyPortalCapturer) Width() int {
	if pc, _ := c.portal.current(); pc != nil {
		return pc.Width()
	}
	return 0
}

// Height returns the captured height, or 0 when no session is open.
func (c *LazyPortalCapturer) Height() int {
	if pc, _ := c.portal.current(); pc != nil {
		return pc.Height()
	}
	return 0
}

// Capture returns a copy of the latest frame.
func (c *LazyPortalCapturer) Capture() (*image.RGBA, error) {
	pc, _ := c.portal.current()
	if pc == nil {
		return nil, errNoPortalSession
	}
	return pc.Capture()
}

// CaptureInto copies the latest frame into dst.
func (c *LazyPortalCapturer) CaptureInto(dst *image.RGBA) error {
	pc, _ := c.portal.current()
	if pc == nil {
		return errNoPortalSession
	}
	return pc.CaptureInto(dst)
}

// Cursor returns the cursor sprite the compositor reported.
func (c *LazyPortalCapturer) Cursor() (*image.RGBA, int, int, uint64, error) {
	pc, _ := c.portal.current()
	if pc == nil {
		return nil, 0, 0, 0, errNoPortalSession
	}
	return pc.Cursor()
}

// CursorPos returns the cursor position the compositor reported.
func (c *LazyPortalCapturer) CursorPos() (int, int, error) {
	pc, _ := c.portal.current()
	if pc == nil {
		return 0, 0, errNoPortalSession
	}
	return pc.CursorPos()
}

// Close ends the portal session, and cancels one being opened.
func (c *LazyPortalCapturer) Close() {
	c.portal.close()
}

// ForSession implements sessionInputFactory with the open session's injector.
// Without an open session input is dropped.
func (i *LazyPortalInjector) ForSession() InputInjector {
	if _, pi := i.portal.current(); pi != nil {
		return pi.ForSession()
	}
	return &StubInputInjector{}
}

// InputAllowed implements inputGate for the open session.
func (i *LazyPortalInjector) InputAllowed() bool {
	_, pi := i.portal.current()
	return pi != nil && pi.InputAllowed()
}

// InjectKey sends a keysym to the open session.
func (i *LazyPortalInjector) InjectKey(keysym uint32, down bool) {
	if _, pi := i.portal.current(); pi != nil {
		pi.InjectKey(keysym, down)
	}
}

// InjectKeyScancode sends a key by scancode to the open session.
func (i *LazyPortalInjector) InjectKeyScancode(scancode, keysym uint32, down bool) {
	if _, pi := i.portal.current(); pi != nil {
		pi.InjectKeyScancode(scancode, keysym, down)
	}
}

// InjectPointer sends pointer state to the open session.
func (i *LazyPortalInjector) InjectPointer(buttonMask uint16, x, y, serverW, serverH int) {
	if _, pi := i.portal.current(); pi != nil {
		pi.InjectPointer(buttonMask, x, y, serverW, serverH)
	}
}

// SetClipboard offers text to the open session's desktop.
func (i *LazyPortalInjector) SetClipboard(text string) {
	if _, pi := i.portal.current(); pi != nil {
		pi.SetClipboard(text)
	}
}

// GetClipboard returns the open session's desktop clipboard text.
func (i *LazyPortalInjector) GetClipboard() string {
	if _, pi := i.portal.current(); pi != nil {
		return pi.GetClipboard()
	}
	return ""
}

// TypeText types text into the open session.
func (i *LazyPortalInjector) TypeText(text string) {
	if _, pi := i.portal.current(); pi != nil {
		pi.TypeText(text)
	}
}

// ReleaseAllInput releases what the open session's injector holds.
func (i *LazyPortalInjector) ReleaseAllInput() {
	if _, pi := i.portal.current(); pi != nil {
		pi.ReleaseAllInput()
	}
}

var (
	_ ScreenCapturer       = (*LazyPortalCapturer)(nil)
	_ captureIntoer        = (*LazyPortalCapturer)(nil)
	_ cursorSource         = (*LazyPortalCapturer)(nil)
	_ cursorPositionSource = (*LazyPortalCapturer)(nil)
	_ capturePreparer      = (*LazyPortalCapturer)(nil)
	_ InputInjector        = (*LazyPortalInjector)(nil)
	_ sessionInputFactory  = (*LazyPortalInjector)(nil)
	_ inputGate            = (*LazyPortalInjector)(nil)
	_ heldInputReleaser    = (*LazyPortalInjector)(nil)
)

// Displays implements displaySelector for the open session's monitors.
func (c *LazyPortalCapturer) Displays() ([]Display, DisplayID, error) {
	pc, _ := c.portal.current()
	if pc == nil {
		return nil, 0, errNoPortalSession
	}
	return pc.Displays()
}

// ViewDisplay implements displaySelector with a view of one of the open
// session's monitors.
func (c *LazyPortalCapturer) ViewDisplay(id DisplayID) (displayView, error) {
	pc, _ := c.portal.current()
	if pc == nil {
		return nil, errNoPortalSession
	}
	return pc.ViewDisplay(id)
}

// InjectPointerOnDisplay implements displayPointerInjector for the open
// session.
func (i *LazyPortalInjector) InjectPointerOnDisplay(buttonMask uint16, x, y, serverW, serverH int, d Display) {
	if _, pi := i.portal.current(); pi != nil {
		pi.InjectPointerOnDisplay(buttonMask, x, y, serverW, serverH, d)
	}
}

var (
	_ displaySelector        = (*LazyPortalCapturer)(nil)
	_ displayPointerInjector = (*LazyPortalInjector)(nil)
)
