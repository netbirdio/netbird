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

var (
	errNoPortalSession  = errors.New("no desktop portal session open")
	errLazyPortalClosed = errors.New("portal backend closed")
)

// lazyPortal opens the desktop portal session when a connection is about to be
// served, not when the server is built: opening may wait minutes for the user
// to answer a consent dialog, which must not hold up whoever builds the server.
// A session that has ended is replaced by the next connection. mu is never held
// across an open, so connections on an open session keep running while another
// waits for the dialog.
type lazyPortal struct {
	open func(ctx context.Context) (*PortalCapturer, *PortalInjector, error)

	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	capturer *PortalCapturer
	injector *PortalInjector
	// gen counts the sessions opened, so a viewer's input follows its capture
	// to a replacement session.
	gen uint64
	// pending is the open in progress, which callers arriving meanwhile share.
	pending *openAttempt
	closed  bool
}

// openAttempt is one open of the portal session; err is set before done closes.
type openAttempt struct {
	done chan struct{}
	err  error
	// waiters counts the callers sharing this attempt's result. Guarded by
	// lazyPortal.mu.
	waiters int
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

// lazySessionInjector is one viewer's injector over the open portal session.
// It resolves the session on every call, as the capturer does, and starts a
// fresh per-viewer record when the session was replaced.
type lazySessionInjector struct {
	portal *lazyPortal

	mu    sync.Mutex
	gen   uint64
	inner InputInjector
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

// ensure makes sure a session is open, opening one when there is none or the
// last one has ended. Callers that arrive while an open is in progress wait for
// it and share its result, so one refused dialog fails them all.
func (l *lazyPortal) ensure() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return errLazyPortalClosed
	}
	var ended *PortalCapturer
	if l.capturer != nil {
		select {
		case <-l.capturer.Done():
			log.Info("VNC: desktop portal session ended, opening a new one for this connection")
			ended = l.capturer
			l.capturer, l.injector = nil, nil
		default:
			l.mu.Unlock()
			return nil
		}
	}
	if a := l.pending; a != nil {
		a.waiters++
		l.mu.Unlock()
		<-a.done
		return a.err
	}
	a := &openAttempt{done: make(chan struct{})}
	l.pending = a
	l.mu.Unlock()
	defer close(a.done)

	if ended != nil {
		ended.Close()
	}
	capturer, injector, err := l.open(l.ctx)

	l.mu.Lock()
	l.pending = nil
	switch {
	case err != nil:
		a.err = err
	case l.closed:
		a.err = errLazyPortalClosed
	default:
		l.capturer, l.injector = capturer, injector
		l.gen++
		log.Infof("VNC: opened desktop portal session %d", l.gen)
	}
	l.mu.Unlock()
	if err == nil && a.err != nil {
		capturer.Close()
	}
	return a.err
}

// current returns the open session without opening one, or nils.
func (l *lazyPortal) current() (*PortalCapturer, *PortalInjector) {
	pc, pi, _ := l.currentGen()
	return pc, pi
}

// currentGen returns the open session and its generation, or nils.
func (l *lazyPortal) currentGen() (*PortalCapturer, *PortalInjector, uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.capturer, l.injector, l.gen
}

// cancelOpen ends an open in progress and refuses further ones, leaving an
// open session in place.
func (l *lazyPortal) cancelOpen() {
	l.cancel()
}

// close cancels an open in progress and ends the session. Safe to call twice.
func (l *lazyPortal) close() {
	l.cancel()
	l.mu.Lock()
	l.closed = true
	capturer := l.capturer
	l.capturer, l.injector = nil, nil
	l.mu.Unlock()
	if capturer != nil {
		capturer.Close()
	}
}

// PrepareCapture implements capturePreparer: it opens the portal session for
// the connection about to be served, showing the consent dialog if the desktop
// asks for one.
func (c *LazyPortalCapturer) PrepareCapture() error {
	return c.portal.ensure()
}

// CancelPrepare implements prepareCanceler: it ends a PrepareCapture still
// waiting on the user and refuses further ones, so a server stop does not wait
// for an unanswered consent dialog.
func (c *LazyPortalCapturer) CancelPrepare() {
	c.portal.cancelOpen()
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

// CaptureEnded implements captureEnder for the open session. It returns nil,
// which never fires, when no session is open.
func (c *LazyPortalCapturer) CaptureEnded() <-chan struct{} {
	if pc, _ := c.portal.current(); pc != nil {
		return pc.Done()
	}
	return nil
}

// Close ends the portal session, and cancels one being opened.
func (c *LazyPortalCapturer) Close() {
	c.portal.close()
}

// ForSession implements sessionInputFactory with an injector that sends each
// event to whichever session is open at the time.
func (i *LazyPortalInjector) ForSession() InputInjector {
	return &lazySessionInjector{portal: i.portal}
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

// resolve returns this viewer's injector for the open session, or nil without
// one. A replaced session gets a fresh injector: what the viewer held went
// away with the old session.
func (s *lazySessionInjector) resolve() InputInjector {
	_, pi, gen := s.portal.currentGen()
	if pi == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inner == nil || s.gen != gen {
		s.inner, s.gen = pi.ForSession(), gen
	}
	return s.inner
}

// InputAllowed implements inputGate for the open session.
func (s *lazySessionInjector) InputAllowed() bool {
	g, ok := s.resolve().(inputGate)
	return ok && g.InputAllowed()
}

// InjectKey sends a keysym to the open session.
func (s *lazySessionInjector) InjectKey(keysym uint32, down bool) {
	if in := s.resolve(); in != nil {
		in.InjectKey(keysym, down)
	}
}

// InjectKeyScancode sends a key by scancode to the open session.
func (s *lazySessionInjector) InjectKeyScancode(scancode, keysym uint32, down bool) {
	if in := s.resolve(); in != nil {
		in.InjectKeyScancode(scancode, keysym, down)
	}
}

// InjectPointer sends pointer state to the open session.
func (s *lazySessionInjector) InjectPointer(buttonMask uint16, x, y, serverW, serverH int) {
	if in := s.resolve(); in != nil {
		in.InjectPointer(buttonMask, x, y, serverW, serverH)
	}
}

// SetClipboard offers text to the open session's desktop.
func (s *lazySessionInjector) SetClipboard(text string) {
	if in := s.resolve(); in != nil {
		in.SetClipboard(text)
	}
}

// GetClipboard returns the open session's desktop clipboard text.
func (s *lazySessionInjector) GetClipboard() string {
	if in := s.resolve(); in != nil {
		return in.GetClipboard()
	}
	return ""
}

// TypeText types text into the open session.
func (s *lazySessionInjector) TypeText(text string) {
	if in := s.resolve(); in != nil {
		in.TypeText(text)
	}
}

// ReleaseAllInput releases what this viewer holds in the open session.
func (s *lazySessionInjector) ReleaseAllInput() {
	if r, ok := s.resolve().(heldInputReleaser); ok {
		r.ReleaseAllInput()
	}
}

var (
	_ ScreenCapturer       = (*LazyPortalCapturer)(nil)
	_ captureIntoer        = (*LazyPortalCapturer)(nil)
	_ cursorSource         = (*LazyPortalCapturer)(nil)
	_ cursorPositionSource = (*LazyPortalCapturer)(nil)
	_ capturePreparer      = (*LazyPortalCapturer)(nil)
	_ captureEnder         = (*LazyPortalCapturer)(nil)
	_ prepareCanceler      = (*LazyPortalCapturer)(nil)
	_ InputInjector        = (*LazyPortalInjector)(nil)
	_ sessionInputFactory  = (*LazyPortalInjector)(nil)
	_ inputGate            = (*LazyPortalInjector)(nil)
	_ heldInputReleaser    = (*LazyPortalInjector)(nil)
	_ InputInjector        = (*lazySessionInjector)(nil)
	_ inputGate            = (*lazySessionInjector)(nil)
	_ heldInputReleaser    = (*lazySessionInjector)(nil)
)

// Displays implements displaySelector for the open session's monitors. A
// session that ended has none until a new one is opened.
func (c *LazyPortalCapturer) Displays() ([]Display, DisplayID, error) {
	pc := c.liveSession()
	if pc == nil {
		return nil, 0, errNoPortalSession
	}
	return pc.Displays()
}

// ViewDisplay implements displaySelector with a view of one of the open
// session's monitors.
func (c *LazyPortalCapturer) ViewDisplay(id DisplayID) (displayView, error) {
	pc := c.liveSession()
	if pc == nil {
		return nil, errNoPortalSession
	}
	return pc.ViewDisplay(id)
}

// liveSession returns the open session, or nil when there is none or it has
// ended, so no view is opened on a session that cannot deliver frames.
func (c *LazyPortalCapturer) liveSession() *PortalCapturer {
	pc, _ := c.portal.current()
	if pc == nil {
		return nil
	}
	select {
	case <-pc.Done():
		return nil
	default:
		return pc
	}
}

// InjectPointerOnDisplay implements displayPointerInjector for the open
// session.
func (i *LazyPortalInjector) InjectPointerOnDisplay(buttonMask uint16, x, y, serverW, serverH int, d Display) {
	if _, pi := i.portal.current(); pi != nil {
		pi.InjectPointerOnDisplay(buttonMask, x, y, serverW, serverH, d)
	}
}

// InjectPointerOnDisplay implements displayPointerInjector for the session
// open when the event arrives.
func (s *lazySessionInjector) InjectPointerOnDisplay(buttonMask uint16, x, y, serverW, serverH int, d Display) {
	if in, ok := s.resolve().(displayPointerInjector); ok {
		in.InjectPointerOnDisplay(buttonMask, x, y, serverW, serverH, d)
	}
}

var (
	_ displaySelector        = (*LazyPortalCapturer)(nil)
	_ displayPointerInjector = (*LazyPortalInjector)(nil)
	_ displayPointerInjector = (*lazySessionInjector)(nil)
)
