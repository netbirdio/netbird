//go:build windows

package server

import (
	"errors"
	"fmt"
	"image"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/windows"
)

var (
	gdi32  = windows.NewLazySystemDLL("gdi32.dll")
	user32 = windows.NewLazySystemDLL("user32.dll")

	procGetDC            = user32.NewProc("GetDC")
	procReleaseDC        = user32.NewProc("ReleaseDC")
	procCreateCompatDC   = gdi32.NewProc("CreateCompatibleDC")
	procCreateDIBSection = gdi32.NewProc("CreateDIBSection")
	procSelectObject     = gdi32.NewProc("SelectObject")
	procDeleteObject     = gdi32.NewProc("DeleteObject")
	procDeleteDC         = gdi32.NewProc("DeleteDC")
	procBitBlt           = gdi32.NewProc("BitBlt")
	procGetSystemMetrics = user32.NewProc("GetSystemMetrics")

	// Desktop switching for service/Session 0 capture.
	procOpenInputDesktop          = user32.NewProc("OpenInputDesktop")
	procSetThreadDesktop          = user32.NewProc("SetThreadDesktop")
	procCloseDesktop              = user32.NewProc("CloseDesktop")
	procOpenWindowStation         = user32.NewProc("OpenWindowStationW")
	procSetProcessWindowStation   = user32.NewProc("SetProcessWindowStation")
	procCloseWindowStation        = user32.NewProc("CloseWindowStation")
	procGetUserObjectInformationW = user32.NewProc("GetUserObjectInformationW")
)

const uoiName = 2

const (
	smCxScreen   = 0
	smCyScreen   = 1
	srccopy      = 0x00CC0020
	captureBlt   = 0x40000000
	dibRgbColors = 0
)

type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

type bitmapInfo struct {
	Header bitmapInfoHeader
}

// setupInteractiveWindowStation associates the current process with WinSta0,
// the interactive window station. This is required for a SYSTEM service in
// Session 0 to call OpenInputDesktop for screen capture and input injection.
func setupInteractiveWindowStation() error {
	name, err := windows.UTF16PtrFromString("WinSta0")
	if err != nil {
		return fmt.Errorf("UTF16 WinSta0: %w", err)
	}
	hWinSta, _, err := procOpenWindowStation.Call(
		uintptr(unsafe.Pointer(name)),
		0,
		uintptr(windows.MAXIMUM_ALLOWED),
	)
	if hWinSta == 0 {
		return fmt.Errorf("OpenWindowStation(WinSta0): %w", err)
	}
	r, _, err := procSetProcessWindowStation.Call(hWinSta)
	if r == 0 {
		_, _, _ = procCloseWindowStation.Call(hWinSta)
		return fmt.Errorf("SetProcessWindowStation: %w", err)
	}
	log.Info("process window station set to WinSta0 (interactive)")
	return nil
}

func screenSize() (int, int) {
	w, _, _ := procGetSystemMetrics.Call(uintptr(smCxScreen))
	h, _, _ := procGetSystemMetrics.Call(uintptr(smCyScreen))
	return int(w), int(h)
}

func getDesktopName(hDesk uintptr) string {
	var buf [256]uint16
	var needed uint32
	_, _, _ = procGetUserObjectInformationW.Call(hDesk, uoiName,
		uintptr(unsafe.Pointer(&buf[0])), 512,
		uintptr(unsafe.Pointer(&needed)))
	return windows.UTF16ToString(buf[:])
}

// switchToInputDesktop opens the desktop currently receiving user input
// and sets it as the calling OS thread's desktop. Must be called from a
// goroutine locked to its OS thread via runtime.LockOSThread().
func switchToInputDesktop() (bool, string) {
	hDesk, _, _ := procOpenInputDesktop.Call(0, 0, uintptr(windows.MAXIMUM_ALLOWED))
	if hDesk == 0 {
		return false, ""
	}
	name := getDesktopName(hDesk)
	ret, _, _ := procSetThreadDesktop.Call(hDesk)
	_, _, _ = procCloseDesktop.Call(hDesk)
	return ret != 0, name
}

// gdiCapturer captures the desktop screen using GDI BitBlt.
// GDI objects (DC, DIBSection) are allocated once and reused across frames.
type gdiCapturer struct {
	mu sync.Mutex
	// ox/oy is the captured monitor's origin in virtual-screen coordinates.
	ox, oy int
	width  int
	height int

	// Pre-allocated GDI resources, reused across captures.
	memDC uintptr
	bmp   uintptr
	bits  uintptr
	// prevBmp is the bitmap memDC held before bmp was selected into it. It
	// has to go back in before bmp can be deleted: DeleteObject refuses a
	// bitmap that is still selected into a DC, and the handle leaks.
	prevBmp uintptr
}

// newGDICapturer captures the virtual-screen rectangle r, one monitor.
func newGDICapturer(r image.Rectangle) (*gdiCapturer, error) {
	if r.Empty() {
		return nil, fmt.Errorf("screen dimensions are zero")
	}
	c := &gdiCapturer{ox: r.Min.X, oy: r.Min.Y, width: r.Dx(), height: r.Dy()}
	if err := c.allocGDI(); err != nil {
		return nil, err
	}
	return c, nil
}

// allocGDI pre-allocates the compatible DC and DIB section for reuse.
func (c *gdiCapturer) allocGDI() error {
	screenDC, _, _ := procGetDC.Call(0)
	if screenDC == 0 {
		return fmt.Errorf("GetDC returned 0")
	}
	defer func() { _, _, _ = procReleaseDC.Call(0, screenDC) }()

	memDC, _, _ := procCreateCompatDC.Call(screenDC)
	if memDC == 0 {
		return fmt.Errorf("CreateCompatibleDC returned 0")
	}

	bi := bitmapInfo{
		Header: bitmapInfoHeader{
			Size:     uint32(unsafe.Sizeof(bitmapInfoHeader{})),
			Width:    int32(c.width),
			Height:   -int32(c.height), // negative = top-down DIB
			Planes:   1,
			BitCount: 32,
		},
	}

	var bits uintptr
	bmp, _, _ := procCreateDIBSection.Call(
		screenDC,
		uintptr(unsafe.Pointer(&bi)),
		dibRgbColors,
		uintptr(unsafe.Pointer(&bits)),
		0, 0,
	)
	if bmp == 0 || bits == 0 {
		_, _, _ = procDeleteDC.Call(memDC)
		return fmt.Errorf("CreateDIBSection returned 0")
	}

	prevBmp, _, _ := procSelectObject.Call(memDC, bmp)

	c.memDC = memDC
	c.bmp = bmp
	c.bits = bits
	c.prevBmp = prevBmp
	return nil
}

func (c *gdiCapturer) close() { c.freeGDI() }

func (c *gdiCapturer) size() (int, int) { return c.width, c.height }

// freeGDI releases pre-allocated GDI resources.
func (c *gdiCapturer) freeGDI() {
	if c.memDC != 0 && c.prevBmp != 0 {
		_, _, _ = procSelectObject.Call(c.memDC, c.prevBmp)
		c.prevBmp = 0
	}
	if c.bmp != 0 {
		_, _, _ = procDeleteObject.Call(c.bmp)
		c.bmp = 0
	}
	if c.memDC != 0 {
		_, _, _ = procDeleteDC.Call(c.memDC)
		c.memDC = 0
	}
	c.bits = 0
}

func (c *gdiCapturer) capture() (*image.RGBA, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.memDC == 0 {
		return nil, fmt.Errorf("GDI resources not allocated")
	}

	screenDC, _, _ := procGetDC.Call(0)
	if screenDC == 0 {
		return nil, fmt.Errorf("GetDC returned 0")
	}
	defer func() { _, _, _ = procReleaseDC.Call(0, screenDC) }()

	// SRCCOPY|CAPTUREBLT: CAPTUREBLT forces inclusion of layered/topmost
	// windows in the capture and is required for GDI BitBlt to return live
	// pixels when the session is rendered through RDP / DWM-composited
	// surfaces. Without it BitBlt reads the backing-store DIB which is
	// often empty (all-black) on RDP and headless sessions.
	ret, _, _ := procBitBlt.Call(c.memDC, 0, 0, uintptr(c.width), uintptr(c.height),
		screenDC, uintptr(c.ox), uintptr(c.oy), srccopy|captureBlt)
	if ret == 0 {
		return nil, fmt.Errorf("BitBlt returned 0")
	}

	n := c.width * c.height * 4
	raw := unsafe.Slice((*byte)(unsafe.Pointer(c.bits)), n)

	// GDI gives BGRA, the RFB encoder expects RGBA (img.Pix layout).
	// Swap R and B in bulk using uint32 operations (one load + mask + shift
	// per pixel instead of three separate byte assignments).
	img := image.NewRGBA(image.Rect(0, 0, c.width, c.height))
	swizzleBGRAtoRGBA(img.Pix, raw)
	return img, nil
}

// DesktopCapturer captures the interactive desktop, handling desktop transitions
// (login screen, UAC prompts). A dedicated OS-locked goroutine continuously
// captures frames on demand via a dedicated OS-locked goroutine (required
// because DXGI's D3D11 device context is not thread-safe). Sessions drive
// timing by calling Capture(); a short staleness cache coalesces concurrent
// requests. Capture pauses automatically when no clients are connected.
type DesktopCapturer struct {
	mu   sync.Mutex
	w, h int

	// lastFrame/lastAt implement a small staleness cache so multiple
	// near-simultaneous Capture calls share one DXGI round-trip.
	lastFrame *image.RGBA
	lastAt    time.Time

	// clients tracks the number of active VNC sessions. When zero, the
	// worker goroutine releases the underlying capturer.
	clients atomic.Int32

	// reqCh carries capture requests from sessions to the OS-locked worker.
	reqCh chan captureReq
	// ctrlCh carries display list and selection calls to the worker, which
	// owns the selection and enumerates monitors on the input desktop.
	ctrlCh chan ctrlReq
	// wake is signaled when a client connects and the worker should resume.
	wake chan struct{}
	// done is closed when Close is called, terminating the worker.
	done chan struct{}

	// cursorState holds the latest cursor sprite sampled by the worker, with
	// its position in virtual-screen coordinates. The worker calls
	// GetCursorInfo every capture and decodes a new sprite only when the
	// HCURSOR changes.
	cursorState cursorState

	// views counts the open views of each monitor; the worker closes the
	// capturer of a monitor nobody views. monitors holds the geometry and
	// frame size of each monitor with an open capturer, and primary the
	// primary monitor's ID. Guarded by mu.
	views    map[DisplayID]int
	monitors map[DisplayID]monitorFrame
	primary  DisplayID
}

// monitorFrame is a monitor's place on the virtual screen and the size of the
// frames its capturer hands out.
type monitorFrame struct {
	disp Display
	w, h int
}

// captureReq is a single capture request awaiting a reply. Reply channel is
// buffered to size 1 so the worker never blocks on a sender that's gone.
type captureReq struct {
	reply chan captureReply
	// into, when non-nil, is copied into on the worker goroutine before the
	// reply is sent. The worker recycles its output buffers, so copying there
	// is what keeps a session from reading one that a later capture has
	// already started overwriting.
	into *image.RGBA
	// display is the monitor to capture. primary asks for the primary
	// monitor instead, whatever its ID.
	display DisplayID
	primary bool
}

type captureReply struct {
	img *image.RGBA
	err error
}

// ctrlReq runs fn on the worker goroutine and closes done afterwards.
type ctrlReq struct {
	fn   func(*captureWorker)
	done chan struct{}
}

// ctrlTimeout bounds how long a display call waits for the worker to take
// it. The worker only serves requests while a client is connected.
const ctrlTimeout = 5 * time.Second

// NewDesktopCapturer creates an on-demand capturer for the active desktop.
func NewDesktopCapturer() *DesktopCapturer {
	c := &DesktopCapturer{
		wake:   make(chan struct{}, 1),
		done:   make(chan struct{}),
		reqCh:  make(chan captureReq),
		ctrlCh: make(chan ctrlReq),
	}
	go c.worker()
	return c
}

// ClientConnect increments the active client count, resuming capture if needed.
func (c *DesktopCapturer) ClientConnect() {
	c.clients.Add(1)
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// ClientDisconnect decrements the active client count. The last disconnect
// wakes the worker so it closes the capturers right away.
func (c *DesktopCapturer) ClientDisconnect() {
	if c.clients.Add(-1) <= 0 {
		c.kick()
	}
}

// kick wakes the worker without blocking.
func (c *DesktopCapturer) kick() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// Close stops the capture loop and releases resources.
func (c *DesktopCapturer) Close() {
	select {
	case <-c.done:
	default:
		close(c.done)
	}
}

// Width returns the current screen width, triggering a capture if the
// worker hasn't initialised yet. validateCapturer depends on Width/Height
// becoming non-zero promptly after ClientConnect so it doesn't reject
// brand-new sessions.
func (c *DesktopCapturer) Width() int {
	c.mu.Lock()
	w := c.w
	c.mu.Unlock()
	if w == 0 && c.clients.Load() > 0 {
		_, _ = c.Capture()
		c.mu.Lock()
		w = c.w
		c.mu.Unlock()
	}
	return w
}

// Height returns the current screen height, triggering a capture if the
// worker hasn't initialised yet (see Width). Returns 0 while no client is
// connected so callers don't deadlock against a parked worker.
func (c *DesktopCapturer) Height() int {
	c.mu.Lock()
	h := c.h
	c.mu.Unlock()
	if h == 0 && c.clients.Load() > 0 {
		_, _ = c.Capture()
		c.mu.Lock()
		h = c.h
		c.mu.Unlock()
	}
	return h
}

// Capture returns a freshly captured frame, serving from a short staleness
// cache when multiple sessions ask within freshWindow of each other. All
// real DXGI/GDI work happens on the OS-locked worker goroutine.
func (c *DesktopCapturer) Capture() (*image.RGBA, error) {
	c.mu.Lock()
	if c.lastFrame != nil && time.Since(c.lastAt) < freshWindow {
		img := c.lastFrame
		c.mu.Unlock()
		return img, nil
	}
	c.mu.Unlock()

	reply := make(chan captureReply, 1)
	select {
	case c.reqCh <- captureReq{reply: reply, primary: true}:
	case <-c.done:
		return nil, fmt.Errorf("capturer closed")
	}
	select {
	case r := <-reply:
		if r.err != nil {
			return nil, r.err
		}
		c.mu.Lock()
		c.lastFrame = r.img
		c.lastAt = time.Now()
		c.mu.Unlock()
		return r.img, nil
	case <-c.done:
		return nil, fmt.Errorf("capturer closed")
	}
}

// CaptureInto fills dst with a freshly captured frame.
//
// The worker owns a small ring of output buffers and recycles them, so the
// pointer Capture returns stops being stable a couple of captures later. This
// path does the copy on the worker instead, while it still owns the buffer, so
// a session reading at its own pace can never be overtaken. It also skips the
// staleness cache: that cache exists to share one DXGI round-trip between
// sessions asking at the same moment, and copying from it would read the same
// recycled buffer this is avoiding.
func (c *DesktopCapturer) CaptureInto(dst *image.RGBA) error {
	return c.captureInto(captureReq{into: dst, primary: true})
}

// captureInto sends req to the worker and waits for the reply.
func (c *DesktopCapturer) captureInto(req captureReq) error {
	reply := make(chan captureReply, 1)
	req.reply = reply
	select {
	case c.reqCh <- req:
	case <-c.done:
		return fmt.Errorf("capturer closed")
	}
	select {
	case r := <-reply:
		return r.err
	case <-c.done:
		return fmt.Errorf("capturer closed")
	}
}

// Displays reports the monitors of the input desktop and the primary one,
// which a new viewer starts on.
func (c *DesktopCapturer) Displays() ([]Display, DisplayID, error) {
	var (
		displays []Display
		primary  DisplayID
		err      error
	)
	if rerr := c.runOnWorker(func(w *captureWorker) {
		displays, primary, err = w.displays()
	}); rerr != nil {
		return nil, 0, rerr
	}
	return displays, primary, err
}

// ViewDisplay returns a view of the monitor with the given ID. Views of one
// monitor share its capturer, which closes once nobody views it. While a
// client is connected the capturer is opened here, so a monitor that cannot
// be captured fails the call.
func (c *DesktopCapturer) ViewDisplay(id DisplayID) (displayView, error) {
	displays, _, err := c.Displays()
	if err != nil {
		return nil, err
	}
	d, ok := findDisplay(displays, id)
	if !ok {
		return nil, errUnknownDisplay
	}
	c.mu.Lock()
	if c.views == nil {
		c.views = make(map[DisplayID]int)
	}
	c.views[id]++
	c.mu.Unlock()
	v := &windowsView{c: c, id: id, disp: d}
	// The worker serves captures only while a client is connected.
	if c.clients.Load() <= 0 {
		return v, nil
	}
	if err := c.captureInto(captureReq{display: id}); err != nil && !errors.Is(err, errFrameNotReady) {
		v.Release()
		return nil, fmt.Errorf("open display %d: %w", id, err)
	}
	return v, nil
}

// viewedLocked reports whether a view of monitor id is open. Caller holds
// c.mu.
func (c *DesktopCapturer) viewedLocked(id DisplayID) bool {
	return c.views[id] > 0
}

// windowsView is one session's view of a single monitor.
type windowsView struct {
	c  *DesktopCapturer
	id DisplayID
	// disp is the monitor's geometry when the view opened, used until its
	// capturer reports the current one.
	disp     Display
	released bool
}

// frame returns the monitor's geometry and frame size, capturing once to
// open its capturer when none is open yet.
func (v *windowsView) frame() monitorFrame {
	v.c.mu.Lock()
	f, ok := v.c.monitors[v.id]
	v.c.mu.Unlock()
	if ok {
		return f
	}
	if v.c.clients.Load() > 0 {
		_ = v.c.captureInto(captureReq{display: v.id, into: nil})
		v.c.mu.Lock()
		f, ok = v.c.monitors[v.id]
		v.c.mu.Unlock()
		if ok {
			return f
		}
	}
	return monitorFrame{disp: v.disp, w: v.disp.Width, h: v.disp.Height}
}

// Width returns the width of the view's frames.
func (v *windowsView) Width() int { return v.frame().w }

// Height returns the height of the view's frames.
func (v *windowsView) Height() int { return v.frame().h }

// Capture returns a fresh frame of the view's monitor.
func (v *windowsView) Capture() (*image.RGBA, error) {
	reply := make(chan captureReply, 1)
	select {
	case v.c.reqCh <- captureReq{reply: reply, display: v.id}:
	case <-v.c.done:
		return nil, fmt.Errorf("capturer closed")
	}
	select {
	case r := <-reply:
		return r.img, r.err
	case <-v.c.done:
		return nil, fmt.Errorf("capturer closed")
	}
}

// CaptureInto fills dst with a fresh frame of the view's monitor.
func (v *windowsView) CaptureInto(dst *image.RGBA) error {
	return v.c.captureInto(captureReq{into: dst, display: v.id})
}

// Cursor returns the cursor sprite: it does not depend on the monitor.
func (v *windowsView) Cursor() (*image.RGBA, int, int, uint64, error) {
	return v.c.Cursor()
}

// CursorPos returns the cursor position in the view's frame.
func (v *windowsView) CursorPos() (int, int, error) {
	return v.c.cursorPosOn(v.frame())
}

// DisplayID reports the monitor the view shows.
func (v *windowsView) DisplayID() DisplayID { return v.id }

// Release drops the view's claim on its monitor's capturer. The last view
// of a monitor wakes the worker, which closes the capturer unless a new view
// claimed it in the meantime.
func (v *windowsView) Release() {
	v.c.mu.Lock()
	if v.released {
		v.c.mu.Unlock()
		return
	}
	v.released = true
	if v.c.views[v.id] > 0 {
		v.c.views[v.id]--
	}
	last := v.c.views[v.id] == 0
	v.c.mu.Unlock()
	if last {
		v.c.kick()
	}
}

// runOnWorker runs fn on the OS-locked worker goroutine and waits for it.
// Only the hand-off is bounded by ctrlTimeout: once the worker took fn it
// runs to completion, writing the caller's results, so the wait for it ends
// only when fn returns or the capturer closes.
func (c *DesktopCapturer) runOnWorker(fn func(*captureWorker)) error {
	req := ctrlReq{fn: fn, done: make(chan struct{})}
	timer := time.NewTimer(ctrlTimeout)
	defer timer.Stop()
	select {
	case c.ctrlCh <- req:
	case <-c.done:
		return fmt.Errorf("capturer closed")
	case <-timer.C:
		return fmt.Errorf("capture worker not serving requests")
	}
	select {
	case <-req.done:
		return nil
	case <-c.done:
		return fmt.Errorf("capturer closed")
	}
}

// waitForClient blocks until a client connects or the capturer is closed.
func (c *DesktopCapturer) waitForClient() bool {
	if c.clients.Load() > 0 {
		return true
	}
	select {
	case <-c.wake:
		return true
	case <-c.done:
		return false
	}
}

// worker owns DXGI/GDI state on its OS-locked thread and services capture
// requests from sessions. No background ticker: a capture happens only when
// a session asks for one (throttled by Capture()'s staleness cache).
func (c *DesktopCapturer) worker() {
	runtime.LockOSThread()

	// When running as a Windows service (Session 0), we need to attach to the
	// interactive window station before OpenInputDesktop will succeed.
	if err := setupInteractiveWindowStation(); err != nil {
		log.Warnf("attach to interactive window station: %v", err)
	}

	w := &captureWorker{c: c}
	defer w.closeAll()

	for {
		if !c.waitForClient() {
			return
		}
		// Drop the capturer when all clients have disconnected so we don't
		// hold the DXGI duplication or GDI DC on an idle peer.
		if c.clients.Load() <= 0 {
			w.closeAll()
			continue
		}
		if !w.handleNextRequest() {
			return
		}
	}
}

// frameCapturer is the per-backend interface used by the worker. DXGI and
// GDI implementations both satisfy it.
type frameCapturer interface {
	capture() (*image.RGBA, error)
	// size returns the frame size the capturer hands out.
	size() (int, int)
	close()
}

// errFrameNotReady is the capture error that means "healthy, but nothing to
// hand out yet". The worker answers the request with it and keeps the
// capturer, where any other error tears the capturer down and rebuilds it.
var errFrameNotReady = errors.New("no frame captured yet")

// captureWorker owns the worker goroutine's mutable state. Extracted into a
// struct so the request/desktop/init logic can live on small methods and the
// outer worker() stays a thin loop.
type captureWorker struct {
	c *DesktopCapturer
	// caps holds the open capturer of each monitor someone captures from.
	caps         map[DisplayID]*monitorCapturer
	desktopFails int
	lastDesktop  string
	// nextInitRetry is the earliest time a monitor's capturer may be
	// opened again after a failure.
	nextInitRetry map[DisplayID]time.Time
	cursor        cursorSampler
	// lastBackend records the last capturer kind that came out of
	// createCapturer ("dxgi" or "gdi"); used to demote repeat "using X"
	// and DXGI-unavailable logs to debug when nothing changed.
	lastBackend string
	// lastDXGIErr is the textual DXGI failure printed in the most recent
	// fallback warning; suppresses repeat warns when DXGI keeps failing
	// the same way across desktop changes (login -> lock -> login).
	lastDXGIErr string
}

// monitorCapturer is an open capturer and the monitor it shows, in
// virtual-screen coordinates.
type monitorCapturer struct {
	fc   frameCapturer
	disp Display
}

// handleNextRequest waits for either shutdown or a capture request and runs
// the request through prepCapturer/capture. Returns false when the worker
// should exit.
func (w *captureWorker) handleNextRequest() bool {
	select {
	case <-w.c.done:
		return false
	case req := <-w.c.reqCh:
		w.serveRequest(req)
		return true
	case req := <-w.c.ctrlCh:
		req.fn(w)
		close(req.done)
		return true
	case <-w.c.wake:
		// A view was released or the last client left.
		w.closeAllUnviewed()
		return true
	}
}

// displays lists the monitors of the input desktop and the primary one. A
// monitor that is gone or moved has its capturer closed, so the next capture
// opens one for the monitor's current rectangle.
func (w *captureWorker) displays() ([]Display, DisplayID, error) {
	if err := w.refreshDesktop(); err != nil {
		return nil, 0, err
	}
	displays, _, err := windowsMonitors()
	if err != nil {
		return nil, 0, err
	}
	if len(displays) == 0 {
		return nil, 0, errors.New("no monitors")
	}
	w.closeChanged(displays)
	d, _ := pickDisplay(displays, DisplayAll)
	return displays, d.ID, nil
}

// closeChanged closes the capturers of monitors missing from displays or
// listed with other geometry than they were opened with.
func (w *captureWorker) closeChanged(displays []Display) {
	for id, mc := range w.caps {
		if d, ok := findDisplay(displays, id); ok && d == mc.disp {
			continue
		}
		log.Debugf("closing capturer of display %d: the monitor is gone or changed", id)
		w.closeCapturer(id)
	}
}

// resolveDisplay finds the monitor a request asks for and its GDI device
// name. A request for the primary monitor without a monitor list falls back
// to the primary monitor at the virtual-screen origin and an empty device
// name.
func (w *captureWorker) resolveDisplay(req captureReq) (Display, string, error) {
	displays, devices, err := windowsMonitors()
	if err != nil || len(displays) == 0 {
		if !req.primary {
			return Display{}, "", fmt.Errorf("monitor list unavailable: %w", err)
		}
		log.Debugf("monitor list unavailable, capturing the primary monitor: %v", err)
		sw, sh := screenSize()
		return Display{Width: sw, Height: sh, Primary: true}, "", nil
	}
	if req.primary {
		d, _ := pickDisplay(displays, DisplayAll)
		return d, devices[d.ID], nil
	}
	d, ok := findDisplay(displays, req.display)
	if !ok {
		return Display{}, "", fmt.Errorf("display %d is gone", req.display)
	}
	return d, devices[d.ID], nil
}

func (w *captureWorker) serveRequest(req captureReq) {
	mc, err := w.prepCapturer(req)
	if err != nil {
		w.reply(req, captureReply{err: err})
		return
	}
	defer w.closeUnviewed(mc.disp.ID)
	img, err := mc.fc.capture()
	if errors.Is(err, errFrameNotReady) {
		log.Tracef("capture: %v", err)
		w.reply(req, captureReply{err: err})
		return
	}
	if err != nil {
		log.Debugf("capture display %d: %v", mc.disp.ID, err)
		w.closeCapturer(mc.disp.ID)
		w.setRetry(mc.disp.ID, 100*time.Millisecond)
		w.reply(req, captureReply{err: err})
		return
	}
	if snap, err := w.cursor.sample(); err != nil {
		w.c.cursorState.store(&cursorSnapshot{err: err})
	} else {
		w.c.cursorState.store(snap)
	}

	if req.into != nil {
		if req.into.Rect != img.Rect {
			w.reply(req, captureReply{err: fmt.Errorf("dst size mismatch: dst=%v capturer=%v", req.into.Rect, img.Rect)})
			return
		}
		copy(req.into.Pix, img.Pix)
		w.reply(req, captureReply{img: req.into})
		return
	}

	w.reply(req, captureReply{img: img})
}

// reply answers req when it carries a reply channel.
func (w *captureWorker) reply(req captureReq, r captureReply) {
	if req.reply != nil {
		req.reply <- r
	}
}

// prepCapturer switches to the input desktop, handles desktop-change
// teardown, and opens the requested monitor's capturer on demand. Backoff
// state is tracked per monitor in w.nextInitRetry.
func (w *captureWorker) prepCapturer(req captureReq) (*monitorCapturer, error) {
	if err := w.refreshDesktop(); err != nil {
		return nil, err
	}
	if !req.primary {
		if mc := w.caps[req.display]; mc != nil {
			return mc, nil
		}
	}
	d, device, err := w.resolveDisplay(req)
	if err != nil {
		return nil, err
	}
	if mc := w.caps[d.ID]; mc != nil {
		return mc, nil
	}
	if time.Now().Before(w.nextInitRetry[d.ID]) {
		return nil, fmt.Errorf("capturer init backing off")
	}
	fc, err := w.createCapturer(d, device)
	if err != nil {
		w.setRetry(d.ID, 500*time.Millisecond)
		return nil, err
	}
	mc := &monitorCapturer{fc: fc, disp: d}
	if w.caps == nil {
		w.caps = make(map[DisplayID]*monitorCapturer)
	}
	w.caps[d.ID] = mc
	w.publishFrame(mc)
	return mc, nil
}

// publishFrame records an opened monitor's geometry and frame size for the
// views and the capturer's own Width and Height.
func (w *captureWorker) publishFrame(mc *monitorCapturer) {
	d := mc.disp
	sw, sh := mc.fc.size()
	w.c.mu.Lock()
	prev, had := w.c.monitors[d.ID]
	if w.c.monitors == nil {
		w.c.monitors = make(map[DisplayID]monitorFrame)
	}
	w.c.monitors[d.ID] = monitorFrame{disp: d, w: sw, h: sh}
	if d.Primary || d.ID == DisplayAll {
		w.c.primary = d.ID
		w.c.w, w.c.h = sw, sh
	}
	w.c.mu.Unlock()
	if !had || prev.w != sw || prev.h != sh {
		log.Infof("screen capturer ready: %dx%d, display %d (%s)", sw, sh, d.ID, d.Name)
	} else {
		log.Debugf("screen capturer ready: %dx%d, display %d (%s)", sw, sh, d.ID, d.Name)
	}
}

// setRetry holds off reopening monitor id's capturer for d.
func (w *captureWorker) setRetry(id DisplayID, d time.Duration) {
	if w.nextInitRetry == nil {
		w.nextInitRetry = make(map[DisplayID]time.Time)
	}
	w.nextInitRetry[id] = time.Now().Add(d)
}

// closeUnviewed closes the capturers of monitors nobody views, except keep,
// the one just captured.
func (w *captureWorker) closeUnviewed(keep DisplayID) {
	w.closeUnviewedIf(func(id DisplayID) bool { return id != keep })
}

// closeAllUnviewed closes the capturers of every monitor nobody views.
func (w *captureWorker) closeAllUnviewed() {
	w.closeUnviewedIf(func(DisplayID) bool { return true })
}

// closeUnviewedIf closes the capturers of monitors nobody views for which
// eligible reports true.
func (w *captureWorker) closeUnviewedIf(eligible func(DisplayID) bool) {
	w.c.mu.Lock()
	var unviewed []DisplayID
	for id := range w.caps {
		if eligible(id) && !w.c.viewedLocked(id) {
			unviewed = append(unviewed, id)
		}
	}
	w.c.mu.Unlock()
	for _, id := range unviewed {
		log.Debugf("closing capturer of display %d: nobody views it", id)
		w.closeCapturer(id)
	}
}

// refreshDesktop tracks the active input desktop. When it changes (lock
// screen, fast-user-switch) the existing capturer is dropped so the next
// call rebuilds one against the new desktop.
func (w *captureWorker) refreshDesktop() error {
	ok, desk := switchToInputDesktop()
	if !ok {
		w.desktopFails++
		if w.desktopFails == 1 || w.desktopFails%100 == 0 {
			log.Warnf("switchToInputDesktop failed (count=%d), no interactive desktop session?", w.desktopFails)
		}
		return fmt.Errorf("no interactive desktop")
	}
	if w.desktopFails > 0 {
		log.Infof("switchToInputDesktop recovered after %d failures, desktop=%q", w.desktopFails, desk)
		w.desktopFails = 0
	}
	if desk != w.lastDesktop {
		log.Infof("desktop changed: %q -> %q", w.lastDesktop, desk)
		w.lastDesktop = desk
		w.closeAll()
	}
	return nil
}

// createCapturer opens a capturer for monitor d, driven by the GDI display
// device, preferring DXGI and falling back to GDI.
func (w *captureWorker) createCapturer(d Display, device string) (frameCapturer, error) {
	dc, err := newDXGICapturer(device)
	if err == nil {
		if w.lastBackend != "dxgi" {
			log.Info("using DXGI Desktop Duplication for capture")
		} else {
			log.Debug("using DXGI Desktop Duplication for capture")
		}
		w.lastBackend = "dxgi"
		w.lastDXGIErr = ""
		return dc, nil
	}
	errStr := err.Error()
	if errStr != w.lastDXGIErr {
		log.Warnf("DXGI Desktop Duplication unavailable, falling back to slower GDI BitBlt: %v", err)
		w.lastDXGIErr = errStr
	} else {
		log.Debugf("DXGI Desktop Duplication still unavailable, falling back to slower GDI BitBlt: %v", err)
	}
	gc, err := newGDICapturer(image.Rect(d.X, d.Y, d.X+d.Width, d.Y+d.Height))
	if err != nil {
		return nil, err
	}
	if w.lastBackend != "gdi" {
		log.Info("using GDI BitBlt for capture")
	} else {
		log.Debug("using GDI BitBlt for capture")
	}
	w.lastBackend = "gdi"
	return gc, nil
}

// closeCapturer closes monitor id's capturer and forgets its frame size.
func (w *captureWorker) closeCapturer(id DisplayID) {
	mc := w.caps[id]
	if mc == nil {
		return
	}
	mc.fc.close()
	delete(w.caps, id)
	w.c.mu.Lock()
	delete(w.c.monitors, id)
	w.c.mu.Unlock()
}

// closeAll closes every open capturer.
func (w *captureWorker) closeAll() {
	for id := range w.caps {
		w.closeCapturer(id)
	}
}

var (
	_ ScreenCapturer       = (*DesktopCapturer)(nil)
	_ captureIntoer        = (*DesktopCapturer)(nil)
	_ displaySelector      = (*DesktopCapturer)(nil)
	_ displayView          = (*windowsView)(nil)
	_ captureIntoer        = (*windowsView)(nil)
	_ cursorSource         = (*windowsView)(nil)
	_ cursorPositionSource = (*windowsView)(nil)
)
