//go:build darwin && !ios

package server

import (
	"errors"
	"fmt"
	"hash/maphash"
	"image"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
	log "github.com/sirupsen/logrus"
)

var darwinCaptureOnce sync.Once

var (
	cgMainDisplayID              func() uint32
	cgGetActiveDisplayList       func(uint32, *uint32, *uint32) int32
	cgDisplayBounds              func(uint32) cgRect
	cgDisplayIsMain              func(uint32) uint32
	cgDisplayIsBuiltin           func(uint32) uint32
	cgDisplayPixelsWide          func(uint32) uintptr
	cgDisplayPixelsHigh          func(uint32) uintptr
	cgDisplayCreateImage         func(uint32) uintptr
	cgImageGetWidth              func(uintptr) uintptr
	cgImageGetHeight             func(uintptr) uintptr
	cgImageGetBytesPerRow        func(uintptr) uintptr
	cgImageGetBitsPerPixel       func(uintptr) uintptr
	cgImageGetDataProvider       func(uintptr) uintptr
	cgDataProviderCopyData       func(uintptr) uintptr
	cgImageRelease               func(uintptr)
	cfDataGetLength              func(uintptr) int64
	cfDataGetBytePtr             func(uintptr) uintptr
	cfRelease                    func(uintptr)
	cgRequestScreenCaptureAccess func() bool
	// cgPreflightScreenCaptureAccess reads the decision without prompting. Kept
	// for the diagnostic in RequestScreenRecording until it is known whether it
	// can be trusted in the agent.
	cgPreflightScreenCaptureAccess func() bool
	cgEventCreate                  func(uintptr) uintptr
	cgEventGetLocation             func(uintptr) cgPoint
	darwinCaptureReady             bool
)

// cgPoint mirrors CoreGraphics CGPoint: two doubles, 16 bytes, returned
// in registers on Darwin amd64/arm64. Used to receive cursor coordinates
// from CGEventGetLocation via purego.
type cgPoint struct {
	X, Y float64
}

// cgRect mirrors CoreGraphics CGRect (origin then size, four doubles).
// Flattened so purego treats it as a homogeneous float aggregate.
type cgRect struct {
	X, Y, W, H float64
}

// maxMacDisplays caps the CGGetActiveDisplayList query.
const maxMacDisplays = 16

func initDarwinCapture() {
	darwinCaptureOnce.Do(func() {
		cg, err := purego.Dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			log.Debugf("load CoreGraphics: %v", err)
			return
		}
		cf, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			log.Debugf("load CoreFoundation: %v", err)
			return
		}

		purego.RegisterLibFunc(&cgMainDisplayID, cg, "CGMainDisplayID")
		purego.RegisterLibFunc(&cgGetActiveDisplayList, cg, "CGGetActiveDisplayList")
		purego.RegisterLibFunc(&cgDisplayBounds, cg, "CGDisplayBounds")
		purego.RegisterLibFunc(&cgDisplayIsMain, cg, "CGDisplayIsMain")
		purego.RegisterLibFunc(&cgDisplayIsBuiltin, cg, "CGDisplayIsBuiltin")
		purego.RegisterLibFunc(&cgDisplayPixelsWide, cg, "CGDisplayPixelsWide")
		purego.RegisterLibFunc(&cgDisplayPixelsHigh, cg, "CGDisplayPixelsHigh")
		purego.RegisterLibFunc(&cgDisplayCreateImage, cg, "CGDisplayCreateImage")
		purego.RegisterLibFunc(&cgImageGetWidth, cg, "CGImageGetWidth")
		purego.RegisterLibFunc(&cgImageGetHeight, cg, "CGImageGetHeight")
		purego.RegisterLibFunc(&cgImageGetBytesPerRow, cg, "CGImageGetBytesPerRow")
		purego.RegisterLibFunc(&cgImageGetBitsPerPixel, cg, "CGImageGetBitsPerPixel")
		purego.RegisterLibFunc(&cgImageGetDataProvider, cg, "CGImageGetDataProvider")
		purego.RegisterLibFunc(&cgDataProviderCopyData, cg, "CGDataProviderCopyData")
		purego.RegisterLibFunc(&cgImageRelease, cg, "CGImageRelease")
		purego.RegisterLibFunc(&cfDataGetLength, cf, "CFDataGetLength")
		purego.RegisterLibFunc(&cfDataGetBytePtr, cf, "CFDataGetBytePtr")
		purego.RegisterLibFunc(&cfRelease, cf, "CFRelease")

		// CGRequestScreenCaptureAccess (macOS 11+) raises its dialog on the first
		// call in a process and reports the decision as it stands, without waiting
		// for the user. Its Preflight companion never prompts but has a reputation
		// for lying on Sequoia, see RequestScreenRecording.
		if sym, err := purego.Dlsym(cg, "CGRequestScreenCaptureAccess"); err == nil {
			purego.RegisterFunc(&cgRequestScreenCaptureAccess, sym)
		}
		if sym, err := purego.Dlsym(cg, "CGPreflightScreenCaptureAccess"); err == nil {
			purego.RegisterFunc(&cgPreflightScreenCaptureAccess, sym)
		}
		// CGEventCreate / CGEventGetLocation feed the cursor position used
		// by remote-cursor compositing. Optional; absence reports as a
		// position-source error and disables that feature on this host.
		if sym, err := purego.Dlsym(cg, "CGEventCreate"); err == nil {
			purego.RegisterFunc(&cgEventCreate, sym)
		}
		if sym, err := purego.Dlsym(cg, "CGEventGetLocation"); err == nil {
			purego.RegisterFunc(&cgEventGetLocation, sym)
		}

		darwinCaptureReady = true
	})
}

// CGCapturer captures one macOS display using Core Graphics.
type CGCapturer struct {
	displayID uint32
	w, h      int
	// downscale is 1 for pixel-perfect, 2 for Retina 2:1 box-filter downscale.
	downscale int
	// logicalW/logicalH are the display's size in logical points, the unit
	// CGEventGetLocation reports the cursor in. Kept so CursorPos can convert
	// into the framebuffer's own pixel grid, which differs from it whenever
	// the display is Retina.
	logicalW, logicalH int
	hashSeed           maphash.Seed
	lastHash           uint64
	hasHash            bool
	// cursor lazily binds the private CGSCreateCurrentCursorImage symbol
	// so we can emit the Cursor pseudo-encoding without a per-frame cost
	// on builds that never query it.
	cursorOnce sync.Once
	cursor     *cgCursor
}

// RequestScreenRecording asks the console user for Screen Recording and reports
// whether it is granted. Called once at agent startup, which is the only place it
// can work: TCC prompts at most once in the lifetime of a process, and the daemon
// is a LaunchDaemon, where a request for a user-scope service is dropped without
// ever showing a dialog.
//
// Capture cannot stand in for this check. Without the permission
// CGDisplayCreateImage still succeeds and returns the desktop picture with every
// window missing, so a failing capture is not how a missing grant shows up, and a
// successful one is no proof of having it.
//
// The call returns the decision as it stands and raises its dialog in the
// background, so the answer it reports is the state before the user gets a say. A
// grant takes effect immediately, so the session the dialog interrupted goes on to
// show the real screen without needing a new process.
//
// It deliberately does not open System Settings when the answer is no. The dialog
// is still on screen at that point, and putting the pane up alongside it leaves
// two things competing for one decision. A dismissed dialog needs no fallback
// either: the agent is recycled per connection, so the next one asks again.
func RequestScreenRecording() bool {
	initDarwinCapture()
	if !darwinCaptureReady || cgRequestScreenCaptureAccess == nil {
		// Nothing to ask with, so Settings is the only route left.
		openPrivacyPane("Privacy_ScreenCapture")
		log.Warn("cannot ask for Screen Recording permission on this macOS. " +
			"Opened System Settings > Privacy & Security > Screen Recording; enable netbird there.")
		return false
	}
	// Read the silent check first: the request below can change what it reports.
	// Logged to settle whether it can be trusted here, in the console-user agent,
	// having proven unreliable in the daemon where the request is dropped outright.
	preflight := "unavailable"
	if cgPreflightScreenCaptureAccess != nil {
		preflight = strconv.FormatBool(cgPreflightScreenCaptureAccess())
	}

	granted := cgRequestScreenCaptureAccess()
	log.Infof("Screen Recording: granted=%v (preflight reported %s)", granted, preflight)
	if !granted {
		log.Warn("Screen Recording permission not granted, the screen shows no windows until it is")
	}
	return granted
}

// NewCGCapturer creates a screen capturer for the display with the given
// CoreGraphics display ID.
func NewCGCapturer(displayID uint32) (*CGCapturer, error) {
	initDarwinCapture()
	if !darwinCaptureReady {
		return nil, fmt.Errorf("CoreGraphics not available")
	}

	c := &CGCapturer{displayID: displayID, downscale: 1, hashSeed: maphash.MakeSeed()}

	img, err := c.Capture()
	if err != nil {
		return nil, fmt.Errorf("probe capture: %w", err)
	}
	nativeW := img.Rect.Dx()
	nativeH := img.Rect.Dy()
	c.hasHash = false
	if nativeW == 0 || nativeH == 0 {
		return nil, errors.New("display dimensions are zero")
	}

	logicalW := int(cgDisplayPixelsWide(displayID))
	logicalH := int(cgDisplayPixelsHigh(displayID))

	// Enable 2:1 downscale on Retina unless explicitly disabled. Cuts pixel
	// count 4x, shrinking convert, diff, and wire data proportionally.
	if !retinaDownscaleDisabled() && nativeW >= 2*logicalW && nativeH >= 2*logicalH && nativeW%2 == 0 && nativeH%2 == 0 {
		c.downscale = 2
	}
	c.w = nativeW / c.downscale
	c.h = nativeH / c.downscale
	c.logicalW, c.logicalH = logicalW, logicalH

	log.Infof("macOS capturer ready: %dx%d (native %dx%d, logical %dx%d, downscale=%d, display=%d)",
		c.w, c.h, nativeW, nativeH, logicalW, logicalH, c.downscale, displayID)
	return c, nil
}

func retinaDownscaleDisabled() bool {
	v := os.Getenv(EnvVNCDisableDownscale)
	if v == "" {
		return false
	}
	disabled, err := strconv.ParseBool(v)
	if err != nil {
		log.Warnf("parse %s: %v", EnvVNCDisableDownscale, err)
		return false
	}
	return disabled
}

// Width returns the screen width.
func (c *CGCapturer) Width() int { return c.w }

// Height returns the screen height.
func (c *CGCapturer) Height() int { return c.h }

// CaptureInto writes a fresh frame directly into dst, skipping the
// per-frame image.RGBA allocation that Capture() does. It always fills
// dst: the capturer is shared across all sessions, so dedup here would
// starve every consumer but the first one to poll after a change.
// Per-session prevFrame diffing in the session layer handles no-op frames.
func (c *CGCapturer) CaptureInto(dst *image.RGBA) error {
	cgImage := cgDisplayCreateImage(c.displayID)
	if cgImage == 0 {
		return fmt.Errorf("CGDisplayCreateImage returned nil (screen recording permission?)")
	}
	defer cgImageRelease(cgImage)
	w := int(cgImageGetWidth(cgImage))
	h := int(cgImageGetHeight(cgImage))
	bytesPerRow := int(cgImageGetBytesPerRow(cgImage))
	bpp := int(cgImageGetBitsPerPixel(cgImage))
	provider := cgImageGetDataProvider(cgImage)
	if provider == 0 {
		return fmt.Errorf("CGImageGetDataProvider returned nil")
	}
	cfData := cgDataProviderCopyData(provider)
	if cfData == 0 {
		return fmt.Errorf("CGDataProviderCopyData returned nil")
	}
	defer cfRelease(cfData)
	dataLen := int(cfDataGetLength(cfData))
	dataPtr := cfDataGetBytePtr(cfData)
	if dataPtr == 0 || dataLen == 0 {
		return fmt.Errorf("empty image data")
	}
	src := unsafe.Slice((*byte)(unsafe.Pointer(dataPtr)), dataLen)

	ds := c.downscale
	if ds < 1 {
		ds = 1
	}
	outW := w / ds
	outH := h / ds
	if dst.Rect.Dx() != outW || dst.Rect.Dy() != outH {
		return fmt.Errorf("dst size mismatch: dst=%dx%d capturer=%dx%d",
			dst.Rect.Dx(), dst.Rect.Dy(), outW, outH)
	}
	bytesPerPixel := bpp / 8
	if bytesPerPixel == 4 && ds == 1 {
		convertBGRAToRGBA(dst.Pix, dst.Stride, src, bytesPerRow, w, h)
		return nil
	}
	if bytesPerPixel == 4 && ds == 2 {
		convertBGRAToRGBADownscale2(dst.Pix, dst.Stride, src, bytesPerRow, outW, outH)
		return nil
	}
	for row := 0; row < outH; row++ {
		srcOff := row * ds * bytesPerRow
		dstOff := row * dst.Stride
		for col := 0; col < outW; col++ {
			si := srcOff + col*ds*bytesPerPixel
			di := dstOff + col*4
			dst.Pix[di+0] = src[si+2]
			dst.Pix[di+1] = src[si+1]
			dst.Pix[di+2] = src[si+0]
			dst.Pix[di+3] = 0xff
		}
	}
	return nil
}

func (c *CGCapturer) Capture() (*image.RGBA, error) {
	cgImage := cgDisplayCreateImage(c.displayID)
	if cgImage == 0 {
		return nil, fmt.Errorf("CGDisplayCreateImage returned nil (screen recording permission?)")
	}
	defer cgImageRelease(cgImage)

	w := int(cgImageGetWidth(cgImage))
	h := int(cgImageGetHeight(cgImage))
	bytesPerRow := int(cgImageGetBytesPerRow(cgImage))
	bpp := int(cgImageGetBitsPerPixel(cgImage))

	provider := cgImageGetDataProvider(cgImage)
	if provider == 0 {
		return nil, fmt.Errorf("CGImageGetDataProvider returned nil")
	}

	cfData := cgDataProviderCopyData(provider)
	if cfData == 0 {
		return nil, fmt.Errorf("CGDataProviderCopyData returned nil")
	}
	defer cfRelease(cfData)

	dataLen := int(cfDataGetLength(cfData))
	dataPtr := cfDataGetBytePtr(cfData)
	if dataPtr == 0 || dataLen == 0 {
		return nil, fmt.Errorf("empty image data")
	}

	src := unsafe.Slice((*byte)(unsafe.Pointer(dataPtr)), dataLen)

	hash := maphash.Bytes(c.hashSeed, src)
	if c.hasHash && hash == c.lastHash {
		return nil, errFrameUnchanged
	}
	c.lastHash = hash
	c.hasHash = true

	ds := c.downscale
	if ds < 1 {
		ds = 1
	}
	outW := w / ds
	outH := h / ds
	img := image.NewRGBA(image.Rect(0, 0, outW, outH))

	bytesPerPixel := bpp / 8
	switch {
	case bytesPerPixel == 4 && ds == 1:
		convertBGRAToRGBA(img.Pix, img.Stride, src, bytesPerRow, w, h)
	case bytesPerPixel == 4 && ds == 2:
		convertBGRAToRGBADownscale2(img.Pix, img.Stride, src, bytesPerRow, outW, outH)
	default:
		convertBGRAToRGBAGeneric(img.Pix, img.Stride, src, bytesPerRow, bgraDownscaleParams{outW: outW, outH: outH, bytesPerPixel: bytesPerPixel, ds: ds})
	}

	return img, nil
}

type bgraDownscaleParams struct {
	outW, outH, bytesPerPixel, ds int
}

// convertBGRAToRGBAGeneric is the slow per-pixel fallback for non-4-bytes
// or non-1/2 downscale formats. Always available regardless of the source
// format quirks the fast paths optimize for.
func convertBGRAToRGBAGeneric(dst []byte, dstStride int, src []byte, srcStride int, p bgraDownscaleParams) {
	for row := 0; row < p.outH; row++ {
		srcOff := row * p.ds * srcStride
		dstOff := row * dstStride
		for col := 0; col < p.outW; col++ {
			si := srcOff + col*p.ds*p.bytesPerPixel
			di := dstOff + col*4
			dst[di+0] = src[si+2]
			dst[di+1] = src[si+1]
			dst[di+2] = src[si+0]
			dst[di+3] = 0xff
		}
	}
}

// convertBGRAToRGBADownscale2 averages every 2x2 BGRA block into one RGBA
// output pixel, parallelised across GOMAXPROCS cores. outW and outH are the
// destination dimensions (source is 2*outW by 2*outH).
func convertBGRAToRGBADownscale2(dst []byte, dstStride int, src []byte, srcStride, outW, outH int) {
	workers := runtime.GOMAXPROCS(0)
	if workers > outH {
		workers = outH
	}
	if workers < 1 || outH < 32 {
		workers = 1
	}

	convertRows := func(y0, y1 int) {
		for row := y0; row < y1; row++ {
			srcRow0 := 2 * row * srcStride
			srcRow1 := srcRow0 + srcStride
			dstOff := row * dstStride
			for col := 0; col < outW; col++ {
				s0 := srcRow0 + col*8
				s1 := srcRow1 + col*8
				b := (uint32(src[s0]) + uint32(src[s0+4]) + uint32(src[s1]) + uint32(src[s1+4])) >> 2
				g := (uint32(src[s0+1]) + uint32(src[s0+5]) + uint32(src[s1+1]) + uint32(src[s1+5])) >> 2
				r := (uint32(src[s0+2]) + uint32(src[s0+6]) + uint32(src[s1+2]) + uint32(src[s1+6])) >> 2
				di := dstOff + col*4
				dst[di+0] = byte(r)
				dst[di+1] = byte(g)
				dst[di+2] = byte(b)
				dst[di+3] = 0xff
			}
		}
	}

	if workers == 1 {
		convertRows(0, outH)
		return
	}

	var wg sync.WaitGroup
	chunk := (outH + workers - 1) / workers
	for i := 0; i < workers; i++ {
		y0 := i * chunk
		y1 := y0 + chunk
		if y1 > outH {
			y1 = outH
		}
		if y0 >= y1 {
			break
		}
		wg.Add(1)
		go func(y0, y1 int) {
			defer wg.Done()
			convertRows(y0, y1)
		}(y0, y1)
	}
	wg.Wait()
}

// convertBGRAToRGBA swaps R/B channels using uint32 word operations, and
// parallelises across GOMAXPROCS cores for large images.
func convertBGRAToRGBA(dst []byte, dstStride int, src []byte, srcStride, w, h int) {
	workers := runtime.GOMAXPROCS(0)
	if workers > h {
		workers = h
	}
	if workers < 1 || h < 64 {
		workers = 1
	}

	convertRows := func(y0, y1 int) {
		rowBytes := w * 4
		for row := y0; row < y1; row++ {
			dstRow := dst[row*dstStride : row*dstStride+rowBytes]
			srcRow := src[row*srcStride : row*srcStride+rowBytes]
			dstU := unsafe.Slice((*uint32)(unsafe.Pointer(&dstRow[0])), w)
			srcU := unsafe.Slice((*uint32)(unsafe.Pointer(&srcRow[0])), w)
			for i, p := range srcU {
				dstU[i] = (p & 0xff00ff00) | ((p & 0x000000ff) << 16) | ((p & 0x00ff0000) >> 16) | 0xff000000
			}
		}
	}

	if workers == 1 {
		convertRows(0, h)
		return
	}

	var wg sync.WaitGroup
	chunk := (h + workers - 1) / workers
	for i := 0; i < workers; i++ {
		y0 := i * chunk
		y1 := y0 + chunk
		if y1 > h {
			y1 = h
		}
		if y0 >= y1 {
			break
		}
		wg.Add(1)
		go func(y0, y1 int) {
			defer wg.Done()
			convertRows(y0, y1)
		}(y0, y1)
	}
	wg.Wait()
}

// MacPoller wraps CGCapturer with a staleness-cached on-demand Capture:
// sessions drive captures themselves from their encoder goroutine, so we
// don't need a background ticker. The last result is cached for a short
// window so concurrent sessions coalesce into one capture.
//
// The capturer is allocated lazily on first use and released when all
// clients disconnect. Init is retried with backoff because a display can be
// momentarily unable to hand out a frame, on a mode change or a display switch.
type MacPoller struct {
	mu sync.Mutex

	// caps holds the open capturer of each display someone looks at,
	// keyed by CoreGraphics display ID. Capturers hold no OS resources, so
	// they stay open until the last client leaves.
	caps map[DisplayID]*CGCapturer
	// main is the main display, which the poller's own methods capture.
	main DisplayID
	w, h int

	lastFrame *image.RGBA
	lastAt    time.Time

	clients atomic.Int32
	// initFails and initBackoffUntil hold each display's consecutive open
	// failures and the earliest next attempt, so a display that cannot be
	// opened does not hold off the others.
	initFails        map[DisplayID]int
	initBackoffUntil map[DisplayID]time.Time
	closed           bool
}

// macInitRetryBackoffFor returns the delay we wait between init attempts
// after consecutive failures. Repeated failures mean the display is not coming
// back on its own, so we back off aggressively rather than spin.
func macInitRetryBackoffFor(fails int) time.Duration {
	switch {
	case fails > 15:
		return 30 * time.Second
	case fails > 5:
		return 10 * time.Second
	default:
		return 2 * time.Second
	}
}

// NewMacPoller creates a lazy on-demand capturer for the macOS display.
func NewMacPoller() *MacPoller {
	return &MacPoller{}
}

// Wake is a no-op retained for API compatibility. With on-demand capture
// there is no background retry loop to kick: init happens on the next
// Capture/ClientConnect call.
func (p *MacPoller) Wake() {
	// intentional no-op
}

// ClientConnect increments the active client count and eagerly initialises
// the capturer so the first FBUpdateRequest doesn't pay the init cost.
func (p *MacPoller) ClientConnect() {
	if p.clients.Add(1) == 1 {
		p.mu.Lock()
		_ = p.ensureCapturerLocked()
		p.mu.Unlock()
	}
}

// ClientDisconnect decrements the active client count. On the last
// disconnect the capturer is released.
func (p *MacPoller) ClientDisconnect() {
	if p.clients.Add(-1) == 0 {
		p.mu.Lock()
		p.caps = nil
		p.lastFrame = nil
		p.mu.Unlock()
	}
}

// Close releases all resources.
func (p *MacPoller) Close() {
	p.mu.Lock()
	p.closed = true
	p.caps = nil
	p.lastFrame = nil
	p.mu.Unlock()
}

// Width returns the screen width. Triggers lazy init if needed.
func (p *MacPoller) Width() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.ensureCapturerLocked()
	return p.w
}

// Height returns the screen height. Triggers lazy init if needed.
func (p *MacPoller) Height() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.ensureCapturerLocked()
	return p.h
}

// CaptureInto fills dst directly via the underlying capturer, bypassing
// the freshness cache.
func (p *MacPoller) CaptureInto(dst *image.RGBA) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.captureIntoLocked(p.mainLocked(), dst)
}

// captureIntoLocked fills dst from display id. Caller holds p.mu.
func (p *MacPoller) captureIntoLocked(id DisplayID, dst *image.RGBA) error {
	c, err := p.capturerLocked(id)
	if err != nil {
		return err
	}
	if err := c.CaptureInto(dst); err != nil {
		delete(p.caps, id)
		return fmt.Errorf("macos capture: %w", err)
	}
	return nil
}

// Capture returns a fresh frame, serving from the short-lived cache if a
// previous caller captured within freshWindow. Handles the
// errFrameUnchanged return from CGCapturer by reusing the cached frame.
func (p *MacPoller) Capture() (*image.RGBA, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.lastFrame != nil && time.Since(p.lastAt) < freshWindow {
		return p.lastFrame, nil
	}
	img, err := p.captureLocked(p.mainLocked(), p.lastFrame)
	if err != nil {
		return nil, err
	}
	p.lastFrame = img
	p.lastAt = time.Now()
	return img, nil
}

// captureLocked returns a fresh frame of display id, or last when the
// display did not change since the previous capture. Caller holds p.mu.
func (p *MacPoller) captureLocked(id DisplayID, last *image.RGBA) (*image.RGBA, error) {
	c, err := p.capturerLocked(id)
	if err != nil {
		return nil, err
	}
	img, err := c.Capture()
	if errors.Is(err, errFrameUnchanged) {
		if last != nil {
			return last, nil
		}
		return nil, err
	}
	if err != nil {
		// Drop the capturer so the next call retries init; the display stream
		// can die if the session changes or permissions are revoked.
		delete(p.caps, id)
		return nil, fmt.Errorf("macos capture: %w", err)
	}
	return img, nil
}

// ensureCapturerLocked opens the main display's capturer if needed and
// records its size. Caller must hold p.mu.
func (p *MacPoller) ensureCapturerLocked() error {
	c, err := p.capturerLocked(p.mainLocked())
	if err != nil {
		return err
	}
	p.w, p.h = c.Width(), c.Height()
	return nil
}

// mainLocked returns the main display's ID. Caller holds p.mu.
func (p *MacPoller) mainLocked() DisplayID {
	initDarwinCapture()
	if darwinCaptureReady {
		p.main = DisplayID(cgMainDisplayID())
	}
	return p.main
}

// capturerLocked returns the capturer for display id, opening it on first
// use with backoff on repeated failures. Caller holds p.mu.
func (p *MacPoller) capturerLocked(id DisplayID) (*CGCapturer, error) {
	if p.closed {
		return nil, fmt.Errorf("poller closed")
	}
	if c := p.caps[id]; c != nil {
		return c, nil
	}
	if time.Now().Before(p.initBackoffUntil[id]) {
		return nil, fmt.Errorf("macOS capturer for display %d unavailable (retry scheduled)", id)
	}
	c, err := NewCGCapturer(uint32(id))
	if err != nil {
		if p.initFails == nil {
			p.initFails = make(map[DisplayID]int)
			p.initBackoffUntil = make(map[DisplayID]time.Time)
		}
		p.initFails[id]++
		fails := p.initFails[id]
		p.initBackoffUntil[id] = time.Now().Add(macInitRetryBackoffFor(fails))
		if fails == 1 || fails%10 == 0 {
			log.Warnf("macOS capturer for display %d: %v (attempt %d)", id, err, fails)
		} else {
			log.Debugf("macOS capturer for display %d: %v (attempt %d)", id, err, fails)
		}
		return nil, err
	}
	delete(p.initFails, id)
	delete(p.initBackoffUntil, id)
	if p.caps == nil {
		p.caps = make(map[DisplayID]*CGCapturer)
	}
	p.caps[id] = c
	return c, nil
}

// Displays reports the active displays and the main display, which a new
// viewer starts on.
func (p *MacPoller) Displays() ([]Display, DisplayID, error) {
	p.mu.Lock()
	main := p.mainLocked()
	p.mu.Unlock()
	displays := macDisplays()
	if len(displays) == 0 {
		return nil, 0, errors.New("no active displays")
	}
	return displays, main, nil
}

// ViewDisplay returns a view of the display with the given CoreGraphics
// display ID. Views of the same display share its capturer, which is opened
// here so a display that cannot be captured fails the call.
func (p *MacPoller) ViewDisplay(id DisplayID) (displayView, error) {
	if _, ok := findDisplay(macDisplays(), id); !ok {
		return nil, errUnknownDisplay
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.capturerLocked(id); err != nil {
		return nil, err
	}
	return &macView{p: p, id: id}, nil
}

// macView is one session's view of a single macOS display.
type macView struct {
	p  *MacPoller
	id DisplayID
	// lastFrame is the view's previous frame, served again when the
	// display did not change. Owned by the session's encoder goroutine.
	lastFrame *image.RGBA
}

// Width returns the width of the view's display in framebuffer pixels.
func (v *macView) Width() int {
	v.p.mu.Lock()
	defer v.p.mu.Unlock()
	c, err := v.p.capturerLocked(v.id)
	if err != nil {
		return 0
	}
	return c.Width()
}

// Height returns the height of the view's display in framebuffer pixels.
func (v *macView) Height() int {
	v.p.mu.Lock()
	defer v.p.mu.Unlock()
	c, err := v.p.capturerLocked(v.id)
	if err != nil {
		return 0
	}
	return c.Height()
}

// Capture returns a fresh frame of the view's display.
func (v *macView) Capture() (*image.RGBA, error) {
	v.p.mu.Lock()
	defer v.p.mu.Unlock()
	img, err := v.p.captureLocked(v.id, v.lastFrame)
	if err != nil {
		return nil, err
	}
	v.lastFrame = img
	return img, nil
}

// CaptureInto fills dst with the view's display.
func (v *macView) CaptureInto(dst *image.RGBA) error {
	v.p.mu.Lock()
	defer v.p.mu.Unlock()
	return v.p.captureIntoLocked(v.id, dst)
}

// Cursor returns the cursor sprite.
func (v *macView) Cursor() (*image.RGBA, int, int, uint64, error) {
	v.p.mu.Lock()
	defer v.p.mu.Unlock()
	c, err := v.p.capturerLocked(v.id)
	if err != nil {
		return nil, 0, 0, 0, err
	}
	return c.Cursor()
}

// CursorPos returns the cursor position in the view's framebuffer.
func (v *macView) CursorPos() (int, int, error) {
	v.p.mu.Lock()
	defer v.p.mu.Unlock()
	c, err := v.p.capturerLocked(v.id)
	if err != nil {
		return 0, 0, err
	}
	return c.CursorPos()
}

// DisplayID reports the display the view shows.
func (v *macView) DisplayID() DisplayID { return v.id }

// Release is a no-op: capturers stay open until the last client leaves.
func (v *macView) Release() {
	// nothing to free, the display's capturer is shared
}

// macDisplays lists the active displays in global display coordinates
// (points). Returns nil when CoreGraphics cannot list them.
func macDisplays() []Display {
	initDarwinCapture()
	if !darwinCaptureReady {
		return nil
	}
	var ids [maxMacDisplays]uint32
	var n uint32
	if rc := cgGetActiveDisplayList(maxMacDisplays, &ids[0], &n); rc != 0 {
		log.Debugf("CGGetActiveDisplayList: error %d", rc)
		return nil
	}
	mons := make([]monitorInfo, 0, n)
	for _, id := range ids[:min(n, maxMacDisplays)] {
		mons = append(mons, macMonitor(id))
	}
	return monitorDisplays(mons)
}

func macMonitor(id uint32) monitorInfo {
	b := cgDisplayBounds(id)
	x, y := int(b.X), int(b.Y)
	m := monitorInfo{
		id:      DisplayID(id),
		rect:    image.Rect(x, y, x+int(b.W), y+int(b.H)),
		primary: cgDisplayIsMain(id) != 0,
	}
	if cgDisplayIsBuiltin(id) != 0 {
		m.name = "Built-in display"
	}
	return m
}

var (
	_ ScreenCapturer       = (*MacPoller)(nil)
	_ displaySelector      = (*MacPoller)(nil)
	_ displayView          = (*macView)(nil)
	_ captureIntoer        = (*macView)(nil)
	_ cursorSource         = (*macView)(nil)
	_ cursorPositionSource = (*macView)(nil)
)
