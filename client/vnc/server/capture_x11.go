//go:build (linux && !android) || freebsd

package server

import (
	"context"
	"errors"
	"fmt"
	"image"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
	"github.com/shirou/gopsutil/v4/process"
)

const (
	// x11SocketDir is the well-known directory where X servers create
	// their abstract UNIX-domain sockets, named "X<display>". Used both
	// for auto-detecting an existing display and for placing/probing
	// sockets of virtual sessions we spawn.
	x11SocketDir = "/tmp/.X11-unix"

	// envDisplay is the X11 display selector environment variable.
	envDisplay = "DISPLAY"
	// envXAuthority points X clients at the cookie file used to
	// authenticate against the running X server.
	envXAuthority = "XAUTHORITY"
)

// X11Capturer captures the screen from an X11 display using the MIT-SHM extension.
type X11Capturer struct {
	mu     sync.Mutex
	conn   *xgb.Conn
	screen *xproto.ScreenInfo
	w, h   int
	// rootW/rootH are the root window size. ox/oy and w/h are the region
	// the next capture reads, set per call: the whole root or one monitor.
	rootW, rootH int
	ox, oy       int
	// randrOK latches whether RandR 1.5 monitor queries are available.
	randrOK  bool
	randrErr error
	// lastMonitors is the layout the last successful RandR query returned.
	lastMonitors []x11Monitor
	shmID        int
	shmAddr      []byte
	shmSeg       uint32
	useSHM       bool
	// bufs double-buffers output images so the X11Poller's capture loop can
	// overwrite one while the session is still encoding the other. Before
	// this, a single reused buffer would race with the reader. Allocation
	// happens on first use and on geometry change.
	bufs [2]*image.RGBA
	cur  int
	// cursor is the XFixes binding used to report the current sprite.
	// Allocated lazily on the first Cursor call. cursorInitErr latches
	// a permanent init failure so we stop retrying every frame.
	cursor        *xfixesCursor
	cursorInitErr error
}

// detectX11Display finds the active X11 display and sets DISPLAY/XAUTHORITY
// environment variables if needed. This is required when running as a system
// service where these vars aren't set.
func detectX11Display() {
	if os.Getenv(envDisplay) != "" {
		return
	}

	// Try /proc first (Linux), then the socket scan (FreeBSD and others).
	switch detectX11FromProc() {
	case x11Detected:
		return
	case x11Ambiguous:
		// /proc listed X servers and none of them could be shown to be the one
		// on the console. Falling through to the socket scan would only make
		// the same guess with less information, so stop here: no capture at all
		// beats capturing a session that may not be the caller's.
		return
	case x11NotFound:
	}
	detectX11FromSockets()
}

// x11Detection is the outcome of one display-detection pass. Ambiguous is
// deliberately distinct from NotFound: it means candidates existed and were
// refused, which must not be retried by a less discriminating fallback.
type x11Detection int

const (
	x11NotFound x11Detection = iota
	x11Detected
	x11Ambiguous
)

// xorgCandidate is one X server found in /proc, with the pieces that decide
// whether it is the one a remote user should be attached to.
type xorgCandidate struct {
	display string
	auth    string
	// vt is the virtual terminal the server was started on, or -1 when it
	// records none (Xvfb, Xwayland, a nested server).
	vt int
}

// detectX11FromProc lists the running processes for X servers (Linux) and
// attaches to the one on the active virtual terminal.
//
// A host can be running several at once: multi-seat, a fast-user-switch that
// left the previous session's server up, an Xvfb next to the real one. Taking
// whichever process happened to be listed first would attach the VNC session
// to an arbitrary one of those, showing that user's screen and delivering the
// remote user's input to it. /sys/class/tty/tty0/active names the session
// actually on the console and X records its own VT in argv, so the two can be
// matched. Other systems report not found and fall back to the socket scan.
func detectX11FromProc() x11Detection {
	if runtime.GOOS != "linux" {
		return x11NotFound
	}
	ctx, cancel := context.WithTimeout(context.Background(), xorgAuthScanTimeout)
	defer cancel()
	procs, err := listProcesses(ctx)
	if err != nil {
		log.Debugf("scan processes for X servers: %v", err)
		return x11NotFound
	}

	var candidates []xorgCandidate
	for _, p := range procs {
		display, auth := parseXorgArgs(p.args)
		if display == "" {
			continue
		}
		candidates = append(candidates, xorgCandidate{display: display, auth: auth, vt: parseXorgVT(p.args)})
	}

	best, outcome := pickXorgCandidate(candidates, activeVT())
	if outcome != x11Detected {
		return outcome
	}
	setDisplayEnv(best.display, best.auth)
	return x11Detected
}

// pickXorgCandidate chooses which X server to attach to. Guessing wrong hands a
// remote user another local user's screen and keyboard, so an unresolvable
// choice is refused rather than approximated.
func pickXorgCandidate(candidates []xorgCandidate, activeVT int) (xorgCandidate, x11Detection) {
	if len(candidates) == 0 {
		return xorgCandidate{}, x11NotFound
	}
	if activeVT > 0 {
		return pickForActiveVT(candidates, activeVT)
	}
	return pickWithoutActiveVT(candidates)
}

// pickForActiveVT chooses when the console's VT is known. The server on that VT
// wins outright. Otherwise every candidate that records a VT serves some seat
// that is demonstrably not the console's, which makes it a session this
// connection has no business showing — however few of them there are. Only a
// server recording no VT (Xvfb, Xwayland, a nested server) stays eligible.
func pickForActiveVT(candidates []xorgCandidate, activeVT int) (xorgCandidate, x11Detection) {
	for _, c := range candidates {
		if c.vt == activeVT {
			return c, x11Detected
		}
	}

	vtless := candidatesWithoutVT(candidates)
	if len(vtless) == 0 {
		log.Warnf("found %d X server(s), none serving the active VT (%s); not attaching to any",
			len(candidates), describeActiveVT(activeVT))
		return xorgCandidate{}, x11Ambiguous
	}
	best := lowestDisplay(vtless)
	if len(vtless) > 1 {
		log.Warnf("found %d VT-less X servers and none serving the active VT (%s); attaching to the lowest display %s",
			len(vtless), describeActiveVT(activeVT), best.display)
	}
	return best, x11Detected
}

// pickWithoutActiveVT chooses when there is no active-VT signal at all: no
// sysfs, a seat with no VT, FreeBSD. A lone X server is taken as the host's
// only one. Among several there is nothing to separate the console's from
// another seat's, so the VT-less ones are preferred and the lowest display
// breaks the tie.
func pickWithoutActiveVT(candidates []xorgCandidate) (xorgCandidate, x11Detection) {
	if len(candidates) == 1 {
		return candidates[0], x11Detected
	}

	vtless := candidatesWithoutVT(candidates)
	if len(vtless) == 0 {
		log.Warnf("found %d X servers on virtual terminals and no active-VT signal; not attaching to any",
			len(candidates))
		return xorgCandidate{}, x11Ambiguous
	}
	best := lowestDisplay(vtless)
	log.Warnf("found %d X servers and no active-VT signal; attaching to the lowest VT-less display %s",
		len(candidates), best.display)
	return best, x11Detected
}

// candidatesWithoutVT returns the candidates that record no virtual terminal.
func candidatesWithoutVT(candidates []xorgCandidate) []xorgCandidate {
	var vtless []xorgCandidate
	for _, c := range candidates {
		if c.vt < 0 {
			vtless = append(vtless, c)
		}
	}
	return vtless
}

// lowestDisplay returns the candidate with the lowest display number. candidates
// must not be empty.
func lowestDisplay(candidates []xorgCandidate) xorgCandidate {
	best := candidates[0]
	for _, c := range candidates[1:] {
		if displayNumber(c.display) < displayNumber(best.display) {
			best = c
		}
	}
	return best
}

// describeActiveVT renders the active VT for a log line, keeping "we could not
// read it" distinct from a VT number that simply matched nothing.
func describeActiveVT(vt int) string {
	if vt <= 0 {
		return "unknown"
	}
	return "tty" + strconv.Itoa(vt)
}

// activeVT reports the virtual terminal currently on the console, or -1 when
// that cannot be read (no sysfs, a seat with no VT, FreeBSD).
func activeVT() int {
	data, err := os.ReadFile("/sys/class/tty/tty0/active")
	if err != nil {
		return -1
	}
	n, err := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(string(data)), "tty"))
	if err != nil {
		return -1
	}
	return n
}

// parseXorgVT extracts the VT from an X server's argv, which spells it as a
// bare "vt7" token. Returns -1 when the server records none.
func parseXorgVT(args []string) int {
	for _, arg := range args {
		if !strings.HasPrefix(arg, "vt") {
			continue
		}
		if n, err := strconv.Atoi(arg[len("vt"):]); err == nil {
			return n
		}
	}
	return -1
}

// displayNumber extracts the screen-less display number from a DISPLAY value
// (":1" or ":1.0"). An unparseable value sorts last so it is only picked when
// nothing else is on offer.
func displayNumber(display string) int {
	s := strings.TrimPrefix(display, ":")
	if dot := strings.IndexByte(s, '.'); dot >= 0 {
		s = s[:dot]
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return math.MaxInt
	}
	return n
}

// detectX11FromSockets checks /tmp/.X11-unix/ for X sockets and finds the auth
// file in the X server's arguments from the process list. Works on FreeBSD and
// other systems without /proc.
//
// A socket carries no hint of which seat it serves, so the display is only used
// when exactly one exists. Picking among several would attach the VNC session to
// an arbitrary user's screen and route the remote user's input there, and this
// path runs precisely where the /proc VT evidence is unavailable.
func detectX11FromSockets() bool {
	entries, err := os.ReadDir(x11SocketDir)
	if err != nil {
		return false
	}

	var displays []int
	for _, e := range entries {
		name := e.Name()
		if len(name) < 2 || name[0] != 'X' {
			continue
		}
		n, err := strconv.Atoi(name[1:])
		if err != nil {
			continue
		}
		displays = append(displays, n)
	}
	if len(displays) == 0 {
		return false
	}
	if len(displays) > 1 {
		log.Warnf("found %d X sockets in %s and no way to tell which serves the console; not attaching to any",
			len(displays), x11SocketDir)
		return false
	}

	display := ":" + strconv.Itoa(displays[0])
	os.Setenv(envDisplay, display)
	auth := findXorgAuth(display)
	if auth != "" {
		os.Setenv(envXAuthority, auth)
		log.Infof("auto-detected DISPLAY=%s (from socket) XAUTHORITY=%s (from process list)", display, auth)
	} else {
		log.Infof("auto-detected DISPLAY=%s (from socket)", display)
	}
	return true
}

// xorgAuthScanTimeout bounds each scan of the process list for X servers.
const xorgAuthScanTimeout = 2 * time.Second

// runningProcess is a process's pid and argv.
type runningProcess struct {
	pid  int32
	args []string
}

// listProcesses enumerates running processes with their arguments. Tests
// replace it with a fixed list.
var listProcesses = listProcessesWithArgs

// listProcessesWithArgs returns every process whose arguments can be read.
// Processes that exit mid-scan, kernel threads and ones we may not inspect are
// skipped.
func listProcessesWithArgs(ctx context.Context) ([]runningProcess, error) {
	pids, err := process.PidsWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("list pids: %w", err)
	}
	procs := make([]runningProcess, 0, len(pids))
	for _, pid := range pids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		args, err := (&process.Process{Pid: pid}).CmdlineSliceWithContext(ctx)
		if err != nil || len(args) == 0 {
			continue
		}
		procs = append(procs, runningProcess{pid: pid, args: args})
	}
	return procs, nil
}

// findXorgAuth finds the X server serving display among the running processes
// and returns its -auth argument. The display has to match: on a host running
// more than one X server the first one found is not necessarily the one being
// attached to, and handing that server's cookie to a different display fails
// the connection.
func findXorgAuth(display string) string {
	ctx, cancel := context.WithTimeout(context.Background(), xorgAuthScanTimeout)
	defer cancel()
	procs, err := listProcesses(ctx)
	if err != nil {
		log.Debugf("scan processes for the X server on %s: %v", display, err)
		return ""
	}
	for _, p := range procs {
		d, auth := parseXorgArgs(p.args)
		if d == display && auth != "" {
			log.Debugf("X server for %s is pid %d", display, p.pid)
			return auth
		}
	}
	return ""
}

func parseXorgArgs(args []string) (display, auth string) {
	if len(args) == 0 {
		return "", ""
	}
	base := args[0]
	if !(base == "Xorg" || base == "X" || len(base) > 0 && base[len(base)-1] == 'X' ||
		strings.Contains(base, "/Xorg") || strings.Contains(base, "/X")) {
		return "", ""
	}
	for i, arg := range args[1:] {
		if len(arg) > 0 && arg[0] == ':' {
			display = arg
		}
		if arg == "-auth" && i+2 < len(args) {
			auth = args[i+2]
		}
	}
	return display, auth
}

func setDisplayEnv(display, auth string) {
	os.Setenv(envDisplay, display)
	if auth != "" {
		os.Setenv(envXAuthority, auth)
		log.Infof("auto-detected DISPLAY=%s XAUTHORITY=%s", display, auth)
		return
	}
	log.Infof("auto-detected DISPLAY=%s", display)
}

// NewX11Capturer connects to the X11 display and sets up shared memory capture.
// Empty cookieHex falls back to XAUTHORITY env lookup.
func NewX11Capturer(display, cookieHex string) (*X11Capturer, error) {
	if display == "" {
		detectX11Display()
		display = os.Getenv(envDisplay)
	}
	if display == "" {
		return nil, fmt.Errorf("DISPLAY not set and no Xorg process found")
	}

	var conn *xgb.Conn
	var err error
	if cookieHex != "" {
		conn, err = dialXUnixWithCookie(display, cookieHex)
	} else {
		conn, err = xgb.NewConnDisplay(display)
	}
	if err != nil {
		return nil, fmt.Errorf("connect to X11 display %s: %w", display, err)
	}

	setup := xproto.Setup(conn)
	if len(setup.Roots) == 0 {
		conn.Close()
		return nil, fmt.Errorf("no X11 screens")
	}
	screen := setup.Roots[0]

	if err := checkPixmapFormat(setup, &screen); err != nil {
		conn.Close()
		return nil, err
	}

	c := &X11Capturer{
		conn:   conn,
		screen: &screen,
		w:      int(screen.WidthInPixels),
		h:      int(screen.HeightInPixels),
	}
	c.rootW, c.rootH = c.w, c.h

	go drainX11Events(conn)

	if err := c.initSHM(); err != nil {
		log.Debugf("X11 SHM not available, using slow GetImage: %v", err)
	}

	log.Infof("X11 capturer ready: %dx%d (display=%s, shm=%v)", c.w, c.h, display, c.useSHM)
	return c, nil
}

// checkPixmapFormat rejects a screen whose pixels this capturer cannot decode.
// GetImage returns ZPixmap data in the server's pixmap format for the screen's
// depth, and both the SHM and GetImage paths read it as 8-bit-per-channel BGRA:
// blue in the first byte of each pixel. That needs three things to hold, and a
// screen failing any of them would pass startup and then deliver every frame
// with wrong colours or garbage instead: 32 bits per pixel at depth 24 or 32,
// least-significant-byte-first image order, and a root visual whose masks put
// red, green and blue in the second, third and fourth bytes from the top.
func checkPixmapFormat(setup *xproto.SetupInfo, screen *xproto.ScreenInfo) error {
	depth := screen.RootDepth
	if depth != 24 && depth != 32 {
		return fmt.Errorf("unsupported X11 root depth %d, need 24 or 32", depth)
	}
	if err := checkPixmapBitsPerPixel(setup, depth); err != nil {
		return err
	}
	if setup.ImageByteOrder != xproto.ImageOrderLSBFirst {
		return fmt.Errorf("unsupported X11 image byte order %d, need LSB first", setup.ImageByteOrder)
	}
	return checkRootVisualMasks(screen)
}

// checkPixmapBitsPerPixel requires the pixmap format for depth to store 32
// bits per pixel.
func checkPixmapBitsPerPixel(setup *xproto.SetupInfo, depth byte) error {
	for _, f := range setup.PixmapFormats {
		if f.Depth != depth {
			continue
		}
		if f.BitsPerPixel != 32 {
			return fmt.Errorf("unsupported X11 pixmap format for depth %d: %d bits per pixel, need 32",
				depth, f.BitsPerPixel)
		}
		return nil
	}
	return fmt.Errorf("no X11 pixmap format for root depth %d", depth)
}

// checkRootVisualMasks requires the root visual to be 0xRRGGBB, which in an
// LSB-first 32-bit pixel is the B, G, R byte order the decoder reads.
func checkRootVisualMasks(screen *xproto.ScreenInfo) error {
	for _, d := range screen.AllowedDepths {
		for _, v := range d.Visuals {
			if v.VisualId != screen.RootVisual {
				continue
			}
			if v.RedMask != 0xff0000 || v.GreenMask != 0x00ff00 || v.BlueMask != 0x0000ff {
				return fmt.Errorf("unsupported X11 root visual masks r=%#x g=%#x b=%#x, need 0xff0000/0xff00/0xff",
					v.RedMask, v.GreenMask, v.BlueMask)
			}
			return nil
		}
	}
	return fmt.Errorf("X11 root visual %d not found among the screen's visuals", screen.RootVisual)
}

// initSHM is implemented in capture_x11_shm_linux.go (requires SysV SHM).
// On platforms without SysV SHM (FreeBSD), a stub returns an error and
// the capturer falls back to GetImage.

// Width returns the root window width.
func (c *X11Capturer) Width() int { return c.rootW }

// Height returns the root window height.
func (c *X11Capturer) Height() int { return c.rootH }

// Capture returns the current screen as an RGBA image.
func (c *X11Capturer) Capture() (*image.RGBA, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setRegionLocked(Display{Width: c.rootW, Height: c.rootH})
	return c.captureLocked()
}

// CaptureRegion returns display d, which must lie inside the root window.
func (c *X11Capturer) CaptureRegion(d Display) (*image.RGBA, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setRegionLocked(d)
	return c.captureLocked()
}

// captureLocked captures the current region. Caller holds c.mu.
func (c *X11Capturer) captureLocked() (*image.RGBA, error) {
	if c.useSHM {
		return c.captureSHM()
	}
	return c.captureGetImage()
}

// CaptureInto fills the caller's destination buffer in one pass. The
// source path (SHM or fallback GetImage) writes directly into dst.Pix
// instead of going through the X11Capturer's internal double-buffer,
// saving one full-frame memcpy per capture.
func (c *X11Capturer) CaptureInto(dst *image.RGBA) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setRegionLocked(Display{Width: c.rootW, Height: c.rootH})
	return c.captureIntoLocked(dst)
}

// CaptureRegionInto fills dst with display d, which must lie inside the root
// window.
func (c *X11Capturer) CaptureRegionInto(dst *image.RGBA, d Display) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setRegionLocked(d)
	return c.captureIntoLocked(dst)
}

// errDstSizeMismatch is returned by CaptureInto and CaptureRegionInto when
// dst does not have the region's size. Nothing reached the X server, so the
// connection is still good.
var errDstSizeMismatch = errors.New("dst size mismatch")

// captureIntoLocked fills dst with the current region. Caller holds c.mu.
func (c *X11Capturer) captureIntoLocked(dst *image.RGBA) error {
	if dst.Rect.Dx() != c.w || dst.Rect.Dy() != c.h {
		return fmt.Errorf("%w: dst=%dx%d capturer=%dx%d",
			errDstSizeMismatch, dst.Rect.Dx(), dst.Rect.Dy(), c.w, c.h)
	}
	if c.useSHM {
		return c.captureSHMInto(dst)
	}
	return c.captureGetImageInto(dst)
}

func (c *X11Capturer) captureGetImageInto(dst *image.RGBA) error {
	cookie := xproto.GetImage(c.conn, xproto.ImageFormatZPixmap,
		xproto.Drawable(c.screen.Root),
		int16(c.ox), int16(c.oy), uint16(c.w), uint16(c.h), 0xFFFFFFFF)
	reply, err := cookie.Reply()
	if err != nil {
		return fmt.Errorf("GetImage: %w", err)
	}
	n := c.w * c.h * 4
	if len(reply.Data) < n {
		return fmt.Errorf("GetImage returned %d bytes, expected %d", len(reply.Data), n)
	}
	swizzleBGRAIntoImage(dst, reply.Data, c.w, c.h)
	return nil
}

// captureSHM is implemented in capture_x11_shm_linux.go.

func (c *X11Capturer) captureGetImage() (*image.RGBA, error) {
	cookie := xproto.GetImage(c.conn, xproto.ImageFormatZPixmap,
		xproto.Drawable(c.screen.Root),
		int16(c.ox), int16(c.oy), uint16(c.w), uint16(c.h), 0xFFFFFFFF)

	reply, err := cookie.Reply()
	if err != nil {
		return nil, fmt.Errorf("GetImage: %w", err)
	}

	data := reply.Data
	n := c.w * c.h * 4
	if len(data) < n {
		return nil, fmt.Errorf("GetImage returned %d bytes, expected %d", len(data), n)
	}

	img := c.nextBuffer()
	swizzleBGRAtoRGBA(img.Pix, data)
	return img, nil
}

// nextBuffer returns the *image.RGBA the next capture should fill, advancing
// the double-buffer index. Reallocates on geometry change.
func (c *X11Capturer) nextBuffer() *image.RGBA {
	c.cur ^= 1
	b := c.bufs[c.cur]
	if b == nil || b.Rect.Dx() != c.w || b.Rect.Dy() != c.h {
		b = image.NewRGBA(image.Rect(0, 0, c.w, c.h))
		c.bufs[c.cur] = b
	}
	return b
}

// Close releases X11 resources.
func (c *X11Capturer) Close() {
	c.closeSHM()
	c.conn.Close()
}

// closeSHM is implemented in capture_x11_shm_linux.go.

// X11Poller wraps X11Capturer with a staleness-cached on-demand Capture:
// sessions drive captures themselves through the encoder goroutine, so we
// don't need a background ticker. The last result is cached for a short
// window so concurrent sessions coalesce into one capture.
//
// The capturer is allocated lazily on first use and released when all
// clients disconnect, so an idle peer holds no X connection or SHM segment.
type X11Poller struct {
	mu sync.Mutex

	capturer *X11Capturer
	w, h     int
	// closed at Close so callers can stop waiting on retry backoff.
	done chan struct{}

	// lastFrame/lastAt implement a small cache: multiple near-simultaneous
	// Capture calls (multi-client, or input-coalesced) return the same
	// frame instead of hammering the X server.
	lastFrame *image.RGBA
	lastAt    time.Time

	// liveRootW, liveRootH and liveRootAt cache the root size queried for the
	// region check, so a frame does not cost a round trip.
	liveRootW, liveRootH int
	liveRootAt           time.Time

	// initBackoffUntil throttles capturer re-init when the X server is
	// unavailable or flapping.
	initBackoffUntil time.Time

	clients atomic.Int32
	// layout is the display list of the open capturer, refreshed when it
	// opens and on every Displays call.
	layout  []Display
	display string
	// cookieHex authenticates the X11 connection; empty falls back to XAUTHORITY env.
	cookieHex string
}

// initRetryBackoff gates capturer re-init attempts after a failure so we
// don't spin on X server errors.
const initRetryBackoff = 2 * time.Second

// NewX11Poller creates a lazy on-demand capturer for the given X display.
// Empty cookieHex falls back to XAUTHORITY env lookup.
func NewX11Poller(display, cookieHex string) *X11Poller {
	return &X11Poller{
		display:   display,
		cookieHex: cookieHex,
		done:      make(chan struct{}),
	}
}

// ClientConnect increments the active client count. The first client triggers
// eager capturer initialisation so that the first FBUpdateRequest doesn't
// pay the X11 connect + SHM attach latency.
func (p *X11Poller) ClientConnect() {
	if p.clients.Add(1) == 1 {
		p.mu.Lock()
		_ = p.ensureCapturerLocked()
		p.mu.Unlock()
	}
}

// ClientDisconnect decrements the active client count. On the last
// disconnect we close the underlying capturer so idle peers cost nothing.
func (p *X11Poller) ClientDisconnect() {
	if p.clients.Add(-1) == 0 {
		p.mu.Lock()
		if p.capturer != nil {
			p.capturer.Close()
			p.capturer = nil
			p.lastFrame = nil
		}
		p.mu.Unlock()
	}
}

// Close releases all resources. Subsequent Capture calls will fail.
func (p *X11Poller) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-p.done:
	default:
		close(p.done)
	}
	if p.capturer != nil {
		p.capturer.Close()
		p.capturer = nil
	}
	// The cache would otherwise keep answering Capture for freshWindow after
	// shutdown, with a picture of a desktop this poller no longer watches.
	p.lastFrame = nil
}

// Width returns the screen width. Triggers lazy init if needed.
func (p *X11Poller) Width() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.ensureCapturerLocked()
	return p.w
}

// Height returns the screen height. Triggers lazy init if needed.
func (p *X11Poller) Height() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.ensureCapturerLocked()
	return p.h
}

// Cursor satisfies cursorSource by forwarding to the lazily-initialised
// X11Capturer. Asking for the cursor on an idle poller triggers the same
// lazy X11 connection setup as a capture would.
func (p *X11Poller) Cursor() (*image.RGBA, int, int, uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.ensureCapturerLocked(); err != nil {
		return nil, 0, 0, 0, err
	}
	return p.capturer.Cursor()
}

// CursorPos satisfies cursorPositionSource by forwarding to the X11Capturer.
func (p *X11Poller) CursorPos() (int, int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.ensureCapturerLocked(); err != nil {
		return 0, 0, err
	}
	return p.capturer.CursorPos()
}

// Capture returns a fresh frame, serving from the short-lived cache if a
// previous caller captured within freshWindow.
func (p *X11Poller) Capture() (*image.RGBA, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.lastFrame != nil && time.Since(p.lastAt) < freshWindow {
		return p.lastFrame, nil
	}
	if err := p.ensureCapturerLocked(); err != nil {
		return nil, err
	}
	img, err := p.capturer.Capture()
	if err != nil {
		// Drop the capturer so the next call re-inits; the X connection may
		// have died (e.g. Xorg restart).
		p.capturer.Close()
		p.capturer = nil
		p.initBackoffUntil = time.Now().Add(initRetryBackoff)
		return nil, fmt.Errorf("x11 capture: %w", err)
	}
	p.lastFrame = img
	p.lastAt = time.Now()
	return img, nil
}

// CaptureInto fills dst directly via the underlying capturer, bypassing
// the freshness cache. The session's prevFrame/curFrame swap means each
// session needs its own buffer anyway, so caching wouldn't help.
func (p *X11Poller) CaptureInto(dst *image.RGBA) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if err := p.ensureCapturerLocked(); err != nil {
		return err
	}
	if err := p.capturer.CaptureInto(dst); err != nil {
		p.capturer.Close()
		p.capturer = nil
		p.initBackoffUntil = time.Now().Add(initRetryBackoff)
		return fmt.Errorf("x11 capture: %w", err)
	}
	return nil
}

// ensureCapturerLocked initialises the underlying X11Capturer if not
// already open. Caller must hold p.mu.
func (p *X11Poller) ensureCapturerLocked() error {
	if p.capturer != nil {
		return nil
	}
	select {
	case <-p.done:
		return fmt.Errorf("x11 capturer closed")
	default:
	}
	if time.Now().Before(p.initBackoffUntil) {
		return fmt.Errorf("x11 capturer unavailable (retry scheduled)")
	}
	c, err := NewX11Capturer(p.display, p.cookieHex)
	if err != nil {
		p.initBackoffUntil = time.Now().Add(initRetryBackoff)
		log.Debugf("X11 capturer: %v", err)
		return err
	}
	p.capturer = c
	p.w, p.h = c.Width(), c.Height()
	// The cached live root size belongs to the connection it was read from.
	p.liveRootAt = time.Time{}
	p.refreshLayoutLocked()
	return nil
}

// dropCapturerLocked closes the capturer after a failed capture so the next
// call re-inits; the X connection may have died (e.g. Xorg restart). Caller
// holds p.mu.
func (p *X11Poller) dropCapturerLocked() {
	p.capturer.Close()
	p.capturer = nil
	p.initBackoffUntil = time.Now().Add(initRetryBackoff)
}
