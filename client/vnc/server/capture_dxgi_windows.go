//go:build windows

package server

import (
	"errors"
	"fmt"
	"image"

	"github.com/kirides/go-d3d/d3d11"
	"github.com/kirides/go-d3d/outputduplication"
	log "github.com/sirupsen/logrus"
)

// dxgiCapturer captures the desktop using DXGI Desktop Duplication.
// Provides GPU-accelerated capture with native dirty rect tracking.
// Only works from the interactive user session, not Session 0.
//
// Uses a double-buffer: DXGI writes into img, then we copy to the current
// output buffer and hand it out. Alternating between two output buffers
// avoids allocating a new image.RGBA per frame (~8MB at 1080p, 30fps).
type dxgiCapturer struct {
	dup    *outputduplication.OutputDuplicator
	device *d3d11.ID3D11Device
	ctx    *d3d11.ID3D11DeviceContext
	img    *image.RGBA
	out    [2]*image.RGBA
	outIdx int
	width  int
	height int
	// gotFrame records whether img has ever held a real desktop frame. Until it
	// does, img is all zeroes and must not be handed out.
	gotFrame bool
}

// newDXGICapturer duplicates the output driving the GDI display device.
// An empty device duplicates the first output of the first hardware
// adapter.
func newDXGICapturer(device string) (*dxgiCapturer, error) {
	dev, deviceCtx, idx, err := dxgiDeviceFor(device)
	if err != nil {
		return nil, err
	}

	dup, err := outputduplication.NewIDXGIOutputDuplication(dev, deviceCtx, idx)
	if err != nil {
		dev.Release()
		deviceCtx.Release()
		return nil, fmt.Errorf("create output duplication: %w", err)
	}

	w, h, err := dxgiOutputSize(dup, device)
	if err == nil && (w == 0 || h == 0) {
		err = errors.New("screen dimensions are zero")
	}
	if err != nil {
		dup.Release()
		dev.Release()
		deviceCtx.Release()
		return nil, err
	}

	rect := image.Rect(0, 0, w, h)
	c := &dxgiCapturer{
		dup:    dup,
		device: dev,
		ctx:    deviceCtx,
		img:    image.NewRGBA(rect),
		out:    [2]*image.RGBA{image.NewRGBA(rect), image.NewRGBA(rect)},
		width:  w,
		height: h,
	}

	// An idle desktop legitimately has no new frame to give, and waiting here
	// for one would only delay a capturer that is otherwise ready: capture()
	// declines to hand out img until a frame has actually arrived. Any other
	// failure is DXGI itself being unusable in this session, and has to reach
	// createCapturer so it falls back to GDI instead of rebuilding a duplication
	// that will fail the same way on every request.
	err = c.dup.GetImage(c.img, firstFrameTimeoutMS)
	switch {
	case err == nil:
		c.gotFrame = true
	case !errors.Is(err, outputduplication.ErrNoImageYet):
		c.close()
		return nil, fmt.Errorf("acquire first desktop frame: %w", err)
	}

	return c, nil
}

// firstFrameTimeoutMS is how long the constructor waits for an initial frame
// before handing back a capturer that has not produced one yet.
const firstFrameTimeoutMS = 2000

func (c *dxgiCapturer) capture() (*image.RGBA, error) {
	err := c.dup.GetImage(c.img, 100)
	switch {
	case err == nil:
		c.gotFrame = true
	case !errors.Is(err, outputduplication.ErrNoImageYet):
		return nil, err
	case !c.gotFrame:
		// "No new frame" is the right answer on an idle desktop, but only once
		// there is a frame to repeat. Before that img is all zeroes, and
		// returning it would serve a black desktop that looks like a successful
		// capture. Reported as errFrameNotReady instead, which the worker
		// answers without tearing the capturer down: rebuilding a D3D11 device
		// and duplication on every request would never converge on a desktop
		// that is idle precisely because nobody is touching it.
		return nil, fmt.Errorf("%w: %w", errFrameNotReady, err)
	}

	// Copy into the next output buffer. The DesktopCapturer hands out the
	// returned pointer to VNC sessions that read pixels concurrently, so we
	// alternate between two pre-allocated buffers instead of allocating per frame.
	out := c.out[c.outIdx]
	c.outIdx ^= 1
	copy(out.Pix, c.img.Pix)
	return out, nil
}

func (c *dxgiCapturer) size() (int, int) { return c.width, c.height }

func (c *dxgiCapturer) close() {
	if c.dup != nil {
		c.dup.Release()
		c.dup = nil
	}
	if c.ctx != nil {
		c.ctx.Release()
		c.ctx = nil
	}
	if c.device != nil {
		c.device.Release()
		c.device = nil
	}
}

// dxgiDeviceFor creates a D3D11 device on the adapter driving the GDI
// display device and returns the output's index on it.
func dxgiDeviceFor(device string) (*d3d11.ID3D11Device, *d3d11.ID3D11DeviceContext, uint, error) {
	if device == "" {
		dev, deviceCtx, err := d3d11.NewD3D11Device()
		if err != nil {
			return nil, nil, 0, fmt.Errorf("create D3D11 device: %w", err)
		}
		return dev, deviceCtx, 0, nil
	}
	adapter, idx, desc, err := findDXGIOutput(device)
	if err != nil {
		return nil, nil, 0, err
	}
	defer adapter.Release()
	// Duplication hands out a rotated output's frames in the panel's own
	// orientation, which would not match the desktop rectangle; GDI captures
	// those outputs instead.
	if desc.Rotation != dxgiRotationUnspecified && desc.Rotation != dxgiRotationIdentity {
		return nil, nil, 0, fmt.Errorf("output %s is rotated (DXGI rotation %d)", device, desc.Rotation)
	}
	dev, deviceCtx, err := newD3D11DeviceOn(adapter)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("create D3D11 device: %w", err)
	}
	return dev, deviceCtx, idx, nil
}

// dxgiOutputSize returns the size of the duplicated output's desktop
// area, which is the size of the frames it hands out. When the output cannot
// be described, the primary monitor's size stands in for the default output
// (empty device), and any other output fails so GDI captures it instead.
func dxgiOutputSize(dup *outputduplication.OutputDuplicator, device string) (int, int, error) {
	bounds, err := dup.GetBounds()
	if err == nil && !bounds.Empty() {
		return bounds.Dx(), bounds.Dy(), nil
	}
	if device != "" {
		return 0, 0, fmt.Errorf("bounds of output %s unavailable: %v", device, err)
	}
	log.Debugf("DXGI output bounds unavailable, using primary monitor size: %v", err)
	w, h := screenSize()
	return w, h, nil
}
