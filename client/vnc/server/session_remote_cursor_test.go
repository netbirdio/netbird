//go:build !js && !ios && !android

package server

import (
	"image"
	"image/color"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
)

// hostCursorCapturer reports a fixed 1x1 opaque red cursor at a settable spot.
type hostCursorCapturer struct {
	x, y int
}

func (c *hostCursorCapturer) Width() int                    { return 8 }
func (c *hostCursorCapturer) Height() int                   { return 8 }
func (c *hostCursorCapturer) Capture() (*image.RGBA, error) { return blankFrame(), nil }
func (c *hostCursorCapturer) CursorPos() (int, int, error)  { return c.x, c.y, nil }
func (c *hostCursorCapturer) Cursor() (*image.RGBA, int, int, uint64, error) {
	sprite := image.NewRGBA(image.Rect(0, 0, 1, 1))
	sprite.Set(0, 0, color.RGBA{R: 255, A: 255})
	return sprite, 0, 0, 1, nil
}

func blankFrame() *image.RGBA { return image.NewRGBA(image.Rect(0, 0, 8, 8)) }

func drawnAt(img *image.RGBA, x, y int) bool {
	return img.RGBAAt(x, y).R == 255
}

func TestHostCursorDrawnOnlyWhenTheHostMovedIt(t *testing.T) {
	c := &hostCursorCapturer{x: 2, y: 2}
	s := &session{capturer: c, log: log.WithField("test", t.Name())}
	settled := time.Now().Add(-time.Second)

	// No pointer event from the viewer yet: nothing to tell apart, not drawn.
	img := blankFrame()
	s.maybeCompositeCursor(img)
	assert.False(t, drawnAt(img, 2, 2), "before the viewer moved the pointer")

	// The viewer put the pointer where the host cursor is: it is the viewer's.
	s.lastPointerX, s.lastPointerY, s.lastPointerAt = 2, 2, settled
	img = blankFrame()
	s.maybeCompositeCursor(img)
	assert.False(t, drawnAt(img, 2, 2), "the viewer's own pointer is not drawn again")

	// Rounding on a scaled desktop leaves it a pixel off: still the viewer's.
	c.x = 3
	img = blankFrame()
	s.maybeCompositeCursor(img)
	assert.False(t, drawnAt(img, 3, 2), "within the slack of the viewer's position")

	// The host user moved it away: drawn where it is.
	c.x, c.y = 7, 6
	img = blankFrame()
	s.maybeCompositeCursor(img)
	assert.True(t, drawnAt(img, 7, 6), "the host user's pointer is drawn")

	// The viewer just moved: the compositor has not caught up, so the old host
	// position must not be drawn as a trailing copy.
	s.lastPointerX, s.lastPointerY, s.lastPointerAt = 1, 1, time.Now()
	img = blankFrame()
	s.maybeCompositeCursor(img)
	assert.False(t, drawnAt(img, 7, 6), "within the grace after the viewer's own event")
}

func TestHostCursorAlwaysDrawnWhenRequested(t *testing.T) {
	c := &hostCursorCapturer{x: 2, y: 2}
	s := &session{capturer: c, log: log.WithField("test", t.Name()), showRemoteCursor: true}
	s.lastPointerX, s.lastPointerY, s.lastPointerAt = 2, 2, time.Now()

	img := blankFrame()
	s.maybeCompositeCursor(img)
	assert.True(t, drawnAt(img, 2, 2), "show remote cursor draws it even at the viewer's spot")
}

func TestHostCursorNotDrawnInViewOnlyWithoutRequest(t *testing.T) {
	c := &hostCursorCapturer{x: 7, y: 7}
	s := &session{capturer: c, log: log.WithField("test", t.Name()), viewOnly: true}
	s.lastPointerAt = time.Now().Add(-time.Second)

	img := blankFrame()
	s.maybeCompositeCursor(img)
	assert.False(t, drawnAt(img, 7, 7), "view-only follows the explicit setting only")
}
