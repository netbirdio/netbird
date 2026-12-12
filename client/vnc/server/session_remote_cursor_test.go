//go:build !js && !ios && !android

package server

import (
	"errors"
	"image"
	"image/color"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

// sampledPosCapturer reports a position only after Cursor() has sampled it,
// the way the X11 capturer reads both from one XFixes reply.
type sampledPosCapturer struct {
	hostCursorCapturer
	sampled bool
}

func (c *sampledPosCapturer) Cursor() (*image.RGBA, int, int, uint64, error) {
	c.sampled = true
	return c.hostCursorCapturer.Cursor()
}

func (c *sampledPosCapturer) CursorPos() (int, int, error) {
	if !c.sampled {
		return 0, 0, errors.New("cursor position not sampled yet")
	}
	return c.x, c.y, nil
}

func TestHostCursorDrawnWhenPositionComesFromTheSpriteSample(t *testing.T) {
	c := &sampledPosCapturer{hostCursorCapturer: hostCursorCapturer{x: 5, y: 5}}
	s := &session{capturer: c, log: log.WithField("test", t.Name()), showRemoteCursor: true}

	img := blankFrame()
	s.maybeCompositeCursor(img)
	assert.True(t, drawnAt(img, 5, 5), "show remote cursor draws it on the first frame")

	// Without show remote cursor, the host user's movement is still detected.
	s = &session{capturer: &sampledPosCapturer{hostCursorCapturer: hostCursorCapturer{x: 6, y: 6}}, log: log.WithField("test", t.Name())}
	s.lastPointerX, s.lastPointerY, s.lastPointerAt = 1, 1, time.Now().Add(-time.Second)
	img = blankFrame()
	s.maybeCompositeCursor(img)
	assert.True(t, drawnAt(img, 6, 6), "the host user's pointer is drawn")
}

// hiddenThenFailingCursor reports a hidden pointer first, then an error.
type hiddenThenFailingCursor struct {
	hostCursorCapturer
	calls int
}

func (c *hiddenThenFailingCursor) Cursor() (*image.RGBA, int, int, uint64, error) {
	c.calls++
	if c.calls == 1 {
		return nil, 0, 0, 0, nil
	}
	return nil, 0, 0, 0, errors.New("cursor source broke")
}

// A hidden pointer is normal and must not use up the one warning a real
// failure gets.
func TestHostCursorHiddenPointerDoesNotWarn(t *testing.T) {
	hook := logtest.NewGlobal()
	t.Cleanup(hook.Reset)
	c := &hiddenThenFailingCursor{hostCursorCapturer: hostCursorCapturer{x: 1, y: 1}}
	s := &session{capturer: c, log: log.WithField("test", t.Name()), showRemoteCursor: true}

	s.maybeCompositeCursor(blankFrame())
	assert.Empty(t, hook.AllEntries(), "a hidden pointer is not a failure")

	s.maybeCompositeCursor(blankFrame())
	require.Len(t, hook.AllEntries(), 1)
	assert.Contains(t, hook.LastEntry().Message, "cursor source broke")
}
