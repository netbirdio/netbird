//go:build !js && !ios && !android

package server

import (
	"fmt"
	"image"
	"io"
	"time"
)

// handleShowRemoteCursor handles the NetBird-specific RFB message that
// toggles "show remote cursor" mode. Wire format: 1-byte enable flag
// (0/1) plus 6 padding bytes reserved for future arguments.
func (s *session) handleShowRemoteCursor() error {
	var data [7]byte
	if _, err := io.ReadFull(s.conn, data[:]); err != nil {
		return fmt.Errorf("read showRemoteCursor: %w", err)
	}
	enable := data[0] != 0
	s.encMu.Lock()
	s.showRemoteCursor = enable
	s.encMu.Unlock()
	s.log.Debugf("show remote cursor: %v", enable)
	return nil
}

const (
	// viewerPointerGrace is how long after the viewer's own pointer event the
	// host cursor is not drawn: the compositor reports the injected position
	// a frame or more later, and drawing in between would show a trailing copy
	// of the viewer's pointer.
	viewerPointerGrace = 250 * time.Millisecond
	// viewerPointerSlack is how far, in framebuffer pixels, the host cursor
	// may sit from where the viewer put it and still count as the viewer's:
	// scaled desktops round the injected position.
	viewerPointerSlack = 3
)

// maybeCompositeCursor blends the current server cursor into img when the
// client has enabled "show remote cursor" mode, or, in a session that sends
// input, when the host user has moved the pointer away from where the viewer
// put it. Both sides then see who moved it last. Returns silently in every
// error path: a failed compositing must not stop the regular encode flow.
func (s *session) maybeCompositeCursor(img *image.RGBA) {
	if img == nil {
		return
	}
	s.encMu.RLock()
	always := s.showRemoteCursor
	s.encMu.RUnlock()
	if !always && s.viewOnly {
		return
	}
	src, ok := s.frameSource().(cursorSource)
	if !ok {
		return
	}
	pos, ok := s.frameSource().(cursorPositionSource)
	if !ok {
		return
	}
	// The sprite comes first: some sources, X11 among them, sample the
	// position in the same call and report none until it has run.
	cursorImg, hotX, hotY, _, err := src.Cursor()
	if err != nil || cursorImg == nil {
		// A nil sprite without an error is a hidden pointer, not a failure.
		if always && err != nil {
			s.cursorWarnOnce.Do(func() {
				s.log.Warnf("remote cursor unavailable: %v", err)
			})
		}
		return
	}
	posX, posY, err := pos.CursorPos()
	if err != nil {
		if always {
			s.cursorWarnOnce.Do(func() {
				s.log.Warnf("remote cursor position unavailable: %v", err)
			})
		}
		return
	}
	if !always && !s.hostMovedPointer(posX, posY) {
		return
	}
	compositeCursor(img, cursorImg, posX-hotX, posY-hotY)
}

// hostMovedPointer reports whether the host cursor at x, y was put there by
// the host user rather than by this viewer's pointer events, and logs when
// that answer changes.
func (s *session) hostMovedPointer(x, y int) bool {
	s.pointerMu.Lock()
	lx, ly, at := s.lastPointerX, s.lastPointerY, s.lastPointerAt
	s.pointerMu.Unlock()

	moved := !at.IsZero() && time.Since(at) >= viewerPointerGrace &&
		(absInt(x-lx) > viewerPointerSlack || absInt(y-ly) > viewerPointerSlack)
	if moved != s.hostCursorDrawn {
		s.hostCursorDrawn = moved
		if moved {
			s.log.Debugf("host user moved the pointer to %d,%d, drawing it", x, y)
		} else {
			s.log.Debugf("pointer is back with the viewer, no longer drawing the host cursor")
		}
	}
	return moved
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// compositeCursor alpha-blends sprite onto frame at (dstX, dstY).
// sprite is assumed to use premultiplied RGBA, which is what every
// cursorSource implementation in this package produces (X11 XFixes and
// macOS CG return premultiplied bytes natively; the Windows path
// premultiplies during decodeColorCursor). Out-of-bounds destinations are
// clipped.
func compositeCursor(frame, sprite *image.RGBA, dstX, dstY int) {
	fw, fh := frame.Rect.Dx(), frame.Rect.Dy()
	sw, sh := sprite.Rect.Dx(), sprite.Rect.Dy()
	if sw == 0 || sh == 0 {
		return
	}

	x0, y0 := dstX, dstY
	x1, y1 := dstX+sw, dstY+sh
	if x0 < 0 {
		x0 = 0
	}
	if y0 < 0 {
		y0 = 0
	}
	if x1 > fw {
		x1 = fw
	}
	if y1 > fh {
		y1 = fh
	}
	if x0 >= x1 || y0 >= y1 {
		return
	}

	fStride := frame.Stride
	sStride := sprite.Stride
	for y := y0; y < y1; y++ {
		sy := y - dstY
		fbRow := y * fStride
		sRow := sy * sStride
		for x := x0; x < x1; x++ {
			sx := x - dstX
			fbOff := fbRow + x*4
			sOff := sRow + sx*4
			a := uint32(sprite.Pix[sOff+3])
			if a == 0 {
				continue
			}
			if a == 255 {
				frame.Pix[fbOff+0] = sprite.Pix[sOff+0]
				frame.Pix[fbOff+1] = sprite.Pix[sOff+1]
				frame.Pix[fbOff+2] = sprite.Pix[sOff+2]
				continue
			}
			// Premultiplied compositing: dst = src + dst*(1-srcA).
			inv := 255 - a
			frame.Pix[fbOff+0] = sprite.Pix[sOff+0] + byte((uint32(frame.Pix[fbOff+0])*inv)/255)
			frame.Pix[fbOff+1] = sprite.Pix[sOff+1] + byte((uint32(frame.Pix[fbOff+1])*inv)/255)
			frame.Pix[fbOff+2] = sprite.Pix[sOff+2] + byte((uint32(frame.Pix[fbOff+2])*inv)/255)
		}
	}
}
