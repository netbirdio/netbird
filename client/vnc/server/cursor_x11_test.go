//go:build (linux && !android) || freebsd

package server

import (
	"testing"

	"github.com/jezek/xgb/xfixes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func cursorReply(serial uint32, pixels ...uint32) *xfixes.GetCursorImageReply {
	return &xfixes.GetCursorImageReply{
		Width:        uint16(len(pixels)),
		Height:       1,
		CursorSerial: serial,
		CursorImage:  pixels,
	}
}

// XRecolorCursor gives a core cursor new pixels under the same serial. The
// sprite must follow the pixels, while an identical reply reuses the sprite
// already decoded.
func TestXFixesCursorRedecodesRecoloredCursor(t *testing.T) {
	c := &xfixesCursor{}

	first, _, _, serial, err := c.fromReply(cursorReply(7, 0xff000000, 0xffffffff))
	require.NoError(t, err)
	require.NotNil(t, first)
	assert.Equal(t, uint64(7), serial, "serial of the first sprite")

	again, _, _, _, err := c.fromReply(cursorReply(7, 0xff000000, 0xffffffff))
	require.NoError(t, err)
	assert.Same(t, first, again, "an unchanged cursor reuses the decoded sprite")

	recolored, _, _, serial, err := c.fromReply(cursorReply(7, 0xffff0000, 0xffffffff))
	require.NoError(t, err)
	require.NotNil(t, recolored)
	assert.Equal(t, uint64(7), serial, "recoloring keeps the serial")
	assert.NotSame(t, first, recolored, "new pixels under the same serial are decoded again")
	assert.Equal(t, []uint8{0xff, 0x00, 0x00, 0xff}, recolored.Pix[0:4], "first pixel carries the new color")
}

// A different hotspot under the same serial and pixels is a different sprite
// position and must not reuse the cached hotspot.
func TestXFixesCursorTracksHotspotChange(t *testing.T) {
	c := &xfixesCursor{}
	_, _, _, _, err := c.fromReply(cursorReply(3, 0xff000000))
	require.NoError(t, err)

	r := cursorReply(3, 0xff000000)
	r.Xhot = 1
	_, hotX, _, _, err := c.fromReply(r)
	require.NoError(t, err)
	assert.Equal(t, 1, hotX, "hotspot follows the reply")
}
