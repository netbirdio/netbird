//go:build linux && !android && !(mips || mips64 || ppc64 || s390x)

package pipewire

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/vnc/pipewire/native"
)

// cursorMeta builds a struct spa_meta_cursor (28 bytes) followed by a struct
// spa_meta_bitmap (20 bytes) and its pixels, as spa/buffer/meta.h lays them out.
func cursorMeta(id uint32, x, y, hx, hy int32, bitmapOffset uint32, format uint32, w, h uint32, pix []byte) []byte {
	b := make([]byte, 28)
	binary.LittleEndian.PutUint32(b[0:], id)
	binary.LittleEndian.PutUint32(b[8:], uint32(x))
	binary.LittleEndian.PutUint32(b[12:], uint32(y))
	binary.LittleEndian.PutUint32(b[16:], uint32(hx))
	binary.LittleEndian.PutUint32(b[20:], uint32(hy))
	binary.LittleEndian.PutUint32(b[24:], bitmapOffset)
	if bitmapOffset < 28 {
		return b
	}
	bm := make([]byte, 20)
	binary.LittleEndian.PutUint32(bm[0:], format)
	binary.LittleEndian.PutUint32(bm[4:], w)
	binary.LittleEndian.PutUint32(bm[8:], h)
	binary.LittleEndian.PutUint32(bm[12:], w*4)
	binary.LittleEndian.PutUint32(bm[16:], 20)
	return append(append(b, bm...), pix...)
}

func TestParseCursorMetaWithBitmap(t *testing.T) {
	// One BGRA pixel, half transparent red: straight alpha as SPA delivers it.
	meta := cursorMeta(7, 100, 50, 1, 2, 28, spaFormatBGRA, 1, 1, []byte{0, 0, 200, 128})

	c, ok := parseCursorMeta(meta)
	require.True(t, ok)
	assert.Equal(t, uint32(7), c.ID)
	assert.Equal(t, [4]int{100, 50, 1, 2}, [4]int{c.X, c.Y, c.HotX, c.HotY})
	require.NotNil(t, c.Sprite)
	assert.Equal(t, 1, c.Sprite.Rect.Dx())
	// Premultiplied RGBA: the compositor in the server blends premultiplied
	// sprites. 200 * 128/255 is about 100.
	assert.Equal(t, []byte{100, 0, 0, 128}, c.Sprite.Pix[:4])
}

func TestParseCursorMetaWithoutBitmapKeepsPosition(t *testing.T) {
	// Producers send the bitmap only when the shape changes. The position
	// still updates every frame.
	c, ok := parseCursorMeta(cursorMeta(7, 5, 6, 0, 0, 0, 0, 0, 0, nil))
	require.True(t, ok)
	assert.Equal(t, [2]int{5, 6}, [2]int{c.X, c.Y})
	assert.Nil(t, c.Sprite)
}

func TestParseCursorMetaIDZeroMeansNoCursor(t *testing.T) {
	_, ok := parseCursorMeta(cursorMeta(0, 5, 6, 0, 0, 0, 0, 0, 0, nil))
	assert.False(t, ok, "id 0 is an invalid cursor: the pointer is hidden")
}

func TestParseCursorMetaRejectsHostileBitmaps(t *testing.T) {
	tests := map[string][]byte{
		"short":             make([]byte, 10),
		"bitmap offset oob": cursorMeta(1, 0, 0, 0, 0, 4000, spaFormatBGRA, 1, 1, nil),
		"pixels truncated":  cursorMeta(1, 0, 0, 0, 0, 28, spaFormatBGRA, 8, 8, []byte{1, 2, 3, 4}),
		"huge size":         cursorMeta(1, 0, 0, 0, 0, 28, spaFormatBGRA, 1<<20, 1<<20, []byte{1, 2, 3, 4}),
	}
	for name, meta := range tests {
		t.Run(name, func(t *testing.T) {
			c, ok := parseCursorMeta(meta)
			if ok {
				assert.Nil(t, c.Sprite, "a bad bitmap must not produce a sprite")
			}
		})
	}
}

func TestBuildCursorMetaParam(t *testing.T) {
	p := buildCursorMetaParam()
	require.GreaterOrEqual(t, len(p), 16)
	assert.Equal(t, uint32(podTypeObject), binary.LittleEndian.Uint32(p[4:8]))
	assert.Equal(t, uint32(paramMeta), binary.LittleEndian.Uint32(p[12:16]))

	// The first property is SPA_PARAM_META_type. spa_pod_parse_object reads it
	// with SPA_POD_Id and a producer filters on it, so it must be an Id pod: an
	// Int never matches and PipeWire drops the meta.
	require.GreaterOrEqual(t, len(p), 40)
	le := binary.LittleEndian
	assert.Equal(t, uint32(keyMetaType), le.Uint32(p[16:20]), "property key")
	assert.Equal(t, uint32(4), le.Uint32(p[24:28]), "value size")
	assert.Equal(t, uint32(podTypeId), le.Uint32(p[28:32]), "meta type is an Id pod")
	assert.Equal(t, uint32(native.MetaCursor), le.Uint32(p[32:36]), "meta type value")
}

// A bitmap whose pixel offset points into its own header has no image: SPA
// uses offset 0 for that. The header must not be read as pixels.
func TestParseCursorMetaRejectsPixelsInsideTheBitmapHeader(t *testing.T) {
	b := make([]byte, metaCursorSize+metaBitmapSize+4)
	binary.LittleEndian.PutUint32(b[0:], 1)
	binary.LittleEndian.PutUint32(b[24:], metaCursorSize)
	bm := b[metaCursorSize:]
	binary.LittleEndian.PutUint32(bm[0:], spaFormatBGRA)
	binary.LittleEndian.PutUint32(bm[4:], 1)
	binary.LittleEndian.PutUint32(bm[8:], 1)
	binary.LittleEndian.PutUint32(bm[12:], 4)
	binary.LittleEndian.PutUint32(bm[16:], 0)

	c, ok := parseCursorMeta(b)
	require.True(t, ok, "the position is still reported")
	assert.Nil(t, c.Sprite, "a pixel offset inside the header carries no image")
}
