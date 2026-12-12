//go:build linux && !android && !(mips || mips64 || ppc64 || s390x)

package pipewire

import (
	"encoding/binary"
	"image"

	"github.com/netbirdio/netbird/client/vnc/pipewire/native"
)

// Layout of struct spa_meta_cursor and struct spa_meta_bitmap
// (spa/buffer/meta.h).
const (
	metaCursorSize = 28
	metaBitmapSize = 20

	// maxCursorDim bounds a sprite and the meta size offered. Real cursors are
	// a few dozen pixels, but a compositor sizes the meta for the largest
	// bitmap it may send and PipeWire drops the meta unless both sizes overlap.
	maxCursorDim = 1024
)

// cursorMetaSize is CURSOR_META_SIZE(w, h): the buffer space a cursor of that
// size needs.
func cursorMetaSize(w, h int) int { return metaCursorSize + metaBitmapSize + w*h*4 }

// buildCursorMetaParam asks the producer for a cursor meta on every buffer.
func buildCursorMetaParam() []byte {
	w := &podWriter{}
	w.u32(0, podTypeObject, objectParamMeta, paramMeta)
	w.idProp(keyMetaType, native.MetaCursor)
	w.choiceProp(keyMetaSize, choiceRange, 4, podTypeInt,
		uint32(cursorMetaSize(64, 64)), uint32(cursorMetaSize(1, 1)), uint32(cursorMetaSize(maxCursorDim, maxCursorDim)))
	putBodySize(w)
	return w.b
}

// parseCursorMeta decodes a cursor meta. ok is false when the compositor
// reports no cursor (id 0) or the meta is too short to hold one. A bitmap that
// fails its checks leaves Sprite nil while the position is still reported.
// Every length comes from another process and is checked.
func parseCursorMeta(b []byte) (c Cursor, ok bool) {
	if len(b) < metaCursorSize {
		return Cursor{}, false
	}
	c.ID = binary.LittleEndian.Uint32(b[0:])
	if c.ID == 0 {
		return Cursor{}, false
	}
	c.X = int(int32(binary.LittleEndian.Uint32(b[8:])))
	c.Y = int(int32(binary.LittleEndian.Uint32(b[12:])))
	c.HotX = int(int32(binary.LittleEndian.Uint32(b[16:])))
	c.HotY = int(int32(binary.LittleEndian.Uint32(b[20:])))

	off := binary.LittleEndian.Uint32(b[24:])
	if off < metaCursorSize {
		return c, true
	}
	c.Sprite = parseCursorBitmap(b, off)
	return c, true
}

func parseCursorBitmap(b []byte, off uint32) *image.RGBA {
	if uint64(off)+metaBitmapSize > uint64(len(b)) {
		return nil
	}
	bm := b[off:]
	format := binary.LittleEndian.Uint32(bm[0:])
	w := binary.LittleEndian.Uint32(bm[4:])
	h := binary.LittleEndian.Uint32(bm[8:])
	stride := int32(binary.LittleEndian.Uint32(bm[12:]))
	pixOff := binary.LittleEndian.Uint32(bm[16:])
	if w == 0 || h == 0 || w > maxCursorDim || h > maxCursorDim || stride < int32(w*4) {
		return nil
	}
	// The pixels follow the header; an offset inside it, 0 included, means the
	// bitmap carries no image.
	if pixOff < metaBitmapSize || uint64(pixOff) > uint64(len(bm)) {
		return nil
	}
	pix := bm[pixOff:]
	if uint64(len(pix)) < uint64(stride)*uint64(h-1)+uint64(w)*4 {
		return nil
	}

	var swap bool
	switch format {
	case spaFormatBGRA, spaFormatBGRx:
		swap = true
	case spaFormatRGBA, spaFormatRGBx:
	default:
		return nil
	}
	opaque := format == spaFormatBGRx || format == spaFormatRGBx

	img := image.NewRGBA(image.Rect(0, 0, int(w), int(h)))
	for y := 0; y < int(h); y++ {
		src := pix[y*int(stride) : y*int(stride)+int(w)*4]
		dst := img.Pix[y*img.Stride : y*img.Stride+int(w)*4]
		for x := 0; x < int(w)*4; x += 4 {
			r, g, bl, a := src[x], src[x+1], src[x+2], src[x+3]
			if swap {
				r, bl = bl, r
			}
			if opaque {
				a = 0xff
			}
			dst[x] = byte(uint16(r) * uint16(a) / 255)
			dst[x+1] = byte(uint16(g) * uint16(a) / 255)
			dst[x+2] = byte(uint16(bl) * uint16(a) / 255)
			dst[x+3] = a
		}
	}
	return img
}
