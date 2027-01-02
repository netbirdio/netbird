//go:build linux && !android && !(mips || mips64 || ppc64 || s390x)

package pipewire

import "encoding/binary"

// Param objects and keys only the stream and cursor negotiation use
// (spa/param/param.h, spa/param/buffers.h).
const (
	objectParamBuffers = 0x40004
	objectParamMeta    = 0x40005
	keyMetaType        = 1
	keyMetaSize        = 2
	keyBuffersCount    = 1
	keyBuffersBlocks   = 2
	keyBuffersSize     = 3
	keyBuffersAlign    = 5
	keyBuffersDataType = 6
)

func (w *podWriter) intProp(key, val uint32) {
	w.u32(key, 0, 4, podTypeInt, val, 0)
}

func putBodySize(w *podWriter) {
	binary.LittleEndian.PutUint32(w.b[0:4], uint32(len(w.b)-podHeaderLen))
}
