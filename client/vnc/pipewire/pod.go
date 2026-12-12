package pipewire

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// SPA pod type, object and property ids from the PipeWire headers
// (spa/utils/type.h, spa/param/format.h, spa/param/video/raw.h).
const (
	podTypeId        = 3
	podTypeInt       = 4
	podTypeRectangle = 10
	podTypeFraction  = 11
	podTypeObject    = 15
	podTypeChoice    = 19

	choiceNone  = 0
	choiceRange = 1
	choiceEnum  = 3

	objectFormat = 0x40003
	paramEnumFmt = 3
	paramFormat  = 4
	paramBuffers = 5
	paramMeta    = 6

	objectParamBuffers = 0x40004
	objectParamMeta    = 0x40005
	keyMetaType        = 1
	keyMetaSize        = 2
	keyBuffersCount    = 1
	keyBuffersBlocks   = 2
	keyBuffersSize     = 3
	keyBuffersAlign    = 5
	keyBuffersDataType = 6

	// maxDim bounds the picture size offered to the compositor.
	maxDim = 16384

	// SPA_DATA_MemFd and SPA_CHUNK_FLAG_CORRUPTED (spa/buffer/buffer.h).
	dataMemFd        = 2
	chunkFlagCorrupt = 1 << 0
	keyMediaType     = 1
	keyMediaSub      = 2
	keyVideoFormat   = 0x20001
	keyVideoSize     = 0x20003
	keyVideoRate     = 0x20004

	mediaTypeVideo = 2
	mediaSubRaw    = 1

	spaFormatRGBx = 7
	spaFormatBGRx = 8
	spaFormatRGBA = 11
	spaFormatBGRA = 12

	podHeaderLen = 8
	// maxPodLen bounds a pod read from PipeWire. A format description is a few
	// hundred bytes; anything near this is not one.
	maxPodLen = 1 << 16
)

var spaToPixelFormat = map[uint32]PixelFormat{
	spaFormatRGBx: FormatRGBx,
	spaFormatBGRx: FormatBGRx,
	spaFormatRGBA: FormatRGBA,
	spaFormatBGRA: FormatBGRA,
}

// videoFormat is the negotiated stream format.
type videoFormat struct {
	pixel  PixelFormat
	width  int
	height int
}

type podWriter struct{ b []byte }

func (w *podWriter) u32(v ...uint32) {
	for _, x := range v {
		w.b = binary.LittleEndian.AppendUint32(w.b, x)
	}
}

func (w *podWriter) pad() {
	for len(w.b)%8 != 0 {
		w.b = append(w.b, 0)
	}
}

func (w *podWriter) intProp(key, val uint32) {
	w.u32(key, 0, 4, podTypeInt, val, 0)
}

func putBodySize(w *podWriter) {
	binary.LittleEndian.PutUint32(w.b[0:4], uint32(len(w.b)-podHeaderLen))
}

func (w *podWriter) idProp(key, val uint32) {
	w.u32(key, 0, 4, podTypeId, val, 0)
}

// choiceProp writes a property whose value is a choice. The first of vals is
// the default.
func (w *podWriter) choiceProp(key, kind, childSize, childType uint32, vals ...uint32) {
	w.u32(key, 0, uint32(16+4*len(vals)), podTypeChoice, kind, 0, childSize, childType)
	w.u32(vals...)
	w.pad()
}

// buildEnumFormat returns the EnumFormat pod offered when connecting: raw
// video in any of the supported pixel formats, at any size up to maxW x maxH.
// It offers no DMA-BUF modifiers, so the compositor delivers CPU-readable
// buffers.
func buildEnumFormat(maxW, maxH uint32) []byte {
	w := &podWriter{}
	w.u32(0, podTypeObject, objectFormat, paramEnumFmt)
	w.idProp(keyMediaType, mediaTypeVideo)
	w.idProp(keyMediaSub, mediaSubRaw)
	w.choiceProp(keyVideoFormat, choiceEnum, 4, podTypeId,
		spaFormatBGRx, spaFormatBGRx, spaFormatRGBx, spaFormatBGRA, spaFormatRGBA)
	w.choiceProp(keyVideoSize, choiceRange, 8, podTypeRectangle,
		maxW, maxH, 1, 1, maxW, maxH)
	w.choiceProp(keyVideoRate, choiceRange, 8, podTypeFraction,
		60, 1, 0, 1, 144, 1)
	binary.LittleEndian.PutUint32(w.b[0:4], uint32(len(w.b)-podHeaderLen))
	return w.b
}

// parseFormat reads the Format pod PipeWire reports once a format is
// negotiated. Compositors wrap each property in a choice with a single value,
// so both bare and wrapped values are accepted. Every length is checked
// against the pod, since the bytes come from another process.
func parseFormat(pod []byte) (videoFormat, error) {
	var f videoFormat
	if len(pod) < podHeaderLen+8 {
		return f, errors.New("format pod too short")
	}
	size := int(binary.LittleEndian.Uint32(pod[0:4]))
	if size > maxPodLen || podHeaderLen+size > len(pod) {
		return f, fmt.Errorf("format pod size %d exceeds %d bytes available", size, len(pod)-podHeaderLen)
	}
	if size < 8 {
		return f, fmt.Errorf("format pod of %d bytes has no object header", size)
	}
	if typ := binary.LittleEndian.Uint32(pod[4:8]); typ != podTypeObject {
		return f, fmt.Errorf("format pod has type %d, want object", typ)
	}
	if obj := binary.LittleEndian.Uint32(pod[8:12]); obj != objectFormat {
		return f, fmt.Errorf("format pod has object type %#x, want format", obj)
	}

	body := pod[podHeaderLen : podHeaderLen+size]
	props := body[8:]
	for len(props) >= 8+podHeaderLen {
		key := binary.LittleEndian.Uint32(props[0:4])
		typ, val, used, err := readValue(props[8:])
		if err != nil {
			return f, fmt.Errorf("property %#x: %w", key, err)
		}
		props = props[8+used:]

		switch key {
		case keyVideoFormat:
			if typ != podTypeId || len(val) < 4 {
				return f, errors.New("video format is not an id")
			}
			f.pixel = spaToPixelFormat[binary.LittleEndian.Uint32(val[0:4])]
		case keyVideoSize:
			if typ != podTypeRectangle || len(val) < 8 {
				return f, errors.New("video size is not a rectangle")
			}
			f.width = int(binary.LittleEndian.Uint32(val[0:4]))
			f.height = int(binary.LittleEndian.Uint32(val[4:8]))
		}
	}
	if f.pixel == FormatUnknown {
		return f, errors.New("negotiated pixel format is not supported")
	}
	if f.width <= 0 || f.height <= 0 {
		return f, errors.New("negotiated size is empty")
	}
	if f.width > maxDim || f.height > maxDim {
		return f, fmt.Errorf("negotiated size %dx%d exceeds %d", f.width, f.height, maxDim)
	}
	return f, nil
}

// readValue decodes the pod at the start of b and returns its type, its value
// bytes, and how many bytes it occupies including padding. A choice is
// replaced by its first value.
func readValue(b []byte) (typ uint32, val []byte, used int, err error) {
	if len(b) < podHeaderLen {
		return 0, nil, 0, errors.New("truncated pod header")
	}
	// Lengths are checked as the wire's u32 before they become an int, which
	// is 32 bits wide on some targets.
	wireSize := binary.LittleEndian.Uint32(b[0:4])
	typ = binary.LittleEndian.Uint32(b[4:8])
	if wireSize > maxPodLen || podHeaderLen+(uint64(wireSize)+7)&^7 > uint64(len(b)) {
		return 0, nil, 0, fmt.Errorf("pod size %d exceeds %d bytes available", wireSize, len(b)-podHeaderLen)
	}
	size := int(wireSize)
	padded := (size + 7) &^ 7
	val = b[podHeaderLen : podHeaderLen+size]
	used = podHeaderLen + padded
	if typ != podTypeChoice {
		return typ, val, used, nil
	}

	// Choice body: type, flags, then the child pod header, then the values.
	if len(val) < 8+podHeaderLen {
		return 0, nil, 0, errors.New("truncated choice")
	}
	childSize := binary.LittleEndian.Uint32(val[8:12])
	childType := binary.LittleEndian.Uint32(val[12:16])
	if childSize == 0 || uint64(childSize) > uint64(len(val)-16) {
		return 0, nil, 0, errors.New("choice has no value")
	}
	return childType, val[16 : 16+int(childSize)], used, nil
}
