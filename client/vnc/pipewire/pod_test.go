package pipewire

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// formatPod builds a Format pod the way KDE and GNOME send it: every property
// is wrapped in a choice of type none holding one value.
func formatPod(pixel uint32, w, h uint32, wrap bool) []byte {
	pw := &podWriter{}
	pw.u32(0, podTypeObject, objectFormat, paramFormat)

	prop := func(key, childType, childSize uint32, val ...uint32) {
		if wrap {
			pw.u32(key, 0, uint32(16+4*len(val)), podTypeChoice, choiceNone, 0, childSize, childType)
			pw.u32(val...)
			pw.pad()
			return
		}
		pw.u32(key, 0, childSize, childType)
		pw.u32(val...)
		pw.pad()
	}
	prop(keyMediaType, podTypeId, 4, mediaTypeVideo)
	prop(keyMediaSub, podTypeId, 4, mediaSubRaw)
	prop(keyVideoFormat, podTypeId, 4, pixel)
	prop(keyVideoSize, podTypeRectangle, 8, w, h)
	binary.LittleEndian.PutUint32(pw.b[0:4], uint32(len(pw.b)-podHeaderLen))
	return pw.b
}

func TestParseFormat(t *testing.T) {
	for _, wrap := range []bool{true, false} {
		got, err := parseFormat(formatPod(spaFormatBGRx, 1280, 800, wrap))
		require.NoError(t, err, "wrapped=%v", wrap)
		assert.Equal(t, videoFormat{pixel: FormatBGRx, width: 1280, height: 800}, got, "wrapped=%v", wrap)
	}
}

func TestParseFormatPixelFormats(t *testing.T) {
	cases := map[uint32]PixelFormat{
		spaFormatRGBx: FormatRGBx,
		spaFormatBGRx: FormatBGRx,
		spaFormatRGBA: FormatRGBA,
		spaFormatBGRA: FormatBGRA,
	}
	for spa, want := range cases {
		got, err := parseFormat(formatPod(spa, 64, 32, true))
		require.NoError(t, err)
		assert.Equal(t, want, got.pixel)
	}
}

func TestParseFormatRejectsBadInput(t *testing.T) {
	good := formatPod(spaFormatBGRx, 1280, 800, true)

	tests := []struct {
		name string
		pod  []byte
	}{
		{name: "empty", pod: nil},
		{name: "shorter than a header", pod: good[:6]},
		{name: "truncated body", pod: good[:len(good)-12]},
		{name: "unsupported pixel format", pod: formatPod(14, 1280, 800, true)},
		{name: "zero width", pod: formatPod(spaFormatBGRx, 0, 800, true)},
		{name: "zero height", pod: formatPod(spaFormatBGRx, 1280, 0, true)},
		{name: "width beyond the offered maximum", pod: formatPod(spaFormatBGRx, maxDim+1, 800, true)},
		{name: "height beyond the offered maximum", pod: formatPod(spaFormatBGRx, 1280, maxDim+1, true)},
		{name: "width that overflows int32 stride math", pod: formatPod(spaFormatBGRx, 0x40000000, 1, true)},
		{name: "not an object", pod: withU32(good, 4, podTypeId)},
		{name: "not a format object", pod: withU32(good, 8, 0x40004)},
		{name: "object body shorter than its header", pod: append(withU32(good[:16], 0, 4), 0, 0, 0, 0, 0, 0, 0, 0)},
		{name: "size field larger than the pod", pod: withU32(good, 0, uint32(len(good)))},
		{name: "size field beyond the cap", pod: withU32(good, 0, maxPodLen+1)},
		{name: "property longer than the pod", pod: withU32(good, 8+8+8, 0x7fffffff)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseFormat(tt.pod)
			assert.Error(t, err)
		})
	}
}

func TestParseFormatAcceptsTheOfferedMaximum(t *testing.T) {
	got, err := parseFormat(formatPod(spaFormatBGRx, maxDim, maxDim, true))
	require.NoError(t, err)
	assert.Equal(t, [2]int{maxDim, maxDim}, [2]int{got.width, got.height}, "the size the EnumFormat offers must be accepted")
}

func withU32(b []byte, off int, v uint32) []byte {
	out := append([]byte(nil), b...)
	binary.LittleEndian.PutUint32(out[off:off+4], v)
	return out
}

func TestBuildEnumFormat(t *testing.T) {
	pod := buildEnumFormat(8192, 4320)

	assert.Zero(t, len(pod)%8, "a pod is a whole number of 8-byte units")
	assert.Equal(t, len(pod)-podHeaderLen, int(binary.LittleEndian.Uint32(pod[0:4])), "the size field covers the body")
	assert.Equal(t, uint32(podTypeObject), binary.LittleEndian.Uint32(pod[4:8]))
	assert.Equal(t, uint32(objectFormat), binary.LittleEndian.Uint32(pod[8:12]))
	assert.Equal(t, uint32(paramEnumFmt), binary.LittleEndian.Uint32(pod[12:16]))

	// Walk the properties to prove the declared sizes tile the body exactly.
	props := pod[podHeaderLen+8:]
	keys := map[uint32]uint32{}
	for len(props) > 0 {
		key := binary.LittleEndian.Uint32(props[0:4])
		typ, _, used, err := readValue(props[8:])
		require.NoError(t, err)
		keys[key] = typ
		props = props[8+used:]
	}
	assert.Equal(t, map[uint32]uint32{
		keyMediaType:   podTypeId,
		keyMediaSub:    podTypeId,
		keyVideoFormat: podTypeId,
		keyVideoSize:   podTypeRectangle,
		keyVideoRate:   podTypeFraction,
	}, keys)
}

func TestReadValueUnwrapsFirstChoiceValue(t *testing.T) {
	pod := buildEnumFormat(1920, 1080)
	props := pod[podHeaderLen+8:]
	for len(props) > 0 {
		key := binary.LittleEndian.Uint32(props[0:4])
		typ, val, used, err := readValue(props[8:])
		require.NoError(t, err)
		if key == keyVideoFormat {
			assert.Equal(t, uint32(podTypeId), typ)
			assert.Equal(t, uint32(spaFormatBGRx), binary.LittleEndian.Uint32(val), "the first value is the preferred format")
		}
		if key == keyVideoSize {
			assert.Equal(t, uint32(1920), binary.LittleEndian.Uint32(val[0:4]), "the first value is the default size")
		}
		props = props[8+used:]
	}
}

// A size field with the top bit set is negative as an int on 32-bit targets
// and must be rejected rather than used to slice.
func TestReadValueRejectsTopBitSize(t *testing.T) {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint32(b[0:], 0xfffffff8)
	binary.LittleEndian.PutUint32(b[4:], podTypeInt)
	assert.NotPanics(t, func() {
		_, _, _, err := readValue(b)
		assert.Error(t, err)
	})
}

// A choice child size near the top of the int32 range would overflow the
// bounds check on 32-bit targets if it were added to the header first.
func TestReadValueRejectsHugeChoiceChild(t *testing.T) {
	b := make([]byte, 8+24)
	binary.LittleEndian.PutUint32(b[0:], 24)
	binary.LittleEndian.PutUint32(b[4:], podTypeChoice)
	binary.LittleEndian.PutUint32(b[16:], 0x7ffffff8)
	binary.LittleEndian.PutUint32(b[20:], podTypeInt)
	assert.NotPanics(t, func() {
		_, _, _, err := readValue(b)
		assert.Error(t, err)
	})
}
