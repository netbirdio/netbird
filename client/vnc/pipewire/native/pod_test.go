//go:build linux && !android && !(mips || mips64 || ppc64 || s390x)

package native

import (
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The expected bytes below follow spa/pod/builder.h and spa/pod/pod.h: every
// pod is a u32 body size, a u32 type and a body padded to 8 bytes. All
// integers are native endian, which is little endian on every platform the
// pipewire build tag supports.

func le32(v ...uint32) []byte {
	var b []byte
	for _, x := range v {
		b = binary.LittleEndian.AppendUint32(b, x)
	}
	return b
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestBuilderPrimitives(t *testing.T) {
	tests := []struct {
		name  string
		build func(b *Builder)
		want  []byte
	}{
		{"none", func(b *Builder) { b.None() }, le32(0, 1)},
		{"bool true", func(b *Builder) { b.Bool(true) }, le32(4, 2, 1, 0)},
		{"bool false", func(b *Builder) { b.Bool(false) }, le32(4, 2, 0, 0)},
		{"id", func(b *Builder) { b.ID(7) }, le32(4, 3, 7, 0)},
		{"int", func(b *Builder) { b.Int(3) }, le32(4, 4, 3, 0)},
		{"negative int", func(b *Builder) { b.Int(-1) }, le32(4, 4, 0xffffffff, 0)},
		{"long", func(b *Builder) { b.Long(0x1122334455667788) }, cat(le32(8, 5), le32(0x55667788, 0x11223344))},
		{"float", func(b *Builder) { b.Float(1.0) }, le32(4, 6, 0x3f800000, 0)},
		{"double", func(b *Builder) { b.Double(1.0) }, cat(le32(8, 7), le32(0, 0x3ff00000))},
		{"string", func(b *Builder) { b.String("ab") }, cat(le32(3, 8), []byte{'a', 'b', 0, 0, 0, 0, 0, 0})},
		{"empty string", func(b *Builder) { b.String("") }, cat(le32(1, 8), make([]byte, 8))},
		{"string exactly 8 with nul", func(b *Builder) { b.String("abcdefg") }, cat(le32(8, 8), []byte("abcdefg\x00"))},
		{"bytes", func(b *Builder) { b.BytesPod([]byte{1, 2, 3}) }, cat(le32(3, 9), []byte{1, 2, 3, 0, 0, 0, 0, 0})},
		{"rectangle", func(b *Builder) { b.Rectangle(1280, 800) }, le32(8, 10, 1280, 800)},
		{"fraction", func(b *Builder) { b.Fraction(30, 1) }, le32(8, 11, 30, 1)},
		{"fd", func(b *Builder) { b.Fd(2) }, cat(le32(8, 18), le32(2, 0))},
		{"invalid fd index", func(b *Builder) { b.Fd(int64(spaIDInvalid)) }, cat(le32(8, 18), le32(0xffffffff, 0))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b Builder
			tt.build(&b)
			require.NoError(t, b.Err())
			assert.Equal(t, tt.want, b.Bytes())
		})
	}
}

func TestBuilderStruct(t *testing.T) {
	var b Builder
	b.PushStruct()
	b.Int(3)
	b.String("a")
	b.Pop()
	require.NoError(t, b.Err())

	want := cat(
		le32(32, 14),
		le32(4, 4, 3, 0),
		cat(le32(2, 8), []byte{'a', 0, 0, 0, 0, 0, 0, 0}),
	)
	assert.Equal(t, want, b.Bytes())
}

func TestBuilderNestedStruct(t *testing.T) {
	var b Builder
	b.PushStruct()
	b.PushStruct()
	b.Int(1)
	b.Pop()
	b.Int(2)
	b.Pop()
	require.NoError(t, b.Err())

	inner := cat(le32(16, 14), le32(4, 4, 1, 0))
	want := cat(le32(uint32(len(inner)+16), 14), inner, le32(4, 4, 2, 0))
	assert.Equal(t, want, b.Bytes())
}

func TestBuilderEmptyStruct(t *testing.T) {
	var b Builder
	b.PushStruct()
	b.Pop()
	assert.Equal(t, le32(0, 14), b.Bytes())
}

func TestBuilderObjectWithProps(t *testing.T) {
	var b Builder
	b.PushObject(0x40003, 4)
	b.Prop(1, 0)
	b.ID(2)
	b.Prop(0x20003, 0)
	b.Rectangle(640, 480)
	b.Pop()
	require.NoError(t, b.Err())

	body := cat(
		le32(0x40003, 4),
		le32(1, 0), le32(4, 3, 2, 0),
		le32(0x20003, 0), le32(8, 10, 640, 480),
	)
	assert.Equal(t, cat(le32(uint32(len(body)), 15), body), b.Bytes())
}

func TestBuilderChoiceRange(t *testing.T) {
	var b Builder
	b.PushChoice(choiceRange, 0)
	b.Int(30)
	b.Int(1)
	b.Int(60)
	b.Pop()
	require.NoError(t, b.Err())

	// Children inside a choice carry no pod header: the child type and size
	// are written once, then the bare values follow. 16 byte choice header
	// plus 3 values = 28 bytes body, padded to 32 on the wire.
	want := cat(
		le32(28, 19),
		le32(choiceRange, 0, 4, 4),
		le32(30, 1, 60),
		le32(0),
	)
	assert.Equal(t, want, b.Bytes())
}

func TestBuilderChoiceNoneWrapsOneValue(t *testing.T) {
	var b Builder
	b.PushChoice(choiceNone, 0)
	b.ID(8)
	b.Pop()
	require.NoError(t, b.Err())

	want := cat(le32(20, 19), le32(choiceNone, 0, 4, 3), le32(8), le32(0))
	assert.Equal(t, want, b.Bytes())
}

func TestBuilderArray(t *testing.T) {
	var b Builder
	b.PushArray()
	b.Int(1)
	b.Int(2)
	b.Pop()
	require.NoError(t, b.Err())

	want := cat(le32(16, 13), le32(4, 4), le32(1, 2))
	assert.Equal(t, want, b.Bytes())
}

func TestBuilderRawPod(t *testing.T) {
	var inner Builder
	inner.Int(9)

	var b Builder
	b.PushStruct()
	b.Pod(inner.Bytes())
	b.Pod(nil) // a nil pod is written as a None pod
	b.Pop()
	require.NoError(t, b.Err())

	want := cat(le32(24, 14), le32(4, 4, 9, 0), le32(0, 1))
	assert.Equal(t, want, b.Bytes())
}

func TestBuilderPopWithoutPushIsAnError(t *testing.T) {
	var b Builder
	b.Pop()
	assert.Error(t, b.Err())
}

func TestBuilderUnclosedFrameIsAnError(t *testing.T) {
	var b Builder
	b.PushStruct()
	b.Int(1)
	assert.Error(t, b.Err(), "a frame left open must be reported, not shipped half written")
}

func TestReaderStruct(t *testing.T) {
	var b Builder
	b.PushStruct()
	b.Int(-5)
	b.Long(1 << 40)
	b.Bool(true)
	b.ID(12)
	b.String("hello")
	b.Fd(3)
	b.Float(0.5)
	b.Double(2.5)
	b.Rectangle(2, 3)
	b.Fraction(4, 5)
	b.Pop()
	require.NoError(t, b.Err())

	r, err := NewReader(b.Bytes())
	require.NoError(t, err)

	i, err := r.Int()
	require.NoError(t, err)
	assert.Equal(t, int32(-5), i)
	l, err := r.Long()
	require.NoError(t, err)
	assert.Equal(t, int64(1<<40), l)
	bo, err := r.Bool()
	require.NoError(t, err)
	assert.True(t, bo)
	id, err := r.ID()
	require.NoError(t, err)
	assert.Equal(t, uint32(12), id)
	s, err := r.String()
	require.NoError(t, err)
	assert.Equal(t, "hello", s)
	fd, err := r.Fd()
	require.NoError(t, err)
	assert.Equal(t, int64(3), fd)
	f, err := r.Float()
	require.NoError(t, err)
	assert.Equal(t, float32(0.5), f)
	d, err := r.Double()
	require.NoError(t, err)
	assert.Equal(t, 2.5, d)
	w, h, err := r.Rectangle()
	require.NoError(t, err)
	assert.Equal(t, [2]uint32{2, 3}, [2]uint32{w, h})
	n, dn, err := r.Fraction()
	require.NoError(t, err)
	assert.Equal(t, [2]uint32{4, 5}, [2]uint32{n, dn})
	assert.True(t, r.Done())
}

func TestReaderTypeMismatch(t *testing.T) {
	var b Builder
	b.PushStruct()
	b.Int(1)
	b.Pop()

	r, err := NewReader(b.Bytes())
	require.NoError(t, err)
	_, err = r.String()
	assert.ErrorIs(t, err, ErrBadPod, "reading an Int as a String must fail rather than reinterpret the bytes")
}

func TestReaderNestedStruct(t *testing.T) {
	var b Builder
	b.PushStruct()
	b.PushStruct()
	b.Int(1)
	b.String("k")
	b.Pop()
	b.Int(2)
	b.Pop()

	r, err := NewReader(b.Bytes())
	require.NoError(t, err)
	in, err := r.Struct()
	require.NoError(t, err)
	i, err := in.Int()
	require.NoError(t, err)
	assert.Equal(t, int32(1), i)
	s, err := in.String()
	require.NoError(t, err)
	assert.Equal(t, "k", s)
	assert.True(t, in.Done())

	i, err = r.Int()
	require.NoError(t, err)
	assert.Equal(t, int32(2), i)
}

func TestReaderNoneAndOptionalStruct(t *testing.T) {
	var b Builder
	b.PushStruct()
	b.Pod(nil)
	b.Pop()

	r, err := NewReader(b.Bytes())
	require.NoError(t, err)
	in, present, err := r.OptionalStruct()
	require.NoError(t, err)
	assert.False(t, present, "a None pod where a struct is allowed means absent, like SPA_POD_PodStruct(NULL)")
	assert.Nil(t, in)
}

func TestReaderRawPodKeepsHeader(t *testing.T) {
	var inner Builder
	inner.Int(9)

	var b Builder
	b.PushStruct()
	b.Pod(inner.Bytes())
	b.Pop()

	r, err := NewReader(b.Bytes())
	require.NoError(t, err)
	raw, err := r.Pod()
	require.NoError(t, err)
	assert.Equal(t, inner.Bytes(), raw)
}

func TestReaderChoiceAndObject(t *testing.T) {
	var b Builder
	b.PushStruct()
	b.PushObject(0x40003, 4)
	b.Prop(0x20004, 0)
	b.PushChoice(choiceRange, 0)
	b.Fraction(30, 1)
	b.Fraction(1, 1)
	b.Fraction(60, 1)
	b.Pop()
	b.Pop()
	b.Pop()
	require.NoError(t, b.Err())

	r, err := NewReader(b.Bytes())
	require.NoError(t, err)
	obj, err := r.Object()
	require.NoError(t, err)
	assert.Equal(t, uint32(0x40003), obj.Type)
	assert.Equal(t, uint32(4), obj.ID)
	require.Len(t, obj.Props, 1)
	assert.Equal(t, uint32(0x20004), obj.Props[0].Key)

	c, err := obj.Props[0].Value.Choice()
	require.NoError(t, err)
	assert.Equal(t, uint32(choiceRange), c.Kind)
	assert.Equal(t, uint32(typeFraction), c.ChildType)
	require.Len(t, c.Values, 3)
	num, den, err := c.Values[0].Fraction()
	require.NoError(t, err)
	assert.Equal(t, [2]uint32{30, 1}, [2]uint32{num, den})
}

// Everything below feeds the reader bytes a hostile or broken server could
// send. None of it may panic, loop forever or allocate from a size field.

func TestReaderRejectsTruncation(t *testing.T) {
	const str = "a long enough string to cut"
	var b Builder
	b.PushStruct()
	b.Int(1)
	b.String(str)
	b.Pop()
	inner := b.Bytes()[podHeader:]
	// The Int pod takes 16 bytes, the String pod a header and the string with
	// its NUL. Only the String pod's padding may be cut without losing data.
	contentEnd := 16 + podHeader + len(str) + 1

	for n := 0; n < contentEnd; n++ {
		// A well-formed outer Struct whose children are cut short: every read
		// must report the truncation instead of running past the slice.
		r, err := NewReader(cat(le32(uint32(n), typeStruct), inner[:n]))
		require.NoError(t, err, "the outer struct of %d bytes is intact", n)
		_, e1 := r.Int()
		_, e2 := r.String()
		assert.True(t, e1 != nil || e2 != nil, "children cut to %d bytes parsed as complete", n)
	}

	r, err := NewReader(cat(le32(uint32(contentEnd), typeStruct), inner[:contentEnd]))
	require.NoError(t, err)
	v, err := r.Int()
	require.NoError(t, err)
	got, err := r.String()
	require.NoError(t, err, "a String pod without its padding is complete")
	assert.Equal(t, [2]any{int32(1), str}, [2]any{v, got})
}

func TestReaderRejectsOversizedBody(t *testing.T) {
	bad := cat(le32(0xfffffff0, 14), le32(4, 4, 1, 0))
	_, err := NewReader(bad)
	assert.ErrorIs(t, err, ErrBadPod)
}

func TestReaderRejectsStringWithoutNul(t *testing.T) {
	// A String pod of size 2 holds "ab" with no terminating NUL, inside a
	// Struct whose size covers all of it.
	bad := cat(le32(16, typeStruct), le32(2, typeString), []byte{'a', 'b', 0, 0, 0, 0, 0, 0})
	r, err := NewReader(bad)
	require.NoError(t, err)
	_, err = r.String()
	assert.ErrorIs(t, err, ErrBadPod)
	assert.ErrorContains(t, err, "not a terminated string")
}

func TestReaderRejectsZeroSizeChoiceChild(t *testing.T) {
	// A choice whose child size is zero would never advance when walking the
	// values.
	bad := cat(le32(16, 19), le32(choiceRange, 0, 0, 4))
	var b Builder
	b.PushStruct()
	b.Pod(bad)
	b.Pop()
	r, err := NewReader(b.Bytes())
	require.NoError(t, err)
	raw, err := r.Pod()
	require.NoError(t, err)
	_, err = ParseChoice(raw)
	assert.ErrorIs(t, err, ErrBadPod)
}

// Entering a struct returns a reader for its body rather than recursing, so a
// deeply nested pod is walked level by level without growing the stack.
func TestReaderWalksDeepNesting(t *testing.T) {
	const depth = 5000
	// Each level is a Struct header whose body is the next level.
	data := make([]byte, depth*podHeader)
	for i := 0; i < depth; i++ {
		binary.LittleEndian.PutUint32(data[i*podHeader:], uint32((depth-1-i)*podHeader))
		binary.LittleEndian.PutUint32(data[i*podHeader+4:], typeStruct)
	}

	r, err := NewReader(data)
	require.NoError(t, err)
	levels := 1
	for !r.Done() {
		r, err = r.Struct()
		require.NoError(t, err, "level %d", levels)
		levels++
	}
	assert.Equal(t, depth, levels, "every level is visited")
}

func FuzzReader(f *testing.F) {
	var b Builder
	b.PushStruct()
	b.Int(1)
	b.String("x")
	b.PushObject(1, 2)
	b.Prop(3, 0)
	b.Rectangle(4, 5)
	b.Pop()
	b.Pop()
	f.Add(b.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := NewReader(data)
		if err != nil {
			return
		}
		for !r.Done() {
			if _, err := r.Pod(); err != nil {
				return
			}
		}
	})
}

// The hex strings below were produced by the C builder in spa/pod/builder.h
// (PipeWire 1.7 development tree), so these tests compare the Go builder with
// the reference implementation rather than with this package's own reading of
// the format.
func TestBuilderMatchesCReference(t *testing.T) {
	tests := []struct {
		name  string
		build func(b *Builder)
		hex   string
	}{
		{"hello", func(b *Builder) { b.PushStruct(); b.Int(3); b.Pop() },
			"100000000e00000004000000040000000300000000000000"},
		{"struct int string", func(b *Builder) { b.PushStruct(); b.Int(3); b.String("a"); b.Pop() },
			"200000000e0000000400000004000000030000000000000002000000080000006100000000000000"},
		{"choice range", func(b *Builder) { b.PushChoice(choiceRange, 0); b.Int(30); b.Int(1); b.Int(60); b.Pop() },
			"1c00000013000000010000000000000004000000040000001e000000010000003c00000000000000"},
		{"choice none", func(b *Builder) { b.PushChoice(choiceNone, 0); b.ID(8); b.Pop() },
			"1400000013000000000000000000000004000000030000000800000000000000"},
		{"array", func(b *Builder) { b.PushArray(); b.Int(1); b.Int(2); b.Pop() },
			"100000000d00000004000000040000000100000002000000"},
		{"object", func(b *Builder) {
			b.PushObject(0x40003, 4)
			b.Prop(1, 0)
			b.ID(2)
			b.Prop(0x20003, 0)
			b.Rectangle(640, 480)
			b.Pop()
		}, "380000000f00000003000400040000000100000000000000040000000300000002000000000000000300020000000000080000000a00000080020000e0010000"},
		{"misc", func(b *Builder) {
			b.PushStruct()
			b.Fd(2)
			b.Bool(true)
			b.Long(0x1122334455667788)
			b.Double(1.0)
			b.BytesPod([]byte{1, 2, 3})
			b.None()
			b.Pop()
		}, "580000000e0000000800000012000000020000000000000004000000020000000100000000000000080000000500000088776655443322110800000007000000000000000000f03f030000000900000001020300000000000000000001000000"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b Builder
			tt.build(&b)
			require.NoError(t, b.Err())
			assert.Equal(t, tt.hex, hex.EncodeToString(b.Bytes()))
		})
	}
}

// A child size with the top bit set is negative as an int on 32-bit targets,
// where it must be rejected rather than used to slice. On 64-bit targets it
// is larger than the body and yields no values.
func TestParseChoiceBodyTopBitChildSize(t *testing.T) {
	body := cat(le32(0, 0), le32(0xfffffff8, 4), le32(1, 2))
	assert.NotPanics(t, func() {
		c, err := parseChoiceBody(body)
		if err == nil {
			assert.Empty(t, c.Values, "no value fits a child of that size")
		}
	})
}

// An Array holds bare values after one child header, so a whole encoded pod
// cannot be written into it.
func TestBuilderRefusesRawPodInArray(t *testing.T) {
	var elem Builder
	elem.PushStruct()
	elem.Int(2)
	elem.Pop()

	var b Builder
	b.PushArray()
	b.Int(1)
	b.Pod(elem.Bytes())
	b.Pop()
	assert.Error(t, b.Err(), "a raw pod inside an array must be refused")
}
