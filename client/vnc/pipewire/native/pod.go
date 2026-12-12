//go:build linux && !android && !(mips || mips64 || ppc64 || s390x)

package native

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// SPA pod encoding, translated from spa/pod/pod.h, builder.h and parser.h.
// Every pod is a u32 body size, a u32 type and a body padded to 8 bytes. All
// integers are native endian; this package only builds for little endian
// targets.

// ErrBadPod reports a malformed or unexpected pod.
var ErrBadPod = errors.New("pipewire: bad pod")

// SPA pod types (enum spa_type).
const (
	typeNone      = 1
	typeBool      = 2
	typeID        = 3
	typeInt       = 4
	typeLong      = 5
	typeFloat     = 6
	typeDouble    = 7
	typeString    = 8
	typeBytes     = 9
	typeRectangle = 10
	typeFraction  = 11
	typeArray     = 13
	typeStruct    = 14
	typeObject    = 15
	typeFd        = 18
	typeChoice    = 19
)

// Choice kinds (enum spa_choice_type).
const (
	choiceNone  = 0
	choiceRange = 1
	choiceStep  = 2
	choiceEnum  = 3
	choiceFlags = 4
)

// spaIDInvalid is SPA_ID_INVALID, also used as SPA_IDX_INVALID for fd indexes.
const spaIDInvalid uint32 = 0xffffffff

const (
	podHeader = 8
	// maxPodDepth bounds frame nesting in the builder.
	maxPodDepth = 32
)

func pad8(n int) int { return (n + 7) &^ 7 }

type frame struct {
	start     int
	kind      uint32
	childType uint32
	childSize uint32
	hasChild  bool
}

// Builder writes SPA pods. Errors are sticky: the first one is returned by
// Err and later calls become no-ops.
type Builder struct {
	buf    []byte
	frames []frame
	err    error
}

// Bytes returns the pods written so far.
func (b *Builder) Bytes() []byte { return b.buf }

// Err returns the first error, including a frame that was never closed.
func (b *Builder) Err() error {
	if b.err != nil {
		return b.err
	}
	if len(b.frames) != 0 {
		return fmt.Errorf("%w: %d unclosed frames", ErrBadPod, len(b.frames))
	}
	return nil
}

func (b *Builder) fail(format string, args ...any) {
	if b.err == nil {
		b.err = fmt.Errorf("%w: "+format, append([]any{ErrBadPod}, args...)...)
	}
}

func (b *Builder) u32(v uint32) { b.buf = binary.LittleEndian.AppendUint32(b.buf, v) }
func (b *Builder) u64(v uint64) { b.buf = binary.LittleEndian.AppendUint64(b.buf, v) }

func (b *Builder) padTo8() {
	for len(b.buf)%8 != 0 {
		b.buf = append(b.buf, 0)
	}
}

// primitive writes one value. Inside a choice or array the value is a bare
// body, preceded once by the child type and size; elsewhere it is a full pod.
func (b *Builder) primitive(typ uint32, size uint32, body func()) {
	if b.err != nil {
		return
	}
	if n := len(b.frames); n > 0 {
		f := &b.frames[n-1]
		if f.kind == typeChoice || f.kind == typeArray {
			if !f.hasChild {
				f.hasChild, f.childType, f.childSize = true, typ, size
				hdr := f.start + podHeader
				if f.kind == typeChoice {
					hdr += 8
				}
				binary.LittleEndian.PutUint32(b.buf[hdr:], size)
				binary.LittleEndian.PutUint32(b.buf[hdr+4:], typ)
			} else if f.childType != typ || f.childSize != size {
				b.fail("mixed element types in choice or array")
				return
			}
			body()
			return
		}
	}
	b.u32(size)
	b.u32(typ)
	body()
	b.padTo8()
}

// None writes a None pod.
func (b *Builder) None() { b.primitive(typeNone, 0, func() {}) }

// Bool writes a Bool pod.
func (b *Builder) Bool(v bool) {
	b.primitive(typeBool, 4, func() {
		if v {
			b.u32(1)
		} else {
			b.u32(0)
		}
	})
}

// ID writes an Id pod.
func (b *Builder) ID(v uint32) { b.primitive(typeID, 4, func() { b.u32(v) }) }

// Int writes an Int pod.
func (b *Builder) Int(v int32) { b.primitive(typeInt, 4, func() { b.u32(uint32(v)) }) }

// Long writes a Long pod.
func (b *Builder) Long(v int64) { b.primitive(typeLong, 8, func() { b.u64(uint64(v)) }) }

// Float writes a Float pod.
func (b *Builder) Float(v float32) {
	b.primitive(typeFloat, 4, func() { b.u32(math.Float32bits(v)) })
}

// Double writes a Double pod.
func (b *Builder) Double(v float64) {
	b.primitive(typeDouble, 8, func() { b.u64(math.Float64bits(v)) })
}

// String writes a NUL terminated String pod.
func (b *Builder) String(v string) {
	b.primitive(typeString, uint32(len(v)+1), func() {
		b.buf = append(b.buf, v...)
		b.buf = append(b.buf, 0)
	})
}

// BytesPod writes a Bytes pod.
func (b *Builder) BytesPod(v []byte) {
	b.primitive(typeBytes, uint32(len(v)), func() { b.buf = append(b.buf, v...) })
}

// Rectangle writes a Rectangle pod.
func (b *Builder) Rectangle(w, h uint32) {
	b.primitive(typeRectangle, 8, func() { b.u32(w); b.u32(h) })
}

// Fraction writes a Fraction pod.
func (b *Builder) Fraction(num, denom uint32) {
	b.primitive(typeFraction, 8, func() { b.u32(num); b.u32(denom) })
}

// Fd writes an Fd pod holding an index into the message's fd array.
func (b *Builder) Fd(index int64) { b.primitive(typeFd, 8, func() { b.u64(uint64(index)) }) }

// Pod appends an already encoded pod, or a None pod when raw is nil. Array and
// Choice bodies hold bare values without headers, so a raw pod is refused
// there.
func (b *Builder) Pod(raw []byte) {
	if b.err != nil {
		return
	}
	if n := len(b.frames); n > 0 && (b.frames[n-1].kind == typeArray || b.frames[n-1].kind == typeChoice) {
		b.fail("raw pod inside an array or choice")
		return
	}
	if raw == nil {
		b.None()
		return
	}
	if len(raw) < podHeader {
		b.fail("raw pod shorter than its header")
		return
	}
	b.buf = append(b.buf, raw...)
	b.padTo8()
}

func (b *Builder) push(kind uint32, header ...uint32) {
	if b.err != nil {
		return
	}
	if len(b.frames) >= maxPodDepth {
		b.fail("nesting deeper than %d", maxPodDepth)
		return
	}
	b.frames = append(b.frames, frame{start: len(b.buf), kind: kind})
	b.u32(0)
	b.u32(kind)
	for _, h := range header {
		b.u32(h)
	}
}

// PushStruct opens a Struct pod.
func (b *Builder) PushStruct() { b.push(typeStruct) }

// PushObject opens an Object pod.
func (b *Builder) PushObject(objType, objID uint32) { b.push(typeObject, objType, objID) }

// PushChoice opens a Choice pod. The child type and size are filled in by the
// first value written.
func (b *Builder) PushChoice(kind, flags uint32) { b.push(typeChoice, kind, flags, 0, typeNone) }

// PushArray opens an Array pod.
func (b *Builder) PushArray() { b.push(typeArray, 0, typeNone) }

// Prop starts an object property. The next pod written is its value.
func (b *Builder) Prop(key, flags uint32) {
	if b.err != nil {
		return
	}
	if n := len(b.frames); n == 0 || b.frames[n-1].kind != typeObject {
		b.fail("property outside an object")
		return
	}
	b.u32(key)
	b.u32(flags)
}

// Pop closes the innermost frame and pads it.
func (b *Builder) Pop() {
	if b.err != nil {
		return
	}
	n := len(b.frames)
	if n == 0 {
		b.fail("pop without push")
		return
	}
	f := b.frames[n-1]
	b.frames = b.frames[:n-1]
	binary.LittleEndian.PutUint32(b.buf[f.start:], uint32(len(b.buf)-f.start-podHeader))
	b.padTo8()
}

// Reader walks the pods of a message payload or of a struct body.
type Reader struct {
	data []byte
	off  int
}

// NewReader opens the Struct pod at the start of data. Bytes after the struct,
// such as a message footer, are ignored.
func NewReader(data []byte) (*Reader, error) {
	typ, body, _, err := splitPod(data)
	if err != nil {
		return nil, err
	}
	if typ != typeStruct {
		return nil, fmt.Errorf("%w: expected struct, got type %d", ErrBadPod, typ)
	}
	return &Reader{data: body}, nil
}

// splitPod returns the type, body and whole encoded pod (padding included when
// present) at the start of data.
func splitPod(data []byte) (typ uint32, body, raw []byte, err error) {
	if len(data) < podHeader {
		return 0, nil, nil, fmt.Errorf("%w: truncated header", ErrBadPod)
	}
	size := binary.LittleEndian.Uint32(data)
	typ = binary.LittleEndian.Uint32(data[4:])
	if uint64(size) > uint64(len(data)-podHeader) {
		return 0, nil, nil, fmt.Errorf("%w: body of %d bytes exceeds %d available", ErrBadPod, size, len(data)-podHeader)
	}
	end := podHeader + int(size)
	body = data[podHeader:end]
	raw = data[:min(pad8(end), len(data))]
	return typ, body, raw, nil
}

// Done reports whether every pod has been read.
func (r *Reader) Done() bool { return r.off >= len(r.data) }

func (r *Reader) next() (typ uint32, body, raw []byte, err error) {
	typ, body, raw, err = splitPod(r.data[r.off:])
	if err != nil {
		return 0, nil, nil, err
	}
	r.off += len(raw)
	return typ, body, raw, nil
}

func (r *Reader) fixed(want uint32, size int) ([]byte, error) {
	typ, body, _, err := r.next()
	if err != nil {
		return nil, err
	}
	if typ != want || len(body) < size {
		return nil, fmt.Errorf("%w: expected type %d of %d bytes, got type %d of %d", ErrBadPod, want, size, typ, len(body))
	}
	return body, nil
}

// Int reads an Int pod.
func (r *Reader) Int() (int32, error) {
	body, err := r.fixed(typeInt, 4)
	if err != nil {
		return 0, err
	}
	return int32(binary.LittleEndian.Uint32(body)), nil
}

// Long reads a Long pod.
func (r *Reader) Long() (int64, error) {
	body, err := r.fixed(typeLong, 8)
	if err != nil {
		return 0, err
	}
	return int64(binary.LittleEndian.Uint64(body)), nil
}

// Bool reads a Bool pod.
func (r *Reader) Bool() (bool, error) {
	body, err := r.fixed(typeBool, 4)
	if err != nil {
		return false, err
	}
	return binary.LittleEndian.Uint32(body) != 0, nil
}

// ID reads an Id pod.
func (r *Reader) ID() (uint32, error) {
	body, err := r.fixed(typeID, 4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(body), nil
}

// Float reads a Float pod.
func (r *Reader) Float() (float32, error) {
	body, err := r.fixed(typeFloat, 4)
	if err != nil {
		return 0, err
	}
	return math.Float32frombits(binary.LittleEndian.Uint32(body)), nil
}

// Double reads a Double pod.
func (r *Reader) Double() (float64, error) {
	body, err := r.fixed(typeDouble, 8)
	if err != nil {
		return 0, err
	}
	return math.Float64frombits(binary.LittleEndian.Uint64(body)), nil
}

// Fd reads an Fd pod and returns the fd index.
func (r *Reader) Fd() (int64, error) {
	body, err := r.fixed(typeFd, 8)
	if err != nil {
		return 0, err
	}
	return int64(binary.LittleEndian.Uint64(body)), nil
}

// Rectangle reads a Rectangle pod.
func (r *Reader) Rectangle() (w, h uint32, err error) {
	body, err := r.fixed(typeRectangle, 8)
	if err != nil {
		return 0, 0, err
	}
	return binary.LittleEndian.Uint32(body), binary.LittleEndian.Uint32(body[4:]), nil
}

// Fraction reads a Fraction pod.
func (r *Reader) Fraction() (num, denom uint32, err error) {
	body, err := r.fixed(typeFraction, 8)
	if err != nil {
		return 0, 0, err
	}
	return binary.LittleEndian.Uint32(body), binary.LittleEndian.Uint32(body[4:]), nil
}

// String reads a String pod. The pod must end in a NUL byte.
func (r *Reader) String() (string, error) {
	typ, body, _, err := r.next()
	if err != nil {
		return "", err
	}
	if typ != typeString || len(body) == 0 || body[len(body)-1] != 0 {
		return "", fmt.Errorf("%w: not a terminated string", ErrBadPod)
	}
	return string(body[:len(body)-1]), nil
}

// Struct enters a nested Struct pod.
func (r *Reader) Struct() (*Reader, error) {
	typ, body, _, err := r.next()
	if err != nil {
		return nil, err
	}
	if typ != typeStruct {
		return nil, fmt.Errorf("%w: expected struct, got type %d", ErrBadPod, typ)
	}
	return &Reader{data: body}, nil
}

// OptionalStruct enters a nested Struct pod. present is false, and the Reader
// nil, when the next pod is None.
func (r *Reader) OptionalStruct() (s *Reader, present bool, err error) {
	if r.Done() {
		return nil, false, fmt.Errorf("%w: truncated", ErrBadPod)
	}
	if len(r.data)-r.off >= podHeader && binary.LittleEndian.Uint32(r.data[r.off+4:]) == typeNone {
		if _, _, _, err := r.next(); err != nil {
			return nil, false, err
		}
		return nil, false, nil
	}
	s, err = r.Struct()
	return s, err == nil, err
}

// Pod returns the next pod unparsed, header included.
func (r *Reader) Pod() ([]byte, error) {
	_, _, raw, err := r.next()
	return raw, err
}

// Pod is a parsed pod header and body.
type Pod struct {
	Type uint32
	Body []byte
}

// Fraction decodes a Fraction pod.
func (p Pod) Fraction() (num, denom uint32, err error) {
	if p.Type != typeFraction || len(p.Body) < 8 {
		return 0, 0, fmt.Errorf("%w: not a fraction", ErrBadPod)
	}
	return binary.LittleEndian.Uint32(p.Body), binary.LittleEndian.Uint32(p.Body[4:]), nil
}

// Rectangle decodes a Rectangle pod.
func (p Pod) Rectangle() (w, h uint32, err error) {
	if p.Type != typeRectangle || len(p.Body) < 8 {
		return 0, 0, fmt.Errorf("%w: not a rectangle", ErrBadPod)
	}
	return binary.LittleEndian.Uint32(p.Body), binary.LittleEndian.Uint32(p.Body[4:]), nil
}

// ID decodes an Id pod.
func (p Pod) ID() (uint32, error) {
	if p.Type != typeID || len(p.Body) < 4 {
		return 0, fmt.Errorf("%w: not an id", ErrBadPod)
	}
	return binary.LittleEndian.Uint32(p.Body), nil
}

// Int decodes an Int pod.
func (p Pod) Int() (int32, error) {
	if p.Type != typeInt || len(p.Body) < 4 {
		return 0, fmt.Errorf("%w: not an int", ErrBadPod)
	}
	return int32(binary.LittleEndian.Uint32(p.Body)), nil
}

// Choice decodes a Choice pod.
func (p Pod) Choice() (Choice, error) {
	if p.Type != typeChoice {
		return Choice{}, fmt.Errorf("%w: not a choice", ErrBadPod)
	}
	return parseChoiceBody(p.Body)
}

// Choice is a decoded Choice pod. The first value is the default.
type Choice struct {
	Kind      uint32
	Flags     uint32
	ChildType uint32
	Values    []Pod
}

// ParseChoice decodes a complete Choice pod, header included.
func ParseChoice(raw []byte) (Choice, error) {
	typ, body, _, err := splitPod(raw)
	if err != nil {
		return Choice{}, err
	}
	return Pod{Type: typ, Body: body}.Choice()
}

func parseChoiceBody(body []byte) (Choice, error) {
	if len(body) < 16 {
		return Choice{}, fmt.Errorf("%w: short choice", ErrBadPod)
	}
	c := Choice{
		Kind:  binary.LittleEndian.Uint32(body),
		Flags: binary.LittleEndian.Uint32(body[4:]),
	}
	childSize := int(binary.LittleEndian.Uint32(body[8:]))
	c.ChildType = binary.LittleEndian.Uint32(body[12:])
	if childSize <= 0 {
		return Choice{}, fmt.Errorf("%w: choice child of size %d", ErrBadPod, childSize)
	}
	vals := body[16:]
	for len(vals) >= childSize {
		c.Values = append(c.Values, Pod{Type: c.ChildType, Body: vals[:childSize]})
		vals = vals[childSize:]
	}
	return c, nil
}

// Prop is one property of an Object pod.
type Prop struct {
	Key   uint32
	Flags uint32
	Value Pod
}

// Object is a decoded Object pod.
type Object struct {
	Type  uint32
	ID    uint32
	Props []Prop
}

// Object reads an Object pod.
func (r *Reader) Object() (Object, error) {
	typ, body, _, err := r.next()
	if err != nil {
		return Object{}, err
	}
	if typ != typeObject || len(body) < 8 {
		return Object{}, fmt.Errorf("%w: not an object", ErrBadPod)
	}
	o := Object{
		Type: binary.LittleEndian.Uint32(body),
		ID:   binary.LittleEndian.Uint32(body[4:]),
	}
	rest := body[8:]
	for len(rest) > 0 {
		if len(rest) < 8 {
			return Object{}, fmt.Errorf("%w: truncated property", ErrBadPod)
		}
		p := Prop{Key: binary.LittleEndian.Uint32(rest), Flags: binary.LittleEndian.Uint32(rest[4:])}
		vt, vb, vraw, err := splitPod(rest[8:])
		if err != nil {
			return Object{}, err
		}
		p.Value = Pod{Type: vt, Body: vb}
		o.Props = append(o.Props, p)
		rest = rest[8+len(vraw):]
	}
	return o, nil
}
