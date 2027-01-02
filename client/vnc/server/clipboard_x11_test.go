//go:build (linux && !android) || freebsd

package server

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testClipAtoms uses arbitrary ids above the predefined atoms, as a server
// would hand out from InternAtom.
var testClipAtoms = clipAtoms{
	clipboard:  300,
	targets:    301,
	utf8String: 302,
	text:       303,
	incr:       304,
	property:   305,
}

func TestReplyForTarget(t *testing.T) {
	const text = "grüße €"

	t.Run("targets lists what is served", func(t *testing.T) {
		r, ok := replyForTarget(testClipAtoms.targets, testClipAtoms, text)
		require.True(t, ok, "TARGETS must be served")
		assert.Equal(t, xproto.Atom(xproto.AtomAtom), r.typ, "TARGETS reply type")
		assert.Equal(t, byte(32), r.format, "TARGETS reply format")
		require.Len(t, r.data, 16, "four atoms of four bytes")

		// xgb speaks little-endian to the server, so format-32 data is
		// encoded that way.
		var got []xproto.Atom
		for i := 0; i < len(r.data); i += 4 {
			got = append(got, xproto.Atom(binary.LittleEndian.Uint32(r.data[i:])))
		}
		assert.ElementsMatch(t, []xproto.Atom{
			testClipAtoms.targets, testClipAtoms.utf8String, xproto.AtomString, testClipAtoms.text,
		}, got, "advertised targets")
	})

	t.Run("utf8 string is the text as is", func(t *testing.T) {
		r, ok := replyForTarget(testClipAtoms.utf8String, testClipAtoms, text)
		require.True(t, ok)
		assert.Equal(t, testClipAtoms.utf8String, r.typ, "reply type")
		assert.Equal(t, byte(8), r.format, "reply format")
		assert.Equal(t, []byte(text), r.data, "reply data")
	})

	t.Run("text is answered as utf8 string", func(t *testing.T) {
		r, ok := replyForTarget(testClipAtoms.text, testClipAtoms, text)
		require.True(t, ok)
		assert.Equal(t, testClipAtoms.utf8String, r.typ, "TEXT reply names its encoding")
		assert.Equal(t, []byte(text), r.data, "reply data")
	})

	t.Run("string is latin-1", func(t *testing.T) {
		r, ok := replyForTarget(xproto.AtomString, testClipAtoms, text)
		require.True(t, ok)
		assert.Equal(t, xproto.Atom(xproto.AtomString), r.typ, "reply type")
		// ü and ß fit in Latin-1, the euro sign does not.
		assert.Equal(t, []byte("gr\xfc\xdfe ?"), r.data, "reply data")
	})

	t.Run("other targets are refused", func(t *testing.T) {
		for _, target := range []xproto.Atom{xproto.AtomNone, xproto.AtomPixmap, testClipAtoms.incr, 999} {
			_, ok := replyForTarget(target, testClipAtoms, text)
			assert.False(t, ok, "target %d must be refused", target)
		}
	})

	t.Run("none is refused even when an atom is unset", func(t *testing.T) {
		_, ok := replyForTarget(xproto.AtomNone, clipAtoms{}, text)
		assert.False(t, ok, "None must never match an unset atom")
	})
}

func TestDecodeSelection(t *testing.T) {
	text, ok := decodeSelection(testClipAtoms.utf8String, []byte("grüße"), testClipAtoms)
	assert.True(t, ok)
	assert.Equal(t, "grüße", text, "UTF8_STRING decodes as is")

	text, ok = decodeSelection(xproto.AtomString, []byte("gr\xfc\xdfe"), testClipAtoms)
	assert.True(t, ok)
	assert.Equal(t, "grüße", text, "STRING decodes from Latin-1")

	_, ok = decodeSelection(xproto.AtomPixmap, []byte{1, 2, 3}, testClipAtoms)
	assert.False(t, ok, "non-text types are rejected")
}

func TestIncrSendChunks(t *testing.T) {
	data := []byte("0123456789")
	s := &incrSend{data: data, chunk: 4}

	var got [][]byte
	for range 10 {
		chunk, done := s.next()
		if done {
			assert.Empty(t, chunk, "the terminating chunk is zero length")
			break
		}
		got = append(got, chunk)
	}
	assert.Equal(t, [][]byte{[]byte("0123"), []byte("4567"), []byte("89")}, got, "chunks")

	chunk, done := s.next()
	assert.True(t, done, "an exhausted transfer stays done")
	assert.Empty(t, chunk)
}

func TestIncrSendExactMultiple(t *testing.T) {
	s := &incrSend{data: []byte("abcdefgh"), chunk: 4}
	var joined []byte
	writes := 0
	for {
		chunk, done := s.next()
		writes++
		if done {
			break
		}
		joined = append(joined, chunk...)
	}
	assert.Equal(t, "abcdefgh", string(joined), "reassembled data")
	assert.Equal(t, 3, writes, "two data chunks and the zero-length end")
}

func TestPropertyChunkSize(t *testing.T) {
	// The core protocol minimum request length is 4096 units.
	assert.Equal(t, 4096*4-changePropertyHeaderBytes, propertyChunkSize(4096), "minimum server")
	assert.Equal(t, maxPropertyChunk, propertyChunkSize(65535), "capped")
	assert.Equal(t, 1, propertyChunkSize(0), "never zero")
}

func TestAppendCapped(t *testing.T) {
	var buf []byte
	buf = appendCapped(buf, []byte("hello"), 8)
	buf = appendCapped(buf, []byte("world"), 8)
	assert.Equal(t, "hellowor", string(buf), "truncated at the limit")
	buf = appendCapped(buf, []byte("more"), 8)
	assert.Equal(t, "hellowor", string(buf), "nothing appended past the limit")
}

// TestIncrRoundTrip feeds an outgoing transfer's chunks through the reader's
// accumulation, the way a requester of ours would see them.
func TestIncrRoundTrip(t *testing.T) {
	text := bytes.Repeat([]byte("netbird clipboard "), 1000)
	r, ok := replyForTarget(testClipAtoms.utf8String, testClipAtoms, string(text))
	require.True(t, ok)

	chunk := propertyChunkSize(4096)
	require.Greater(t, len(r.data), chunk, "the test text must need INCR")
	s := &incrSend{typ: r.typ, data: r.data, chunk: chunk}

	var buf []byte
	for {
		c, done := s.next()
		if done {
			break
		}
		assert.LessOrEqual(t, len(c), chunk, "no chunk exceeds one request")
		buf = appendCapped(buf, c, clipboardMaxBytes)
	}
	got, ok := decodeSelection(s.typ, buf, testClipAtoms)
	require.True(t, ok)
	assert.Equal(t, string(text), got, "round-tripped text")
}

func TestClipboardWithoutServer(t *testing.T) {
	dials := 0
	c := newX11Clipboard(func() (*xgb.Conn, error) {
		dials++
		return nil, assert.AnError
	})
	assert.Equal(t, "", c.Get(), "no server means no text")
	c.Set("ignored")
	assert.Equal(t, 1, dials, "redial is paced")

	c.mu.Lock()
	c.lastDial = time.Time{}
	c.mu.Unlock()
	assert.Equal(t, "", c.Get())
	assert.Equal(t, 2, dials, "dials again once the pacing interval has passed")

	c.Close()
	c.Close()
	c.mu.Lock()
	c.lastDial = time.Time{}
	c.mu.Unlock()
	assert.Equal(t, "", c.Get())
	assert.Equal(t, 2, dials, "a closed clipboard never dials")
}
