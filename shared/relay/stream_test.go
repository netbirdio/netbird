package relay

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStreamMsg_RoundTrip(t *testing.T) {
	const limit = 16
	msgs := [][]byte{
		{0x01},
		[]byte("hello"),
		bytes.Repeat([]byte{0xAB}, limit),
	}

	for _, msg := range msgs {
		out, err := MarshalStreamMsg(msg, limit)
		require.NoError(t, err)
		require.Len(t, out, StreamMsgHeaderSize+len(msg), "the header must be the only thing added")

		length, err := UnmarshalStreamMsgHeader(out[:StreamMsgHeaderSize], limit)
		require.NoError(t, err)
		assert.Equal(t, len(msg), length, "the header must carry the message length")
		assert.Equal(t, msg, out[StreamMsgHeaderSize:], "the message must follow the header unchanged")
	}
}

func TestMarshalStreamMsg_RejectsInvalidLength(t *testing.T) {
	cases := []struct {
		name  string
		msg   []byte
		limit int
	}{
		{"empty message", nil, 16},
		{"above the limit", make([]byte, 17), 16},
		{"above what the length prefix holds", make([]byte, 1<<16), 1 << 20},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := MarshalStreamMsg(tc.msg, tc.limit)
			assert.ErrorIs(t, err, ErrInvalidStreamMsgLength)
			assert.Nil(t, out, "nothing may be returned for a rejected message")
		})
	}
}

func TestUnmarshalStreamMsgHeader_RejectsInvalidHeader(t *testing.T) {
	cases := []struct {
		name   string
		header []byte
	}{
		{"zero length", []byte{0, 0}},
		{"length above the limit", []byte{0, 17}},
		{"header shorter than two bytes", []byte{4}},
		{"no header", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			length, err := UnmarshalStreamMsgHeader(tc.header, 16)
			assert.ErrorIs(t, err, ErrInvalidStreamMsgLength)
			assert.Zero(t, length, "no length may be returned with an error")
		})
	}
}
