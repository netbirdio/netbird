package llm_response_parser

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"testing"

	"github.com/aws/smithy-go/eventstream"
	"github.com/stretchr/testify/require"
)

// bedrockFrame encodes a single AWS event-stream frame with the given
// :event-type header and JSON payload, mirroring what Bedrock sends.
func bedrockFrame(t *testing.T, eventType string, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := eventstream.NewEncoder()
	err := enc.Encode(&buf, eventstream.Message{
		Headers: eventstream.Headers{{Name: ":event-type", Value: eventstream.StringValue(eventType)}},
		Payload: payload,
	})
	require.NoError(t, err, "encode event-stream frame")
	return buf.Bytes()
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

func TestAccumulateBedrockStream_Invoke(t *testing.T) {
	// invoke-with-response-stream: each "chunk" frame wraps a base64-encoded
	// Anthropic stream event under {"bytes": ...}.
	events := [][]byte{
		mustJSON(t, map[string]any{"type": "message_start", "message": map[string]any{"usage": map[string]any{"input_tokens": 13}}}),
		mustJSON(t, map[string]any{"type": "content_block_delta", "delta": map[string]any{"type": "text_delta", "text": "po"}}),
		mustJSON(t, map[string]any{"type": "content_block_delta", "delta": map[string]any{"type": "text_delta", "text": "ng"}}),
		mustJSON(t, map[string]any{"type": "message_delta", "usage": map[string]any{"output_tokens": 5}}),
	}
	var body bytes.Buffer
	for _, ev := range events {
		wrap := mustJSON(t, map[string]any{"bytes": base64.StdEncoding.EncodeToString(ev)})
		body.Write(bedrockFrame(t, "chunk", wrap))
	}

	usage, completion := accumulateBedrockStream(body.Bytes())
	require.Equal(t, int64(13), usage.InputTokens, "input tokens from message_start")
	require.Equal(t, int64(5), usage.OutputTokens, "output tokens from message_delta")
	require.Equal(t, int64(18), usage.TotalTokens, "total is additive")
	require.Equal(t, "pong", completion, "text deltas concatenated")
}

func TestAccumulateBedrockStream_Converse(t *testing.T) {
	var body bytes.Buffer
	body.Write(bedrockFrame(t, "contentBlockDelta", mustJSON(t, map[string]any{"delta": map[string]any{"text": "po"}})))
	body.Write(bedrockFrame(t, "contentBlockDelta", mustJSON(t, map[string]any{"delta": map[string]any{"text": "ng"}})))
	body.Write(bedrockFrame(t, "metadata", mustJSON(t, map[string]any{"usage": map[string]any{"inputTokens": 11, "outputTokens": 3, "totalTokens": 14}})))

	usage, completion := accumulateBedrockStream(body.Bytes())
	require.Equal(t, int64(11), usage.InputTokens, "input tokens from metadata frame")
	require.Equal(t, int64(3), usage.OutputTokens, "output tokens from metadata frame")
	require.Equal(t, int64(14), usage.TotalTokens, "total from metadata frame")
	require.Equal(t, "pong", completion, "converse text deltas concatenated")
}

// The converse-stream metadata frame's camelCase cache fields must reach the billed cache buckets.
func TestAccumulateBedrockStream_ConverseCacheBuckets(t *testing.T) {
	var body bytes.Buffer
	body.Write(bedrockFrame(t, "contentBlockDelta", mustJSON(t, map[string]any{"delta": map[string]any{"text": "pong"}})))
	body.Write(bedrockFrame(t, "metadata", mustJSON(t, map[string]any{"usage": map[string]any{
		"inputTokens": 11, "outputTokens": 3, "totalTokens": 30,
		"cacheReadInputTokens": 7, "cacheWriteInputTokens": 9,
	}})))

	usage, completion := accumulateBedrockStream(body.Bytes())
	require.Equal(t, int64(11), usage.InputTokens, "input tokens from metadata frame")
	require.Equal(t, int64(3), usage.OutputTokens, "output tokens from metadata frame")
	require.Equal(t, int64(7), usage.CachedInputTokens, "cache-read tokens from metadata frame")
	require.Equal(t, int64(9), usage.CacheCreationTokens, "cache-write tokens from metadata frame")
	require.Equal(t, int64(30), usage.TotalTokens, "provider-reported total wins")
	require.Equal(t, "pong", completion)
}

func TestAccumulateBedrockStream_Truncated(t *testing.T) {
	// A body cut mid-frame must not panic; partial usage is returned.
	full := bedrockFrame(t, "metadata", mustJSON(t, map[string]any{"usage": map[string]any{"inputTokens": 11, "outputTokens": 3}}))
	usage, _ := accumulateBedrockStream(full[:len(full)-4])
	require.Zero(t, usage.OutputTokens, "truncated trailing frame is dropped, not panicked on")
}

// A frame whose prelude checksum is valid but whose lengths contradict each
// other ends the stream: usage read before it is kept, frames after it are not.
func TestAccumulateBedrockStream_InconsistentLengths(t *testing.T) {
	tests := map[string]struct {
		totalLen   uint32
		headersLen uint32
	}{
		"headers longer than the message":    {totalLen: 32, headersLen: 64},
		"message shorter than its own frame": {totalLen: 12, headersLen: 0},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			malformed := binary.BigEndian.AppendUint32(nil, tc.totalLen)
			malformed = binary.BigEndian.AppendUint32(malformed, tc.headersLen)
			malformed = binary.BigEndian.AppendUint32(malformed, crc32.ChecksumIEEE(malformed))

			var body bytes.Buffer
			body.Write(bedrockFrame(t, "contentBlockDelta", mustJSON(t, map[string]any{"delta": map[string]any{"text": "pong"}})))
			body.Write(bedrockFrame(t, "metadata", mustJSON(t, map[string]any{"usage": map[string]any{"inputTokens": 11, "outputTokens": 3, "totalTokens": 14}})))
			body.Write(malformed)
			body.Write(bedrockFrame(t, "metadata", mustJSON(t, map[string]any{"usage": map[string]any{"inputTokens": 99, "outputTokens": 99, "totalTokens": 198}})))

			usage, completion := accumulateBedrockStream(body.Bytes())
			require.Equal(t, int64(11), usage.InputTokens, "input tokens read before the malformed frame")
			require.Equal(t, int64(3), usage.OutputTokens, "output tokens read before the malformed frame")
			require.Equal(t, int64(14), usage.TotalTokens, "total read before the malformed frame")
			require.Equal(t, "pong", completion, "completion read before the malformed frame")
		})
	}
}
