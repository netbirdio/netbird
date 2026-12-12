//go:build linux && !android

package portal

import (
	"testing"

	"github.com/godbus/dbus/v5"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChooseCursorMode(t *testing.T) {
	tests := []struct {
		name  string
		avail uint32
		want  uint32
	}{
		{"all modes", 1 | 2 | 4, cursorMetadata},
		{"embedded and hidden", 1 | 2, cursorEmbedded},
		{"metadata only", 4, cursorMetadata},
		{"hidden only", 1, cursorHidden},
		{"none reported", 0, cursorHidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, chooseCursorMode(tt.avail))
		})
	}
}

// A Request.Response with a short or mistyped body comes back as an error,
// never a panic: the signal comes over the session bus.
func TestParseResponseRejectsMalformedBodies(t *testing.T) {
	_, err := parseResponse("M", nil)
	assert.Error(t, err, "an empty body must be rejected")
	_, err = parseResponse("M", []any{uint32(0)})
	assert.Error(t, err, "a body without results must be rejected")
	_, err = parseResponse("M", []any{"x", map[string]dbus.Variant{}})
	assert.Error(t, err, "a non-numeric code must be rejected")
	_, err = parseResponse("M", []any{uint32(1), map[string]dbus.Variant{}})
	assert.Error(t, err, "a denied request must be an error")

	res, err := parseResponse("M", []any{uint32(0), map[string]dbus.Variant{"k": dbus.MakeVariant(1)}})
	require.NoError(t, err)
	assert.Contains(t, res, "k", "results must be returned")
}
