//go:build linux && !android

package portal

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func startResponse(streams any) map[string]dbus.Variant {
	return map[string]dbus.Variant{
		"devices":           dbus.MakeVariant(uint32(3)),
		"clipboard_enabled": dbus.MakeVariant(true),
		"restore_token":     dbus.MakeVariant("tok-1"),
		"streams":           dbus.MakeVariant(streams),
	}
}

func TestParseStartResults(t *testing.T) {
	props := map[string]dbus.Variant{"size": dbus.MakeVariant([]any{int32(1280), int32(800)})}
	got, err := parseStartResults(startResponse([][]any{{uint32(57), props}}))
	require.NoError(t, err)
	assert.Equal(t, uint32(3), got.devices)
	assert.True(t, got.clipboardEnabled)
	assert.Equal(t, "tok-1", got.restoreToken)
	assert.Equal(t, Stream{NodeID: 57, Width: 1280, Height: 800}, got.streams[0])
}

func TestParseStartResultsWithoutSize(t *testing.T) {
	got, err := parseStartResults(startResponse([][]any{{uint32(9), map[string]dbus.Variant{}}}))
	require.NoError(t, err)
	assert.Equal(t, Stream{NodeID: 9}, got.streams[0])
}

func TestParseStartResultsRejectsMalformed(t *testing.T) {
	tests := map[string]map[string]dbus.Variant{
		"no streams":        {"devices": dbus.MakeVariant(uint32(3))},
		"empty streams":     startResponse([][]any{}),
		"wrong stream type": startResponse("nope"),
		"short stream":      startResponse([][]any{{uint32(1)}}),
		"node id not uint":  startResponse([][]any{{"x", map[string]dbus.Variant{}}}),
		"bad second stream": startResponse([][]any{{uint32(1), map[string]dbus.Variant{}}, {uint32(2)}}),
		"devices not uint":  {"devices": dbus.MakeVariant("3"), "streams": dbus.MakeVariant([][]any{{uint32(1), map[string]dbus.Variant{}}})},
	}
	for name, res := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := parseStartResults(res)
			assert.Error(t, err)
		})
	}
}

func TestTokenRoundTripAndMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "netbird", "token")
	assert.Equal(t, "", loadToken(path), "no file means no token")

	require.NoError(t, saveToken(path, "abc-123"))
	assert.Equal(t, "abc-123", loadToken(path))

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "a restore token starts capture without a dialog, so it stays private")

	require.NoError(t, saveToken(path, "def-456"))
	assert.Equal(t, "def-456", loadToken(path), "a new token replaces the old one")
}

func TestLoadTokenIgnoresUnusableFiles(t *testing.T) {
	dir := t.TempDir()
	long := filepath.Join(dir, "long")
	require.NoError(t, os.WriteFile(long, []byte(strings.Repeat("a", maxTokenLen+1)), 0o600))
	assert.Equal(t, "", loadToken(long))

	multi := filepath.Join(dir, "multi")
	require.NoError(t, os.WriteFile(multi, []byte("one\ntwo\n"), 0o600))
	assert.Equal(t, "", loadToken(multi))

	assert.Error(t, saveToken(filepath.Join(dir, "t"), strings.Repeat("a", maxTokenLen+1)))
	assert.NoError(t, saveToken("", "x"), "no path means nothing to persist")
}

func TestTokenOfMaximumLengthRoundTrips(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	tok := strings.Repeat("a", maxTokenLen)
	require.NoError(t, saveToken(path, tok))
	assert.Equal(t, tok, loadToken(path), "a token saveToken accepts must load back")
}

// Tokens are single use: a start that returned none leaves no usable token, so
// the one it consumed must not stay on disk.
func TestSaveEmptyTokenRemovesTheOldOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	require.NoError(t, saveToken(path, "abc"))
	require.NoError(t, saveToken(path, ""))
	_, err := os.Stat(path)
	assert.True(t, os.IsNotExist(err), "the consumed token is removed")
	require.NoError(t, saveToken(path, ""), "removing a missing token is not an error")
}

func TestPickTextMime(t *testing.T) {
	assert.Equal(t, textMime, pickTextMime([]string{"image/png", "text/plain", textMime}))
	assert.Equal(t, "text/plain", pickTextMime([]string{"text/plain", "text/html"}))
	assert.Equal(t, "", pickTextMime([]string{"image/png"}))
	assert.Equal(t, "", pickTextMime(nil))
}

func TestNotifyRefusesUngrantedDevices(t *testing.T) {
	s := &Session{devices: DevicePointer, closed: make(chan struct{})}
	assert.ErrorIs(t, s.KeyCode(30, true), ErrDeviceNotGranted, "keyboard was not granted")
	assert.ErrorIs(t, (&Session{closed: make(chan struct{})}).PointerButton(272, true), ErrDeviceNotGranted)
}

func TestTokensAreUnique(t *testing.T) {
	assert.NotEqual(t, token("req"), token("req"))
}

// TestParseStartResultsFromWire decodes a Start response the way godbus
// delivers it off the bus, where the (ii) size struct arrives as []any.
func TestParseStartResultsFromWire(t *testing.T) {
	type pair struct{ A, B int32 }
	type stream struct {
		Node  uint32
		Props map[string]dbus.Variant
	}
	res := map[string]dbus.Variant{
		"streams": dbus.MakeVariant([]stream{
			{Node: 57, Props: map[string]dbus.Variant{
				"size": dbus.MakeVariant(pair{A: 1280, B: 800}),
			}},
			{Node: 58, Props: map[string]dbus.Variant{
				"size":     dbus.MakeVariant(pair{A: 1920, B: 1080}),
				"position": dbus.MakeVariant(pair{A: 1280, B: -100}),
			}},
		}),
	}
	msg := &dbus.Message{
		Type: dbus.TypeSignal,
		Headers: map[dbus.HeaderField]dbus.Variant{
			dbus.FieldPath:      dbus.MakeVariant(dbus.ObjectPath("/r")),
			dbus.FieldInterface: dbus.MakeVariant("org.freedesktop.portal.Request"),
			dbus.FieldMember:    dbus.MakeVariant("Response"),
			dbus.FieldSignature: dbus.MakeVariant(dbus.SignatureOf(uint32(0), res)),
		},
		Body: []any{uint32(0), res},
	}
	var buf bytes.Buffer
	require.NoError(t, msg.EncodeTo(&buf, binary.LittleEndian))
	decoded, err := dbus.DecodeMessage(&buf)
	require.NoError(t, err)
	got, ok := decoded.Body[1].(map[string]dbus.Variant)
	require.True(t, ok, "results decode as a{sv}")

	r, err := parseStartResults(got)
	require.NoError(t, err)
	want := []Stream{
		{NodeID: 57, Width: 1280, Height: 800},
		{NodeID: 58, X: 1280, Y: -100, Width: 1920, Height: 1080},
	}
	assert.Equal(t, want, r.streams, "every stream with size and position read from the wire form")
}
