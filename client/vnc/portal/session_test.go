//go:build linux && !android

package portal

import (
	"testing"

	"github.com/stretchr/testify/assert"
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
