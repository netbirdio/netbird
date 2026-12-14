package restrict

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseAppSecMode(t *testing.T) {
	tests := []struct {
		raw  string
		want AppSecMode
	}{
		{"", AppSecOff},
		{"off", AppSecOff},
		{"enforce", AppSecEnforce},
		{"observe", AppSecObserve},
		// A mode this build does not know must not leave the service uninspected.
		{"block", AppSecEnforce},
		{"ENFORCE", AppSecEnforce},
		{"observe-only", AppSecEnforce},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			assert.Equal(t, tt.want, ParseAppSecMode(tt.raw))
		})
	}
}
