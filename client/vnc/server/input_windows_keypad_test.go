//go:build windows

package server

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestKeysym2VKKeypad(t *testing.T) {
	// Keysyms a viewer sends for the numeric keypad, with Num Lock on (digits,
	// operators) and off (navigation). Each must reach a virtual key, and the
	// navigation keys must not be extended, or Windows reads them as the
	// dedicated cursor block.
	tests := []struct {
		name     string
		keysym   uint32
		vk       uint16
		extended bool
	}{
		{"KP_0", 0xffb0, 0x60, false},
		{"KP_4", 0xffb4, 0x64, false},
		{"KP_9", 0xffb9, 0x69, false},
		{"KP_Multiply", 0xffaa, 0x6a, false},
		{"KP_Add", 0xffab, 0x6b, false},
		{"KP_Subtract", 0xffad, 0x6d, false},
		{"KP_Decimal", 0xffae, 0x6e, false},
		{"KP_Divide", 0xffaf, 0x6f, true},
		{"KP_Enter", 0xff8d, 0x0d, true},
		{"Num_Lock", 0xff7f, 0x90, true},
		{"KP_Left", 0xff96, 0x25, false},
		{"KP_Home", 0xff95, 0x24, false},
		{"KP_Begin", 0xff9d, 0x0c, false},
		{"KP_Insert", 0xff9e, 0x2d, false},
		{"KP_Delete", 0xff9f, 0x2e, false},
		{"KP_Space", 0xff80, 0x20, false},
		{"KP_Tab", 0xff89, 0x09, false},
		{"KP_F1", 0xff91, 0x70, false},
		{"KP_F4", 0xff94, 0x73, false},
		{"KP_Equal", 0xffbd, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vk, _, extended := keysym2VK(tt.keysym)
			assert.Equal(t, tt.vk, vk, "virtual key")
			assert.Equal(t, tt.extended, extended, "extended flag")
		})
	}
}

func TestKeysym2VKCursorBlockStaysExtended(t *testing.T) {
	// The dedicated arrow keys must stay extended so Windows does not read
	// them as keypad navigation.
	vk, _, extended := keysym2VK(0xff51)
	assert.Equal(t, uint16(0x25), vk, "Left maps to VK_LEFT")
	assert.True(t, extended, "Left is an extended key")

	vk, _, extended = keysym2VK(0xffff)
	assert.Equal(t, uint16(0x2e), vk, "Delete maps to VK_DELETE")
	assert.True(t, extended, "Delete is an extended key")
}
