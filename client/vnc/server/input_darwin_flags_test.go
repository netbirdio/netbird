//go:build darwin && !ios

package server

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// A layout key replaces the viewer's Shift and right Option with its own, except
// in a shortcut, which Command, Control and left Option make.
func TestMacKeyFlags(t *testing.T) {
	m := &MacInputInjector{}
	m.modifiers.Store(kCGEventFlagMaskShift | kCGEventFlagMaskAlternate)
	assert.Zero(t, m.keyFlags(0), "right Option is AltGr, not a shortcut")

	m.trackOption(0xffe9, true)
	assert.Equal(t, kCGEventFlagMaskShift|kCGEventFlagMaskAlternate, m.keyFlags(0), "left Option keeps the viewer's modifiers")

	m.trackOption(0xffe9, false)
	m.modifiers.Store(kCGEventFlagMaskCommand | kCGEventFlagMaskShift)
	assert.Equal(t, kCGEventFlagMaskCommand|kCGEventFlagMaskShift, m.keyFlags(0), "Command keeps them too")
}
