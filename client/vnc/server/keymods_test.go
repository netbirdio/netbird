package server

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPlanModifiersAddsShiftTheLayoutNeeds(t *testing.T) {
	before, after := planModifiers(vkModShift, 0)
	assert.Equal(t, []modKey{{vkLShift, true}}, before)
	assert.Equal(t, []modKey{{vkLShift, false}}, after)
}

// A US viewer sends '@' with its Shift held; a German host needs AltGr for it.
func TestPlanModifiersReplacesTheViewersShiftWithAltGr(t *testing.T) {
	before, after := planModifiers(vkModCtrl|vkModAlt, vkModShift)
	assert.Equal(t, []modKey{{vkLShift, false}, {vkRShift, false}, {vkLControl, true}, {vkLMenu, true}}, before)
	assert.Equal(t, []modKey{{vkLMenu, false}, {vkLControl, false}, {vkLShift, true}}, after,
		"AltGr is released in reverse and the viewer's Shift is put back")
}

func TestPlanModifiersLiftsAShiftTheCharacterDoesNotNeed(t *testing.T) {
	before, after := planModifiers(0, vkModShift)
	assert.Equal(t, []modKey{{vkLShift, false}, {vkRShift, false}}, before)
	assert.Equal(t, []modKey{{vkLShift, true}}, after)
}

func TestPlanModifiersLeavesShortcutsAlone(t *testing.T) {
	for _, held := range []byte{vkModCtrl, vkModAlt, vkModCtrl | vkModShift} {
		before, after := planModifiers(vkModShift, held)
		assert.Empty(t, before, "held %b", held)
		assert.Empty(t, after, "held %b", held)
	}
}

func TestPlanModifiersNothingToChange(t *testing.T) {
	before, after := planModifiers(0, 0)
	assert.Empty(t, before)
	assert.Empty(t, after)
	before, after = planModifiers(vkModShift, vkModShift)
	assert.Empty(t, before)
	assert.Empty(t, after)
}

// A character that changed modifiers is ended before another key goes down.
func TestEndModifiedPresses(t *testing.T) {
	chars := map[uint32]charPress{
		'@': {vk: 'Q', after: []modKey{{vkLMenu, false}}},
		'b': {vk: 'B', dead: true},
		'/': {vk: '7', after: []modKey{{vkLShift, false}}},
	}

	got := endModifiedPresses(chars, '/')

	assert.Equal(t, []charPress{{vk: 'Q', after: []modKey{{vkLMenu, false}}}}, got)
	assert.True(t, chars['@'].ended)
	assert.False(t, chars['b'].ended)
	assert.False(t, chars['/'].ended)
	assert.Empty(t, endModifiedPresses(chars, '/'), "a press is ended once")
}

func TestTrackKey(t *testing.T) {
	k := winKey{vk: 0x25, scan: 0x4b, flags: 1}
	held := trackKey(nil, k, true)
	assert.True(t, held[k])
	assert.Empty(t, trackKey(held, k, false))
}
