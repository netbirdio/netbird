package server

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestAltGrFilterWindowsAltGr(t *testing.T) {
	var f altGrFilter
	now := time.Now()

	assert.Equal(t, []keyEvent{{keysymControlL, true}}, f.filter(now, keysymControlL, true))
	// The Alt_R of a Windows AltGr follows within a few milliseconds.
	assert.Equal(t, []keyEvent{{keysymControlL, false}, {keysymAltGr, true}},
		f.filter(now.Add(time.Millisecond), keysymAltR, true))
	// The character goes through untouched and key repeat stays AltGr.
	assert.Equal(t, []keyEvent{{'q', true}}, f.filter(now.Add(10*time.Millisecond), 'q', true))
	assert.Equal(t, []keyEvent{{keysymAltGr, true}}, f.filter(now.Add(500*time.Millisecond), keysymAltR, true))
	// The Control_L release is swallowed, the Alt_R release ends AltGr.
	assert.Empty(t, f.filter(now.Add(time.Second), keysymControlL, false))
	assert.Equal(t, []keyEvent{{keysymAltGr, false}}, f.filter(now.Add(time.Second), keysymAltR, false))
	// Control works as before afterwards.
	assert.Equal(t, []keyEvent{{keysymControlL, true}}, f.filter(now.Add(2*time.Second), keysymControlL, true))
	assert.Equal(t, []keyEvent{{keysymControlL, false}}, f.filter(now.Add(2*time.Second), keysymControlL, false))
}

func TestAltGrFilterReleaseOrder(t *testing.T) {
	var f altGrFilter
	now := time.Now()
	f.filter(now, keysymControlL, true)
	f.filter(now, keysymAltR, true)
	// Alt_R can be released before Control_L.
	assert.Equal(t, []keyEvent{{keysymAltGr, false}}, f.filter(now.Add(time.Second), keysymAltR, false))
	assert.Empty(t, f.filter(now.Add(time.Second), keysymControlL, false))
}

func TestAltGrFilterKeepsDeliberateShortcut(t *testing.T) {
	var f altGrFilter
	now := time.Now()
	f.filter(now, keysymControlL, true)
	// Pressed well apart, the pair is a shortcut and goes through unchanged.
	assert.Equal(t, []keyEvent{{keysymAltR, true}}, f.filter(now.Add(300*time.Millisecond), keysymAltR, true))
	assert.Equal(t, []keyEvent{{keysymAltR, false}}, f.filter(now.Add(400*time.Millisecond), keysymAltR, false))
	assert.Equal(t, []keyEvent{{keysymControlL, false}}, f.filter(now.Add(500*time.Millisecond), keysymControlL, false))
}

func TestAltGrFilterAltRAloneIsUnchanged(t *testing.T) {
	var f altGrFilter
	now := time.Now()
	assert.Equal(t, []keyEvent{{keysymAltR, true}}, f.filter(now, keysymAltR, true))
	assert.Equal(t, []keyEvent{{keysymAltR, false}}, f.filter(now, keysymAltR, false))
}

// A Control_L repeat while it stands in for AltGr must not press Control on
// the host again, since its release is swallowed.
func TestAltGrFilterIgnoresControlRepeatWhileFolded(t *testing.T) {
	var f altGrFilter
	now := time.Now()
	f.filter(now, keysymControlL, true)
	f.filter(now, keysymAltR, true)

	assert.Empty(t, f.filter(now.Add(500*time.Millisecond), keysymControlL, true), "repeat of the folded Control_L")
	assert.Empty(t, f.filter(now.Add(time.Second), keysymControlL, false))
	assert.Equal(t, []keyEvent{{keysymAltGr, false}}, f.filter(now.Add(time.Second), keysymAltR, false))
}

// With Control_L still held, a second AltGr tap is AltGr again.
func TestAltGrFilterSecondTapUnderHeldControl(t *testing.T) {
	var f altGrFilter
	now := time.Now()
	f.filter(now, keysymControlL, true)
	f.filter(now, keysymAltR, true)
	assert.Equal(t, []keyEvent{{keysymAltGr, false}}, f.filter(now.Add(time.Second), keysymAltR, false))

	assert.Equal(t, []keyEvent{{keysymAltGr, true}}, f.filter(now.Add(2*time.Second), keysymAltR, true),
		"the second press is AltGr, not a raw Alt_R")
	assert.Equal(t, []keyEvent{{keysymAltGr, false}}, f.filter(now.Add(3*time.Second), keysymAltR, false))
	assert.Empty(t, f.filter(now.Add(4*time.Second), keysymControlL, false))
}
