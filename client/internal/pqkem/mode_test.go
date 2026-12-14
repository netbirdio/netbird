package pqkem

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestEffectiveMode_FloorOnlyRaises(t *testing.T) {
	modes := []Mode{ModeOff, ModePermissive, ModeStrict}
	for _, local := range modes {
		for _, floor := range modes {
			got := EffectiveMode(local, floor)
			assert.GreaterOrEqual(t, got, local, "local %s floor %s: the floor must never lower the local mode", local, floor)
			assert.GreaterOrEqual(t, got, floor, "local %s floor %s: the result must meet the floor", local, floor)
			assert.Contains(t, []Mode{local, floor}, got, "local %s floor %s: the result is one of the two", local, floor)
		}
	}
}

func TestModeOf(t *testing.T) {
	assert.Equal(t, ModeOff, ModeOf(false, false), "disabled")
	assert.Equal(t, ModeOff, ModeOf(false, true), "strict without enabled is off")
	assert.Equal(t, ModePermissive, ModeOf(true, false), "enabled")
	assert.Equal(t, ModeStrict, ModeOf(true, true), "enabled strict")
}
