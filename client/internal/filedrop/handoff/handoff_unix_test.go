//go:build linux || darwin || freebsd

package handoff

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestReceiveRefusesRelativeSocket(t *testing.T) {
	_, _, err := Receive(selfIdentity(t), "relative/socket")
	assert.Error(t, err)
}
