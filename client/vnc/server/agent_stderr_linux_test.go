//go:build linux && !android

package server

import (
	"os/exec"
	"testing"
	"time"

	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The agent's last stderr lines, typically why it exited, must be logged
// by the time the exit is reported.
func TestStartReloggedDrainsStderrBeforeExit(t *testing.T) {
	hook := logtest.NewGlobal()
	t.Cleanup(hook.Reset)

	cmd := exec.Command("/bin/sh", "-c", "i=0; while [ $i -lt 200 ]; do echo line-$i >&2; i=$((i+1)); done; echo last-line >&2")
	exited, err := startRelogged(cmd)
	require.NoError(t, err)

	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Fatal("process exit not reported")
	}
	var last string
	var lines int
	for _, e := range hook.AllEntries() {
		if e.Data["component"] == "vnc-agent" {
			last = e.Message
			lines++
		}
	}
	assert.Equal(t, 201, lines, "every stderr line is logged")
	assert.Equal(t, "last-line", last, "the final stderr line is logged before exit is reported")
}
