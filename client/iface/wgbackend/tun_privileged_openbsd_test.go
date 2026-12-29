//go:build privileged

package wgbackend

import (
	"fmt"
	"os"
	"testing"
)

// A node created for a tun open that then fails must be removed again, so a
// misconfiguration does not accumulate orphaned /dev entries. Creates a real
// device node and opens a real tun, so it stays behind the privileged tag.
func TestCreateTUNRemovesOrphanedNode(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to create device nodes")
	}

	// Pick a unit with no device node, so a cleanup regression in an earlier
	// run cannot turn this test into a permanent skip.
	var name, path string
	for unit := 255; unit >= 240; unit-- {
		candidate := fmt.Sprintf("tun%d", unit)
		if _, err := os.Stat("/dev/" + candidate); os.IsNotExist(err) {
			name, path = candidate, "/dev/"+candidate
			break
		}
	}
	if name == "" {
		t.Fatal("no free tun unit between 240 and 255, clean up leftover device nodes")
	}

	// An MTU beyond the device maximum makes the open fail after the node exists.
	if _, err := createTUN(name, 1<<20); err == nil {
		t.Fatal("expected tun create with oversized MTU to fail")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("expected %s to be removed after the failed create, stat: %v", path, err)
	}
}
