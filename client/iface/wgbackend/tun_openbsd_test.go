package wgbackend

import "testing"

// Names outside tun[0-9]+ must be rejected before anything reaches
// MAKEDEV(8), which runs its argument through shell expansion.
func TestEnsureDeviceNodeRejectsInvalidNames(t *testing.T) {
	for _, name := range []string{"", "tun", "wt0", "tun1; touch /tmp/pwned", "../tun0", "tun0 extra", "TUN1", "tun$(id)", "tun256", "tun999", "tun007", "tun01"} {
		if err := ensureDeviceNode(name); err == nil {
			t.Errorf("expected invalid name %q to be rejected", name)
		}
	}
}
