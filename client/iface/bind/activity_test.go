package bind

import (
	"net/netip"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/monotime"
)

func TestActivityRecorder_GetLastActivities(t *testing.T) {
	peer := "peer1"
	ar := NewActivityRecorder()
	ar.UpsertAddress("peer1", netip.MustParseAddrPort("192.168.0.5:51820"))
	activities := ar.GetLastActivities()

	p, ok := activities[peer]
	if !ok {
		t.Fatalf("Expected activity for peer %s, but got none", peer)
	}

	if monotime.Since(p) > 5*time.Second {
		t.Fatalf("Expected activity for peer %s to be recent, but got %v", peer, p)
	}
}

// Packets from an address without a record arrive at packet rate when a
// remote keeps sending into a connection this side tore down. They must be
// reported once per interval, not once per packet.
func TestActivityRecorderReportsUnknownAddressesOncePerInterval(t *testing.T) {
	hook := logtest.NewGlobal()
	t.Cleanup(hook.Reset)

	r := NewActivityRecorder()
	addr := netip.MustParseAddrPort("127.1.0.1:51820")
	for range 1000 {
		r.record(addr)
	}

	var warns int
	for _, e := range hook.AllEntries() {
		if e.Level == log.WarnLevel {
			warns++
		}
	}
	assert.Equal(t, 1, warns, "1000 unknown packets within one interval must log one warning")

	// Once the interval passed, the next report carries the packets seen since.
	r.lastUnknownWarn.Store(r.lastUnknownWarn.Load() - unknownWarnInterval)
	hook.Reset()
	r.record(addr)
	require.Len(t, hook.AllEntries(), 1, "a packet after the interval must be reported")
	assert.Contains(t, hook.LastEntry().Message, "(1000 packets", "the report must count the packets suppressed since the last one")
}
