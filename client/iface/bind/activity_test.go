package bind

import (
	"net/netip"
	"testing"
	"time"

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

func TestActivityRecorder_RecordByKey(t *testing.T) {
	const peer = "peer1"
	ar := NewActivityRecorder()
	ar.UpsertAddress(peer, netip.MustParseAddrPort("192.168.0.5:51820"))

	initial := ar.GetLastActivities()[peer]

	// Within saveFrequency, RecordByKey must be throttled.
	ar.RecordByKey(peer)
	if got := ar.GetLastActivities()[peer]; got != initial {
		t.Fatalf("RecordByKey() within saveFrequency updated timestamp: got %v, want %v", got, initial)
	}

	// Backdate past saveFrequency so the next RecordByKey updates LastActivity.
	stale := int64(monotime.Now()) - saveFrequency - int64(time.Second)
	ar.peers[peer].LastActivity.Store(stale)

	ar.RecordByKey(peer)
	updated := ar.GetLastActivities()[peer]
	if int64(updated) <= stale {
		t.Fatalf("RecordByKey() past saveFrequency did not advance timestamp: got %v, stale %v", updated, monotime.Time(stale))
	}
	if monotime.Since(updated) > time.Second {
		t.Fatalf("RecordByKey() updated timestamp not recent: %v", updated)
	}

	// Immediate follow-up call must be throttled again.
	ar.RecordByKey(peer)
	if got := ar.GetLastActivities()[peer]; got != updated {
		t.Fatalf("second RecordByKey() within saveFrequency updated timestamp: got %v, want %v", got, updated)
	}

	// Unknown peer key is a no-op and must not create a record.
	ar.RecordByKey("unknown-peer")
	if _, ok := ar.GetLastActivities()["unknown-peer"]; ok {
		t.Fatalf("RecordByKey() unexpectedly created activity entry for unknown peer")
	}
}
