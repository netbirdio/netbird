package bind

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/monotime"
)

const (
	saveFrequency = int64(5 * time.Second)
	// unknownWarnInterval bounds how often packets from an address without a
	// record are reported: they arrive at packet rate while a remote keeps
	// sending into a connection this side no longer has.
	unknownWarnInterval = int64(time.Minute)
)

type PeerRecord struct {
	Address      netip.AddrPort
	LastActivity atomic.Int64 // UnixNano timestamp
}

type ActivityRecorder struct {
	mu         sync.RWMutex
	peers      map[string]*PeerRecord         // publicKey to PeerRecord map
	addrToPeer map[netip.AddrPort]*PeerRecord // address to PeerRecord map

	// unknownSeen counts packets from addresses without a record since the
	// last report; lastUnknownWarn is when that report was logged.
	unknownSeen     atomic.Uint64
	lastUnknownWarn atomic.Int64
}

func NewActivityRecorder() *ActivityRecorder {
	return &ActivityRecorder{
		peers:      make(map[string]*PeerRecord),
		addrToPeer: make(map[netip.AddrPort]*PeerRecord),
	}
}

// GetLastActivities returns a snapshot of peer last activity
func (r *ActivityRecorder) GetLastActivities() map[string]monotime.Time {
	r.mu.RLock()
	defer r.mu.RUnlock()

	activities := make(map[string]monotime.Time, len(r.peers))
	for key, record := range r.peers {
		monoTime := record.LastActivity.Load()
		activities[key] = monotime.Time(monoTime)
	}
	return activities
}

// UpsertAddress adds or updates the address for a publicKey
func (r *ActivityRecorder) UpsertAddress(publicKey string, address netip.AddrPort) {
	r.mu.Lock()
	defer r.mu.Unlock()

	var record *PeerRecord
	record, exists := r.peers[publicKey]
	if exists {
		delete(r.addrToPeer, record.Address)
		record.Address = address
	} else {
		record = &PeerRecord{
			Address: address,
		}
		record.LastActivity.Store(int64(monotime.Now()))
		r.peers[publicKey] = record
	}

	r.addrToPeer[address] = record
}

func (r *ActivityRecorder) Remove(publicKey string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if record, exists := r.peers[publicKey]; exists {
		delete(r.addrToPeer, record.Address)
		delete(r.peers, publicKey)
	}
}

// record updates LastActivity for the given address using atomic store
func (r *ActivityRecorder) record(address netip.AddrPort) {
	r.mu.RLock()
	record, ok := r.addrToPeer[address]
	r.mu.RUnlock()
	if !ok {
		r.reportUnknown(address)
		return
	}

	now := int64(monotime.Now())
	last := record.LastActivity.Load()
	if now-last < saveFrequency {
		return
	}

	_ = record.LastActivity.CompareAndSwap(last, now)
}

// reportUnknown logs a packet from an address without a record at most once
// per unknownWarnInterval, with the number of such packets since the last
// report. The first one is logged right away.
func (r *ActivityRecorder) reportUnknown(address netip.AddrPort) {
	r.unknownSeen.Add(1)
	now := int64(monotime.Now())
	last := r.lastUnknownWarn.Load()
	if last != 0 && now-last < unknownWarnInterval {
		return
	}
	if !r.lastUnknownWarn.CompareAndSwap(last, now) {
		return
	}
	// Swap instead of subtracting seen: a later reporter may have reset the counter.
	seen := r.unknownSeen.Swap(0)
	log.Warnf("could not find record for address %s (%d packets from unknown addresses since the last report)", address, seen)
}
