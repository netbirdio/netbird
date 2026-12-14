// Package signalguard decides whether a Signal message from a remote peer may be
// processed, enforcing the Signal message version Management reports for that peer.
package signalguard

import (
	"sync"

	log "github.com/sirupsen/logrus"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	sProto "github.com/netbirdio/netbird/shared/signal/proto"
)

// dropReason names why a message was dropped, so each reason warns once per peer.
type dropReason string

const (
	reasonNoSenderKey dropReason = "no_sender_key"
	reasonNoBootSeq   dropReason = "no_boot_seq"
	reasonStaleBoot   dropReason = "stale_boot"
)

// replayWindow is how many sequence numbers below the highest one are still
// accepted once, so retried and reordered sends are not mistaken for replays.
const replayWindow = 64

type warnKey struct {
	peer   string
	reason dropReason
}

// replayState is the newest (boot, seq) accepted from a peer and, per RFC 4303
// section 3.4.3, a bitmap of the sequence numbers seen below it: bit i stands for
// highest-i.
type replayState struct {
	boot    uint64
	highest uint64
	seen    uint64
}

// Guard holds the Signal message version of every remote peer. The zero value is
// ready to use and treats every peer as legacy.
type Guard struct {
	mu       sync.Mutex
	versions map[string]sProto.MessageVersion
	replay   map[string]*replayState
	warned   map[warnKey]struct{}
}

// SetPeerVersions replaces the known versions with the ones Management reports for
// remotePeers. Only the ML-KEM exchange rides Signal with key material worth
// protecting, so a peer is checked only when both sides run ML-KEM; any other peer,
// and one missing from the list, is treated as legacy and its replay state forgotten.
func (g *Guard) SetPeerVersions(remotePeers []*mgmProto.RemotePeerConfig, localRunsMLKEM bool) {
	versions := make(map[string]sProto.MessageVersion, len(remotePeers))
	for _, p := range remotePeers {
		if !localRunsMLKEM || p.GetPqMlkemMode() == mgmProto.PQMLKEMMode_PQMLKEMModeUnspecified {
			continue
		}
		if v := sProto.MessageVersion(p.GetSignalMessageVersion()); v > sProto.MessageVersionLegacy {
			versions[p.GetWgPubKey()] = v
		}
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	g.versions = versions
	for peer := range g.replay {
		if _, ok := versions[peer]; !ok {
			delete(g.replay, peer)
		}
	}
	for key := range g.warned {
		if _, ok := versions[key.peer]; !ok {
			delete(g.warned, key)
		}
	}
}

// Accept reports whether msg may be processed. A peer at MessageVersion1 or above
// always sends its senderKey and (boot, seq), so a body without them is a recorded
// legacy message being reflected or replayed, and a pair already seen or older than
// the window is a replay. The signal client already drops a senderKey that is not
// the sender's.
func (g *Guard) Accept(msg *sProto.Message) bool {
	g.mu.Lock()
	defer g.mu.Unlock()

	peer, body := msg.GetKey(), msg.GetBody()
	version := g.versions[peer]
	if version < sProto.MessageVersion1 {
		return true
	}
	if len(body.GetSenderKey()) == 0 {
		g.warnOnce(warnKey{peer, reasonNoSenderKey}, "dropping Signal messages without sender key from peer %s, which Management reports at Signal message version %d", peer, version)
		return false
	}
	if body.GetBoot() == 0 || body.GetSeq() == 0 {
		g.warnOnce(warnKey{peer, reasonNoBootSeq}, "dropping Signal messages without boot and sequence number from peer %s, which Management reports at Signal message version %d", peer, version)
		return false
	}
	return g.acceptFresh(peer, body.GetBoot(), body.GetSeq())
}

// acceptFresh records (boot, seq) from peer and reports whether it was not seen
// before. The first pair from a peer is trusted, as there is nothing to compare it to.
func (g *Guard) acceptFresh(peer string, boot, seq uint64) bool {
	state, ok := g.replay[peer]
	if !ok || boot > state.boot {
		if g.replay == nil {
			g.replay = make(map[string]*replayState)
		}
		g.replay[peer] = &replayState{boot: boot, highest: seq, seen: 1}
		return true
	}
	if boot < state.boot {
		g.warnOnce(warnKey{peer, reasonStaleBoot}, "dropping Signal messages from peer %s with boot %d older than %d: replayed, or the peer lost its stored boot while its clock went back", peer, boot, state.boot)
		return false
	}

	if seq > state.highest {
		if shift := seq - state.highest; shift < replayWindow {
			state.seen = state.seen<<shift | 1
		} else {
			state.seen = 1
		}
		state.highest = seq
		return true
	}
	offset := state.highest - seq
	if offset >= replayWindow || state.seen&(1<<offset) != 0 {
		log.Debugf("dropping Signal message from peer %s with boot %d seq %d: already seen or too old", peer, boot, seq)
		return false
	}
	state.seen |= 1 << offset
	return true
}

// warnOnce logs at Warn the first drop of a kind for a peer and at Debug the following
// ones, so whoever controls Signal delivery cannot flood the log.
func (g *Guard) warnOnce(key warnKey, format string, args ...any) {
	if _, done := g.warned[key]; done {
		log.Debugf(format, args...)
		return
	}
	if g.warned == nil {
		g.warned = make(map[warnKey]struct{})
	}
	g.warned[key] = struct{}{}
	log.Warnf(format, args...)
}
