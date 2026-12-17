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

const reasonNoSenderKey dropReason = "no_sender_key"

type warnKey struct {
	peer   string
	reason dropReason
}

// Guard holds the Signal message version of every remote peer. The zero value is
// ready to use and treats every peer as legacy.
type Guard struct {
	mu       sync.Mutex
	versions map[string]sProto.MessageVersion
	warned   map[warnKey]struct{}
}

// SetPeerVersions replaces the known versions with the ones Management reports for
// remotePeers. Only the ML-KEM exchange rides Signal with key material worth
// protecting, so a peer is checked only when both sides run ML-KEM; any other peer,
// and one missing from the list, is treated as legacy.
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
	for key := range g.warned {
		if _, ok := versions[key.peer]; !ok {
			delete(g.warned, key)
		}
	}
}

// Accept reports whether msg may be processed. A peer at MessageVersion1 or above
// always sends its senderKey, so a body without one is a recorded legacy message
// being reflected or replayed. The signal client already drops a senderKey that is
// not the sender's.
func (g *Guard) Accept(msg *sProto.Message) bool {
	g.mu.Lock()
	defer g.mu.Unlock()

	version := g.versions[msg.GetKey()]
	if version < sProto.MessageVersion1 {
		return true
	}
	if len(msg.GetBody().GetSenderKey()) == 0 {
		g.warnOnce(warnKey{msg.GetKey(), reasonNoSenderKey}, "dropping Signal messages without sender key from peer %s, which Management reports at Signal message version %d", msg.GetKey(), version)
		return false
	}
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
