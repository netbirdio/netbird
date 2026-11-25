package peer

import (
	"sync"

	"github.com/netbirdio/netbird/shared/relay/messages"
	"github.com/netbirdio/netbird/shared/relay/rawpath"
)

type sessionPeerIDs struct {
	key rawpath.Key

	mu       sync.RWMutex
	toRelay  map[messages.SessionPeerID]messages.PeerID
	toClient map[messages.PeerID]messages.SessionPeerID
}

func newSessionPeerIDs(key rawpath.Key) *sessionPeerIDs {
	return &sessionPeerIDs{
		key:      key,
		toRelay:  make(map[messages.SessionPeerID]messages.PeerID),
		toClient: make(map[messages.PeerID]messages.SessionPeerID),
	}
}

func (s *sessionPeerIDs) Add(peerIDs []messages.PeerID) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, peerID := range peerIDs {
		if _, ok := s.toClient[peerID]; ok {
			continue
		}
		sessionID := s.key.ToRelay(peerID)
		if _, taken := s.toRelay[sessionID]; taken {
			continue
		}
		s.toRelay[sessionID] = peerID
		s.toClient[peerID] = s.key.ToClient(peerID)
	}
}

func (s *sessionPeerIDs) PeerID(sessionID messages.SessionPeerID) (messages.PeerID, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	peerID, ok := s.toRelay[sessionID]
	return peerID, ok
}

func (s *sessionPeerIDs) SessionID(peerID messages.PeerID) (messages.SessionPeerID, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	sessionID, ok := s.toClient[peerID]
	return sessionID, ok
}
