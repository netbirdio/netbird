package peer

import (
	"errors"
	"sync"

	"github.com/netbirdio/netbird/shared/relay/messages"
)

// ErrAuthenticatedPeerExists refuses a peer that would replace an authenticated one with the same
// ID without being authenticated itself, which would let anyone knowing the ID take it over.
var ErrAuthenticatedPeerExists = errors.New("an authenticated peer with this ID is connected")

// Store is a thread-safe store of peers
// It is used to store the peers that are connected to the relay server
type Store struct {
	peers     map[messages.PeerID]*Peer
	peersLock sync.RWMutex
}

// NewStore creates a new Store instance
func NewStore() *Store {
	return &Store{
		peers: make(map[messages.PeerID]*Peer),
	}
}

// AddPeer adds a peer to the store
// If the peer already exists, it will be replaced and the old peer will be closed, unless the
// old peer is authenticated and the new one is not.
// Returns true if the peer was replaced, false if it was added for the first time. When an
// unauthenticated peer claims the ID of an authenticated one it returns ErrAuthenticatedPeerExists:
// the new peer is not stored and the old one stays open.
func (s *Store) AddPeer(p *Peer) (bool, error) {
	s.peersLock.Lock()
	oldPeer, ok := s.peers[p.ID()]
	if ok && oldPeer.Authenticated() && !p.Authenticated() {
		s.peersLock.Unlock()
		return false, ErrAuthenticatedPeerExists
	}
	s.peers[p.ID()] = p
	s.peersLock.Unlock()

	if ok {
		oldPeer.Close()
	}
	return ok, nil
}

// DeletePeer deletes a peer from the store
func (s *Store) DeletePeer(p *Peer) bool {
	s.peersLock.Lock()
	defer s.peersLock.Unlock()

	dp, ok := s.peers[p.ID()]
	if !ok {
		return false
	}
	if dp != p {
		return false
	}

	delete(s.peers, p.ID())
	return true
}

// Peer returns a peer by its ID
func (s *Store) Peer(id messages.PeerID) (*Peer, bool) {
	s.peersLock.RLock()
	defer s.peersLock.RUnlock()

	p, ok := s.peers[id]
	return p, ok
}

// Peers returns all the peers in the store
func (s *Store) Peers() []*Peer {
	s.peersLock.RLock()
	defer s.peersLock.RUnlock()

	peers := make([]*Peer, 0, len(s.peers))
	for _, p := range s.peers {
		peers = append(peers, p)
	}
	return peers
}

func (s *Store) GetOnlinePeersAndRegisterInterest(peerIDs []messages.PeerID, listener *Listener) []messages.PeerID {
	s.peersLock.RLock()
	defer s.peersLock.RUnlock()

	onlinePeers := make([]messages.PeerID, 0, len(peerIDs))

	listener.AddInterestedPeers(peerIDs)

	// Check for currently online peers
	for _, id := range peerIDs {
		if _, ok := s.peers[id]; ok {
			onlinePeers = append(onlinePeers, id)
		}
	}

	return onlinePeers
}
