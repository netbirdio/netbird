package peer

import (
	"context"
	"sync"

	"github.com/netbirdio/netbird/shared/relay/messages"
)

type Notifier struct {
	listeners      map[*Listener]context.CancelFunc
	listenersMutex sync.RWMutex
}

func NewNotifier() *Notifier {
	pn := &Notifier{
		listeners: make(map[*Listener]context.CancelFunc),
	}
	return pn
}

func (pn *Notifier) NewListener(onPeersComeOnline, onPeersWentOffline func([]messages.PeerID)) *Listener {
	ctx, cancel := context.WithCancel(context.Background())
	listener := newListener(ctx)
	go listener.listenForEvents(onPeersComeOnline, onPeersWentOffline)

	pn.listenersMutex.Lock()
	pn.listeners[listener] = cancel
	pn.listenersMutex.Unlock()
	return listener
}

func (pn *Notifier) RemoveListener(listener *Listener) {
	pn.listenersMutex.Lock()
	defer pn.listenersMutex.Unlock()

	cancel, ok := pn.listeners[listener]
	if !ok {
		return
	}
	cancel()
	delete(pn.listeners, listener)
}

func (pn *Notifier) PeerWentOffline(peerID messages.PeerID) {
	pn.listenersMutex.RLock()
	defer pn.listenersMutex.RUnlock()

	for listener := range pn.listeners {
		listener.peerWentOffline(peerID)
	}
}

func (pn *Notifier) PeerCameOnline(peerID messages.PeerID) {
	pn.listenersMutex.RLock()
	defer pn.listenersMutex.RUnlock()

	for listener := range pn.listeners {
		listener.peerComeOnline(peerID)
	}
}
