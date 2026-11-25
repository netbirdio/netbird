package peer

import (
	"github.com/netbirdio/netbird/shared/relay/messages"
)

// Router hands a transport message of one peer to the peer it is addressed to.
type Router struct {
	store *Store
}

func NewRouter(peers *Store) *Router {
	return &Router{
		store: peers,
	}
}

// Forward takes over the buffer and reports true when the message was queued for the destination.
func (r *Router) Forward(src *Peer, dstID messages.PeerID, msg []byte, bufPtr *[]byte) bool {
	dst, ok := r.store.Peer(dstID)
	if !ok {
		src.Log.Debugf("peer not found: %s", dstID)
		return false
	}

	if sessionID, ok := dst.RawRoute(src.ID()); ok {
		if raw, err := messages.TransportToRaw(msg, dst.Version(), sessionID); err == nil {
			dst.WriteRaw(src.ctx, raw)
			return false
		}
	}

	if err := messages.UpdateTransportMsg(msg, dst.Version(), src.ID()); err != nil {
		src.Log.Errorf("failed to update transport message: %s", err)
		return false
	}

	*bufPtr = msg
	dst.Enqueue(bufPtr)
	return true
}

// ForwardRaw takes over the buffer and reports true when the message was queued for the destination.
func (r *Router) ForwardRaw(src *Peer, msg []byte, bufPtr *[]byte) bool {
	sessionID, _, err := messages.UnmarshalRawTransport(msg)
	if err != nil {
		src.Log.Tracef("drop raw message: %s", err)
		return false
	}

	dstID, ok := src.RawDestination(sessionID)
	if !ok {
		src.Log.Tracef("drop raw message: unknown destination")
		return false
	}

	dst, ok := r.store.Peer(dstID)
	if !ok {
		src.Log.Debugf("peer not found: %s", dstID)
		return false
	}

	if dstSessionID, ok := dst.RawRoute(src.ID()); ok {
		if err := messages.UpdateRawTransport(msg, dst.Version(), dstSessionID); err != nil {
			src.Log.Tracef("drop raw message: %s", err)
			return false
		}
		dst.WriteRaw(src.ctx, msg)
		return false
	}

	classic, err := messages.RawToTransport((*bufPtr)[:bufferSize], len(msg), dst.Version(), src.ID())
	if err != nil {
		src.Log.Tracef("drop raw message: %s", err)
		return false
	}

	*bufPtr = classic
	dst.Enqueue(bufPtr)
	return true
}
