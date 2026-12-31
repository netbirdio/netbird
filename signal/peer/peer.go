package peer

import (
	"context"
	"sync"
	"time"

	"errors"

	log "github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/netbirdio/netbird/shared/signal/proto"
	"github.com/netbirdio/netbird/signal/metrics"
)

const (
	labelRegistrationType     = "type"
	labelRegistrationNew      = "new"
	labelRegistrationReplaced = "replaced"
)

var (
	ErrPeerAlreadyRegistered = errors.New("peer already registered")
	// ErrAuthenticatedPeerExists refuses a legacy stream that would replace one opened with peer auth credentials.
	ErrAuthenticatedPeerExists = errors.New("peer registered with peer auth credentials")
)

// Peer representation of a connected Peer
type Peer struct {
	// a unique id of the Peer (e.g. sha256 fingerprint of the Wireguard public key)
	Id string

	StreamID int64

	// a gRpc connection stream to the Peer
	Stream proto.SignalExchange_ConnectStreamServer
	// sendMu serializes writes to Stream. gRPC forbids concurrent SendMsg on
	// the same ServerStream, and a peer can be the target of many senders at
	// once.
	sendMu sync.Mutex

	// registration time
	RegisteredAt time.Time

	// Authenticated is set when the stream was opened with valid peer auth credentials.
	Authenticated bool
	// TokenExpiry is when the token the stream was authenticated with expires, zero
	// for a legacy stream.
	TokenExpiry time.Time

	Cancel context.CancelFunc
}

// Send writes a message to the peer's stream, serializing concurrent senders.
func (p *Peer) Send(msg *proto.EncryptedMessage) error {
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	return p.Stream.Send(msg)
}

// NewPeer creates a new instance of a connected Peer
func NewPeer(id string, stream proto.SignalExchange_ConnectStreamServer, cancel context.CancelFunc) *Peer {
	return &Peer{
		Id:           id,
		Stream:       stream,
		StreamID:     time.Now().UnixNano(),
		RegisteredAt: time.Now(),
		Cancel:       cancel,
	}
}

// Registry that holds all currently connected Peers
type Registry struct {
	// Peer.key -> Peer
	Peers sync.Map
	// regMutex ensures that registration and de-registrations are safe
	regMutex sync.Mutex
	metrics  *metrics.AppMetrics
}

// NewRegistry creates a new connected Peer registry
func NewRegistry(metrics *metrics.AppMetrics) *Registry {
	return &Registry{
		regMutex: sync.Mutex{},
		metrics:  metrics,
	}
}

// Get gets a peer from the registry
func (registry *Registry) Get(peerId string) (*Peer, bool) {
	if load, ok := registry.Peers.Load(peerId); ok {
		return load.(*Peer), ok
	}
	return nil, false

}

func (registry *Registry) IsPeerRegistered(peerId string) bool {
	if _, ok := registry.Peers.Load(peerId); ok {
		return ok
	}
	return false
}

// Register registers peer in the registry
func (registry *Registry) Register(peer *Peer) error {
	// can be that peer already exists, but it is fine (e.g. reconnect)
	p, loaded := registry.Peers.LoadOrStore(peer.Id, peer)
	if loaded {
		pp := p.(*Peer)
		if pp.Authenticated && !peer.Authenticated {
			return ErrAuthenticatedPeerExists
		}
		if peer.StreamID > pp.StreamID {
			log.Tracef("peer [%s] is already registered [new streamID %d, previous StreamID %d]. Will override stream.",
				peer.Id, peer.StreamID, pp.StreamID)
			if swapped := registry.Peers.CompareAndSwap(peer.Id, pp, peer); !swapped {
				return registry.Register(peer)
			}
			pp.Cancel()
			log.Debugf("peer re-registered [%s]", peer.Id)
			registry.metrics.Registrations.Add(context.Background(), 1, metric.WithAttributes(attribute.String(labelRegistrationType, labelRegistrationReplaced)))
			return nil
		}
		return ErrPeerAlreadyRegistered
	}

	log.Debugf("peer registered [%s]", peer.Id)
	registry.metrics.ActivePeers.Add(context.Background(), 1)
	registry.metrics.Registrations.Add(context.Background(), 1, metric.WithAttributes(attribute.String(labelRegistrationType, labelRegistrationNew)))

	return nil
}

// Deregister Peer from the Registry (usually once it disconnects)
func (registry *Registry) Deregister(peer *Peer) {
	if deleted := registry.Peers.CompareAndDelete(peer.Id, peer); deleted {
		registry.metrics.ActivePeers.Add(context.Background(), -1)
		log.Debugf("peer deregistered [%s]", peer.Id)
		registry.metrics.Deregistrations.Add(context.Background(), 1)
	}
}
