package network_map

//go:generate go tool mockgen -package network_map -destination=interface_mock.go -source=./interface.go -build_flags=-mod=mod

import (
	"context"

	nbdns "github.com/netbirdio/netbird/dns"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/networkmap"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
)

const (
	DnsForwarderPort           = nbdns.ForwarderServerPort
	OldForwarderPort           = nbdns.ForwarderClientPort
	DnsForwarderPortMinVersion = "v0.59.0"
)

type Controller interface {
	UpdateAccountPeers(ctx context.Context, accountID string, reason types.UpdateReason) error
	UpdateAffectedPeers(ctx context.Context, accountID string, peerIDs []string, reason types.UpdateReason) error
	BufferUpdateAffectedPeers(ctx context.Context, accountID string, peerIDs []string, reason types.UpdateReason) error
	UpdateAccountPeer(ctx context.Context, accountId string, peerId string) error
	BufferUpdateAccountPeers(ctx context.Context, accountID string, reason types.UpdateReason) error
	GetValidatedPeerWithMap(ctx context.Context, isRequiresApproval bool, accountID string, peerID string) (*types.NetworkMap, []*nmdata.PostureChecks, int64, error)
	GetValidatedPeerWithComponents(ctx context.Context, isRequiresApproval bool, accountID string, p *nbpeer.Peer) (*nbpeer.Peer, *types.NetworkMapComponents, []*nmdata.PostureChecks, int64, error)
	GetValidatedPeerWithNetworkMapData(ctx context.Context, isRequiresApproval bool, accountID string, peer *nbpeer.Peer) (*nbpeer.Peer, *networkmap.NetworkMapData, []*nmdata.PostureChecks, int64, error)

	GetDNSDomain(settings *types.Settings) string
	StartWarmup(context.Context)
	CountStreams() int

	OnPeersUpdated(ctx context.Context, accountId string, peerIDs []string, affectedPeerIDs []string) error
	OnPeersAdded(ctx context.Context, accountID string, peerIDs []string, affectedPeerIDs []string) error
	OnPeersDeleted(ctx context.Context, accountID string, peerIDs []string, affectedPeerIDs []string) error
	DisconnectPeers(ctx context.Context, accountId string, peerIDs []string)
	OnPeerConnected(ctx context.Context, accountID string, peerID string) (chan *UpdateMessage, error)
	// OnPeerDisconnected tears down the stream state of the peer's session, identified by its
	// updates channel. It returns false and leaves everything untouched when a newer session
	// owns the peer. A nil session is the newest session and tears down any registered channel.
	OnPeerDisconnected(ctx context.Context, accountID string, peerID string, session chan *UpdateMessage) bool

	TrackEphemeralPeer(ctx context.Context, peer *nbpeer.Peer)
}
