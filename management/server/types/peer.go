package types

import (
	"net"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
)

// PeerSync used as a data object between the gRPC API and Manager on Sync request.
type PeerSync struct {
	// WireGuardPubKey is a peers WireGuard public key
	WireGuardPubKey string
	// Meta is the system information passed by peer, must be always present
	Meta nbpeer.PeerSystemMeta
	// RealIP is the peer's connection IP, used to refresh its geo location.
	// May be nil when the request has no associated connection IP.
	RealIP net.IP
	// UpdateAccountPeers indicate updating account peers,
	// which occurs when the peer's metadata is updated
	UpdateAccountPeers bool
	// Settings are the account settings the caller already read for this request.
	// When nil they are loaded from the store.
	Settings *Settings
}

// PeerLogin used as a data object between the gRPC API and Manager on Login request.
type PeerLogin struct {
	// WireGuardPubKey is a peers WireGuard public key
	WireGuardPubKey string
	// SSHKey is a peer's ssh key. Can be empty (e.g., old version do not provide it, or this feature is disabled)
	SSHKey string
	// AuthPubKey is the peer's base64 ML-DSA-44 + Ed25519 auth key. Empty when the peer did not send a valid one.
	AuthPubKey string
	// Meta is the system information passed by peer, must be always present.
	Meta nbpeer.PeerSystemMeta
	// UserID indicates that JWT was used to log in, and it was valid. Can be empty when SetupKey is used or auth is not required.
	UserID string
	// SetupKey references to a server.SetupKey to log in. Can be empty when UserID is used or auth is not required.
	SetupKey string
	// ConnectionIP is the real IP of the peer
	ConnectionIP net.IP

	// ExtraDNSLabels is a list of extra DNS labels that the peer wants to use
	ExtraDNSLabels []string
	// Settings are the account settings the caller already read for this request.
	// When nil they are loaded from the store.
	Settings *Settings
}

// PeerSession identifies the sync session a peer is currently owned by.
type PeerSession struct {
	AccountID        string
	PeerID           string
	SessionStartedAt int64
}
