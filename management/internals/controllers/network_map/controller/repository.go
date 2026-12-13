package controller

import (
	"context"

	"github.com/netbirdio/netbird/management/internals/modules/agentnetwork"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service"
	"github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
)

//go:generate go tool mockgen -source=./repository.go -package=controller -destination=repository_mock.go

type Repository interface {
	GetAccountNetwork(ctx context.Context, accountID string) (*types.Network, error)
	GetAccountPeers(ctx context.Context, accountID string) ([]*peer.Peer, error)
	GetAccountIDByPeerID(ctx context.Context, peerID string) (string, error)
	GetPeersByIDs(ctx context.Context, accountID string, peerIDs []string) (map[string]*peer.Peer, error)
	GetPeerByID(ctx context.Context, accountID string, peerID string) (*peer.Peer, error)
	// SynthesizeAgentNetworkServices returns the in-memory reverse-proxy
	// services synthesised from the account's agent-network provider/policy
	// state. Empty for accounts without agent-network providers.
	SynthesizeAgentNetworkServices(ctx context.Context, accountID string) ([]*service.Service, error)
	GetAccountServices(ctx context.Context, accountID string) ([]*service.Service, error)
}

type repository struct {
	store store.Store
}

var _ Repository = (*repository)(nil)

func newRepository(s store.Store) Repository {
	return &repository{
		store: s,
	}
}

func (r *repository) GetAccountNetwork(ctx context.Context, accountID string) (*types.Network, error) {
	return r.store.GetAccountNetwork(ctx, store.LockingStrengthNone, accountID)
}

func (r *repository) GetAccountPeers(ctx context.Context, accountID string) ([]*peer.Peer, error) {
	return r.store.GetAccountPeers(ctx, store.LockingStrengthNone, accountID, "", "", "")
}

func (r *repository) GetAccountIDByPeerID(ctx context.Context, peerID string) (string, error) {
	return r.store.GetAccountIDByPeerID(ctx, store.LockingStrengthNone, peerID)
}

func (r *repository) GetPeersByIDs(ctx context.Context, accountID string, peerIDs []string) (map[string]*peer.Peer, error) {
	return r.store.GetPeersByIDs(ctx, store.LockingStrengthNone, accountID, peerIDs)
}

func (r *repository) GetPeerByID(ctx context.Context, accountID string, peerID string) (*peer.Peer, error) {
	return r.store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peerID)
}

func (r *repository) SynthesizeAgentNetworkServices(ctx context.Context, accountID string) ([]*service.Service, error) {
	return agentnetwork.SynthesizeServices(ctx, r.store, accountID)
}

func (r *repository) GetAccountServices(ctx context.Context, accountID string) ([]*service.Service, error) {
	return r.store.GetAccountServices(ctx, store.LockingStrengthNone, accountID)
}
