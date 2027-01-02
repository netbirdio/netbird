package server

import (
	"context"
	"fmt"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/geolocation"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
)

// secondRefreshDelay is a variable only so that tests can shorten the wait.
var secondRefreshDelay = time.Minute

// peerLocations looks peers up again after the geolocation databases changed. A connected
// peer is otherwise only looked up when it reconnects.
type peerLocations struct {
	store          store.Store
	accountManager account.Manager
	geo            geolocation.Geolocation
	secondDelay    time.Duration
}

// refresh runs twice, because a peer that was syncing during the first run may have saved a
// location from before the change. It may also have read its network map before the change,
// and couldn't get an update yet, so the accounts of the first run get another one.
func (p peerLocations) refresh(ctx context.Context) {
	changed := p.refreshAll(ctx)
	select {
	case <-ctx.Done():
		return
	case <-time.After(p.secondDelay):
	}
	changedAgain := p.refreshAll(ctx)
	for accountID := range changed {
		if _, updated := changedAgain[accountID]; !updated {
			p.updatePeers(ctx, accountID)
		}
	}
}

// refreshAll returns the accounts with changed peers.
func (p peerLocations) refreshAll(ctx context.Context) map[string]struct{} {
	outdated, err := p.outdated(ctx)
	if err != nil {
		log.WithContext(ctx).Errorf("failed to read the peer locations: %v", err)
		return nil
	}
	changed := make(map[string]struct{})
	for accountID, peerIDs := range outdated {
		if ctx.Err() != nil {
			return changed
		}
		updated, err := p.refreshAccount(ctx, accountID, peerIDs)
		if err != nil {
			log.WithContext(ctx).Errorf("failed to refresh the peer locations of account %s: %v", accountID, err)
			continue
		}
		if updated {
			changed[accountID] = struct{}{}
			p.updatePeers(ctx, accountID)
		}
	}
	return changed
}

func (p peerLocations) updatePeers(ctx context.Context, accountID string) {
	p.accountManager.UpdateAccountPeers(ctx, accountID, types.UpdateReason{
		Resource:  types.UpdateResourcePeer,
		Operation: types.UpdateOperationUpdate,
	})
}

// outdated returns the IDs of the peers whose saved location differs from the databases, by
// account. It includes disconnected peers, because one may be connecting right now.
func (p peerLocations) outdated(ctx context.Context) (map[string][]string, error) {
	sqlStore, ok := p.store.(*store.SqlStore)
	if !ok {
		return nil, fmt.Errorf("unexpected store type %T", p.store)
	}

	var peers []*nbpeer.Peer
	err := sqlStore.GetDB().WithContext(ctx).
		Select("id", "account_id", "location_connection_ip", "location_country_code", "location_city_name", "location_geo_name_id").
		Find(&peers).Error
	if err != nil {
		return nil, err
	}

	outdated := make(map[string][]string)
	for _, peer := range peers {
		if p.locate(ctx, peer) {
			outdated[peer.AccountID] = append(outdated[peer.AccountID], peer.ID)
		}
	}
	return outdated, nil
}

// locate sets the location of the peer's saved address and returns whether it changed.
func (p peerLocations) locate(ctx context.Context, peer *nbpeer.Peer) bool {
	if peer.Location.ConnectionIP == nil {
		return false
	}
	record, err := p.geo.Lookup(peer.Location.ConnectionIP)
	if err != nil {
		log.WithContext(ctx).Warnf("failed to get location for peer %s: %v", peer.ID, err)
		return false
	}
	location := nbpeer.Location{
		ConnectionIP: peer.Location.ConnectionIP,
		CountryCode:  record.Country.ISOCode,
		CityName:     record.City.Names.En,
		GeoNameID:    record.City.GeonameID,
	}
	if peer.Location.Equal(location) {
		return false
	}
	peer.Location = location
	return true
}

// refreshAccount returns whether a location changed.
func (p peerLocations) refreshAccount(ctx context.Context, accountID string, peerIDs []string) (bool, error) {
	var changed bool
	err := p.store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		changed = false
		peers, err := transaction.GetPeersByIDs(ctx, store.LockingStrengthUpdate, accountID, peerIDs)
		if err != nil {
			return fmt.Errorf("get peers: %w", err)
		}
		for _, peer := range peers {
			if !p.locate(ctx, peer) {
				continue
			}
			if err := transaction.SavePeer(ctx, accountID, peer); err != nil {
				return fmt.Errorf("save peer %s: %w", peer.ID, err)
			}
			changed = true
		}
		if !changed {
			return nil
		}
		return transaction.IncrementNetworkSerial(ctx, accountID)
	})
	return changed, err
}
