package networkmapdb

import (
	"database/sql"
	"net/netip"

	resourceTypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
)

// exitPrefix is the destination of the network resource an exit node is sent as.
var exitPrefix = netip.MustParsePrefix("0.0.0.0/0")

// ExitNodePeer is one peer of an exit node joined with its exit node. The sqlite query
// scans by position, so the field order must match the select list.
type ExitNodePeer struct {
	ID           string
	PublicID     sql.NullString
	Name         sql.NullString
	Description  sql.NullString
	Enabled      sql.NullBool
	AutoApply    sql.NullBool
	PeerID       sql.NullString
	PeerPublicID sql.NullString
	Metric       sql.NullInt64
	PeerEnabled  sql.NullBool
}

// exitNodeNetworkObjects returns the exit nodes in the shape clients already understand:
// each one a 0.0.0.0/0 subnet resource in a network of its own, routed by its enabled
// peers. The network and the resource take the exit node ID, so policies whose
// destination is the exit node apply to the resource as they are. An exit node that is
// disabled or has no enabled peer routes nothing and is left out.
func exitNodeNetworkObjects(accountID string, rows []ExitNodePeer) ([]nmdata.NetworkResource, map[string]map[string]*nmdata.NetworkRouter, map[string]string) {
	var resources []nmdata.NetworkResource
	routers := make(map[string]map[string]*nmdata.NetworkRouter)
	networkPublicIDs := make(map[string]string)

	for _, row := range rows {
		if !row.Enabled.Bool || !row.PeerEnabled.Bool {
			continue
		}
		if routers[row.ID] == nil {
			routers[row.ID] = make(map[string]*nmdata.NetworkRouter)
			networkPublicIDs[row.ID] = row.PublicID.String
			resources = append(resources, nmdata.NetworkResource{
				ID:            row.ID,
				NetworkID:     row.ID,
				AccountID:     accountID,
				PublicID:      row.PublicID.String,
				Name:          row.Name.String,
				Description:   row.Description.String,
				Type:          string(resourceTypes.Subnet),
				Prefix:        exitPrefix,
				Enabled:       true,
				SkipAutoApply: !row.AutoApply.Bool,
			})
		}
		routers[row.ID][row.PeerID.String] = &nmdata.NetworkRouter{
			PublicID:   row.PeerPublicID.String,
			Masquerade: true,
			Metric:     int(row.Metric.Int64),
			Enabled:    true,
		}
	}

	return resources, routers, networkPublicIDs
}
