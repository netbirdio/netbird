package networkmap_pgsql

import (
	"context"

	"github.com/jackc/pgx/v5"
	networkmapdb "github.com/netbirdio/netbird/management/internals/network_map_db"
)

const (
	GetExitNodePeersQuery = `
	select exit_nodes.id, exit_nodes.public_id, exit_nodes.name, exit_nodes.description,
	exit_nodes.enabled, exit_nodes.auto_apply, exit_node_peers.peer_id,
	exit_node_peers.public_id as peer_public_id, exit_node_peers.metric,
	exit_node_peers.enabled as peer_enabled
	from exit_nodes
	join exit_node_peers on exit_node_peers.exit_node_id = exit_nodes.id
	where exit_nodes.account_id=$1
	order by exit_nodes.id, exit_node_peers.peer_id
	`
)

func (pgc *PgStoreConn) GetExitNodePeers(ctx context.Context, accountId string) ([]networkmapdb.ExitNodePeer, error) {
	rows, err := pgc.Conn.Query(ctx, GetExitNodePeersQuery, accountId)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[networkmapdb.ExitNodePeer])
}
