package client

import (
	"context"
	"net"

	"github.com/netbirdio/netbird/shared/relay/client/dialer"
)

type registeredConn struct {
	dialer.Conn
	release func()
}

func (c *registeredConn) Close() error {
	c.release()
	return c.Conn.Close()
}

func (c *registeredConn) CloseGracefully(ctx context.Context) error {
	defer c.release()
	return c.Conn.CloseGracefully(ctx)
}

// NetConn returns the connection below the registered relay connection, nil when unknown,
// so the aligned heartbeat can tune its TCP keepalive.
func (c *registeredConn) NetConn() net.Conn {
	if nc, ok := c.Conn.(interface{ NetConn() net.Conn }); ok {
		return nc.NetConn()
	}
	return nil
}
