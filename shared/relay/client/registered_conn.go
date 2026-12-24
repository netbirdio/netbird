package client

import (
	"context"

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
