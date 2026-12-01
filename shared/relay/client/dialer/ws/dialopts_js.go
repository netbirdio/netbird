//go:build js

package ws

import (
	"net"

	"github.com/netbirdio/websocket"
)

func createDialOptions(_, _ string, _ *net.Conn) *websocket.DialOptions {
	// WASM version doesn't support HTTPClient or custom TLS config.
	return &websocket.DialOptions{}
}
