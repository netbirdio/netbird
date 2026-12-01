//go:build !js

package ws

import (
	"net"
	"runtime"

	"github.com/netbirdio/websocket"
)

// batchWriteBufferSize is the largest TLS record, so one batch flush fills one record.
const batchWriteBufferSize = 16 << 10

func createDialOptions(serverName, host string, underlyingOut *net.Conn) *websocket.DialOptions {
	return &websocket.DialOptions{
		HTTPClient:      httpClientNbDialer(serverName, underlyingOut),
		Host:            host,
		WriteBufferSize: writeBufferSize(),
	}
}

// writeBufferSize is raised only on Linux, the one platform where packets reach the relay
// connection in batches: from the loopback and UDP proxies in kernel mode and from the bind
// in userspace mode. Elsewhere the library default keeps the memory of a connection where
// it was.
func writeBufferSize() int {
	if runtime.GOOS != "linux" {
		return 0
	}
	return batchWriteBufferSize
}
