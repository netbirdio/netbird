//go:build (linux && !android) || freebsd

package server

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
	"github.com/stretchr/testify/require"
)

// serveFloodedX accepts the connection setup, then answers the first request
// only after sending events MappingNotify events.
func serveFloodedX(conn net.Conn, events int) {
	// Setup request with a 16 byte MIT-MAGIC-COOKIE-1.
	if _, err := io.ReadFull(conn, make([]byte, 48)); err != nil {
		return
	}
	setup := make([]byte, 40)
	setup[0] = 1
	binary.LittleEndian.PutUint16(setup[2:], 11)
	binary.LittleEndian.PutUint16(setup[6:], 8)
	if _, err := conn.Write(setup); err != nil {
		return
	}
	if _, err := io.ReadFull(conn, make([]byte, 4)); err != nil {
		return
	}
	notify := make([]byte, 32)
	notify[0] = xproto.MappingNotify
	for range events {
		if _, err := conn.Write(notify); err != nil {
			return
		}
	}
	reply := make([]byte, 32)
	reply[0] = 1
	binary.LittleEndian.PutUint16(reply[2:], 1)
	_, _ = conn.Write(reply)
}

func TestDrainX11EventsKeepsRepliesFlowing(t *testing.T) {
	server, client := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	go serveFloodedX(server, 6000)

	conn, err := xgb.NewConnNetWithCookieHex(client, strings.Repeat("0", 32))
	require.NoError(t, err, "connect to the fake server")
	go drainX11Events(conn)

	done := make(chan error, 1)
	go func() {
		_, err := xproto.GetInputFocus(conn).Reply()
		done <- err
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("reply blocked behind unread events")
	}
}
