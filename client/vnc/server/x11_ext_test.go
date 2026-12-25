//go:build (linux && !android) || freebsd

package server

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/jezek/xgb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serveExtensionQuery accepts the connection setup and reports one extension
// as present with the given major opcode.
func serveExtensionQuery(conn net.Conn, name string, opcode byte) {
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
	if _, err := io.ReadFull(conn, make([]byte, 8+(len(name)+3)/4*4)); err != nil {
		return
	}
	reply := make([]byte, 32)
	reply[0] = 1
	binary.LittleEndian.PutUint16(reply[2:], 1)
	reply[8] = 1
	reply[9] = opcode
	_, _ = conn.Write(reply)
}

// Only the first connection runs the extension's Init, which writes tables
// other connections read.
func TestInitXExtensionRunsInitOnce(t *testing.T) {
	const name = "NB-TEST"
	calls := 0
	initFn := func(*xgb.Conn) error {
		calls++
		return nil
	}

	connect := func() *xgb.Conn {
		server, client := net.Pipe()
		t.Cleanup(func() { _ = server.Close() })
		go serveExtensionQuery(server, name, 140)
		conn, err := xgb.NewConnNetWithCookieHex(client, strings.Repeat("0", 32))
		require.NoError(t, err, "connect to the fake server")
		return conn
	}

	require.NoError(t, initXExtension(connect(), name, initFn))
	second := connect()
	require.NoError(t, initXExtension(second, name, initFn))

	assert.Equal(t, 1, calls, "Init must not run again")
	second.ExtLock.RLock()
	defer second.ExtLock.RUnlock()
	assert.Equal(t, byte(140), second.Extensions[name], "the later connection learns the opcode")
}
