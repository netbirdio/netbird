package client

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/iface"
	"github.com/netbirdio/netbird/relay/server"
	"github.com/netbirdio/netbird/shared/relay/batch"
)

func TestWritePacketsReachesEveryPeerOnTheRelayConnection(t *testing.T) {
	ctx := context.Background()
	serverListenAddr := "127.0.0.1:52601"
	serverCfg := newClientTestServerConfig(serverListenAddr)
	srv, err := server.NewServer(serverCfg)
	require.NoError(t, err)
	errChan := make(chan error, 1)
	go func() {
		if err := srv.Listen(server.ListenerConfig{Address: serverListenAddr}); err != nil {
			errChan <- err
		}
	}()
	t.Cleanup(func() {
		assert.NoError(t, srv.Shutdown(ctx))
	})
	waitForRelayListener(t, errChan, serverListenAddr)

	alice := connectBatchTestClient(t, serverCfg.ExposedAddress, "alice")
	bob := connectBatchTestClient(t, serverCfg.ExposedAddress, "bob")
	carol := connectBatchTestClient(t, serverCfg.ExposedAddress, "carol")

	aliceToBob, err := alice.OpenConn(ctx, "bob")
	require.NoError(t, err)
	aliceToCarol, err := alice.OpenConn(ctx, "carol")
	require.NoError(t, err)
	bobToAlice, err := bob.OpenConn(ctx, "alice")
	require.NoError(t, err)
	carolToAlice, err := carol.OpenConn(ctx, "alice")
	require.NoError(t, err)

	writer := aliceToBob.BatchWriter()
	require.NotNil(t, writer)
	assert.True(t, writer == aliceToCarol.BatchWriter(), "peers on one relay connection must share the writer")

	// The third packet belongs to Bob's relay connection, so Alice's writer has to skip it
	// without dropping the packets around it.
	err = writer.WritePackets([]batch.Packet{
		{Conn: aliceToBob, Payload: []byte("bob-1")},
		{Conn: aliceToCarol, Payload: []byte("carol-1")},
		{Conn: bobToAlice, Payload: []byte("not written")},
		{Conn: aliceToBob, Payload: []byte("bob-2")},
	})
	require.NoError(t, err)

	buf := make([]byte, 1500)
	n := readWithin(t, bobToAlice, buf, 5*time.Second)
	assert.Equal(t, "bob-1", string(buf[:n]), "Bob must get his first packet first")
	n = readWithin(t, bobToAlice, buf, 5*time.Second)
	assert.Equal(t, "bob-2", string(buf[:n]), "Bob must get his second packet second")
	n = readWithin(t, carolToAlice, buf, 5*time.Second)
	assert.Equal(t, "carol-1", string(buf[:n]), "Carol must get the packet addressed to her")

	err = writer.WritePackets([]batch.Packet{{Conn: bobToAlice, Payload: []byte("not written")}})
	assert.ErrorIs(t, err, net.ErrClosed, "a batch without any connection of this writer must fail")
}

func connectBatchTestClient(t *testing.T, address, id string) *Client {
	t.Helper()
	c := NewClient(address, hmacTokenStore, id, iface.DefaultMTU)
	require.NoError(t, c.Connect(context.Background()))
	t.Cleanup(func() {
		assert.NoError(t, c.Close())
	})
	return c
}

func waitForRelayListener(t *testing.T, errChan <-chan error, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-errChan:
			require.NoError(t, err, "the relay server must start listening")
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	require.FailNow(t, "the relay server did not start listening in time")
}
