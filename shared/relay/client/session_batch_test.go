package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/iface"
	"github.com/netbirdio/netbird/relay/server"
	"github.com/netbirdio/netbird/shared/relay/batch"
	"github.com/netbirdio/netbird/shared/relay/client/dialer"
	netErr "github.com/netbirdio/netbird/shared/relay/client/dialer/net"
	"github.com/netbirdio/netbird/shared/relay/messages"
)

// recordingConn stands in for the transport, so a test can see how the session wrote to it.
type recordingConn struct {
	dialer.Conn
	batches  [][][]byte
	writes   int
	batchErr error
}

func (c *recordingConn) Protocol() string {
	return "recording"
}

func (c *recordingConn) Write(b []byte) (int, error) {
	c.writes++
	return len(b), nil
}

func (c *recordingConn) WriteBatch(bufs [][]byte) error {
	msgs := make([][]byte, 0, len(bufs))
	for _, buf := range bufs {
		msgs = append(msgs, slices.Clone(buf))
	}
	c.batches = append(c.batches, msgs)
	return c.batchErr
}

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

func TestWritePacketsUsesOneBatchWriteOnTheWrappedConnection(t *testing.T) {
	transport := &recordingConn{}
	s := newBatchTestSession(t, transport)
	toBob := addBatchTestConn(s, "bob")
	toCarol := addBatchTestConn(s, "carol")

	// The proxies and the bind find the writer through the relayed connection.
	writer := batch.WriterOf(toBob)
	require.NotNil(t, writer, "a relayed connection must expose the batch writer")

	sent := []batch.Packet{
		{Conn: toBob, Payload: []byte("bob-1")},
		{Conn: toCarol, Payload: []byte("carol-1")},
		{Conn: toBob, Payload: []byte("bob-2")},
	}
	require.NoError(t, writer.WritePackets(sent))

	assert.Zero(t, transport.writes, "a batch must not fall back to single writes")
	require.Len(t, transport.batches, 1, "the packets must reach the transport as one batch")
	require.Len(t, transport.batches[0], len(sent), "the batch must carry every packet")
	for i, msg := range transport.batches[0] {
		peerID, payload, err := messages.UnmarshalTransportMsg(msg)
		require.NoError(t, err)
		want := sent[i].Conn.(*Conn)
		assert.Equal(t, want.dstID, *peerID, "message %d must be addressed to its peer", i)
		assert.Equal(t, sent[i].Payload, payload, "message %d must carry its payload", i)
	}
}

func TestWritePacketsReportsDatagramTooLarge(t *testing.T) {
	transport := &recordingConn{batchErr: fmt.Errorf("%w: test", netErr.ErrDatagramTooLarge)}
	s := newBatchTestSession(t, transport)
	toBob := addBatchTestConn(s, "bob")

	err := s.WritePackets([]batch.Packet{{Conn: toBob, Payload: []byte("bob-1")}})

	assert.ErrorIs(t, err, netErr.ErrDatagramTooLarge, "the caller must learn that a packet was too large")
	assert.True(t, s.datagramFallbackTriggered.Load(), "a too large packet in a batch must trigger the transport fallback")
}

func TestWritePacketsTriggersFallbackWhenTheConnectionAlsoFails(t *testing.T) {
	// A QUIC batch that hits a too large datagram and then a closed connection reports both.
	tooLarge := fmt.Errorf("%w: test", netErr.ErrDatagramTooLarge)
	transport := &recordingConn{batchErr: errors.Join(tooLarge, net.ErrClosed)}
	s := newBatchTestSession(t, transport)
	toBob := addBatchTestConn(s, "bob")

	err := s.WritePackets([]batch.Packet{{Conn: toBob, Payload: []byte("bob-1")}})

	assert.ErrorIs(t, err, net.ErrClosed, "the caller must learn that the connection failed")
	assert.True(t, s.datagramFallbackTriggered.Load(), "the too large packet must still trigger the transport fallback")
}

// newBatchTestSession wraps the transport the way connect does, so the test covers the
// connection type a real session holds.
func newBatchTestSession(t *testing.T, transport dialer.Conn) *session {
	t.Helper()
	const address = "rel://127.0.0.1:1"
	c := NewClient(address, hmacTokenStore, "alice", iface.DefaultMTU)
	conn := &registeredConn{Conn: transport, release: func() {}}
	encoder := messages.NewEncoder(messages.CurrentProtocolVersion, messages.MaxMessageSize)
	s := newSession(c, conn, &RelayAddr{addr: address}, encoder, 0)
	t.Cleanup(s.hc.Stop)
	return s
}

func addBatchTestConn(s *session, id string) *Conn {
	peerID := messages.HashID(id)
	container := newConnContainer(s.log, s, peerID, s.instanceURL)
	s.mu.Lock()
	s.conns[peerID] = container
	s.mu.Unlock()
	return container.conn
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
