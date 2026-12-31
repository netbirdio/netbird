package server

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"google.golang.org/grpc/metadata"

	"github.com/netbirdio/netbird/shared/signal/proto"
	"github.com/netbirdio/netbird/signal/peer"
)

// connectStreamWith opens a stream for id with extra request headers and returns
// it with the registration header Signal answered.
func connectStreamWith(t *testing.T, client proto.SignalExchangeClient, id string, kv ...string) (proto.SignalExchange_ConnectStreamClient, metadata.MD) {
	t.Helper()

	md := metadata.Pairs(append([]string{proto.HeaderId, id}, kv...)...)
	ctx, cancel := context.WithCancel(metadata.NewOutgoingContext(context.Background(), md))
	t.Cleanup(cancel)

	stream, err := client.ConnectStream(ctx)
	require.NoError(t, err)
	header, err := stream.Header()
	require.NoError(t, err)
	require.NotEmpty(t, header.Get(proto.HeaderRegistered), "stream must be registered")
	return stream, header
}

// TestConnectStreamEchoesEveryStreamProbe covers a client that announced the stream
// version: Signal confirms it in the registration header and echoes each probe,
// not only the first, which is what the receive watchdog relies on.
func TestConnectStreamEchoesEveryStreamProbe(t *testing.T) {
	peerA := testPeerKey(t)
	client := startProbeTestSignal(t)
	stream, header := connectStreamWith(t, client, peerA, proto.HeaderStreamVersion, strconv.Itoa(proto.StreamVersion))
	assert.Equal(t, []string{strconv.Itoa(proto.StreamVersion)}, header.Get(proto.HeaderStreamVersion), "Signal must confirm the stream version")

	for i := 0; i < 3; i++ {
		body := []byte(fmt.Sprintf("probe %d", i))
		require.NoError(t, stream.Send(&proto.EncryptedMessage{Key: peerA, RemoteKey: peerA, Body: body}))
		assert.Equal(t, body, recvWithin(t, stream).Body, "probe %d must come back on the stream", i)
	}
}

// TestConnectStreamWithoutStreamVersionDoesNotConfirmIt keeps a client that did not
// announce a stream version on the unary probe path: the header must not promise it.
func TestConnectStreamWithoutStreamVersionDoesNotConfirmIt(t *testing.T) {
	peerA := testPeerKey(t)
	client := startProbeTestSignal(t)
	_, header := connectStreamWith(t, client, peerA)
	assert.Empty(t, header.Get(proto.HeaderStreamVersion), "Signal must not confirm a version nobody announced")
}

// TestConnectStreamConfirmsItsOwnVersionToANewerClient lets a client newer than
// Signal fall back to what Signal speaks.
func TestConnectStreamConfirmsItsOwnVersionToANewerClient(t *testing.T) {
	peerA := testPeerKey(t)
	client := startProbeTestSignal(t)
	_, header := connectStreamWith(t, client, peerA, proto.HeaderStreamVersion, strconv.Itoa(proto.StreamVersion+1))
	assert.Equal(t, []string{strconv.Itoa(proto.StreamVersion)}, header.Get(proto.HeaderStreamVersion), "Signal must confirm the version it speaks")
}

// TestStreamProbeEchoDropsOtherMessagesAndKeepsReading checks that a message that
// is not the client's own probe is neither echoed nor forwarded, that the reader
// keeps going after it, and that it returns at EOF instead of spinning on it.
func TestStreamProbeEchoDropsOtherMessagesAndKeepsReading(t *testing.T) {
	peerA, peerB := testPeerKey(t), testPeerKey(t)
	srv, err := NewServer(context.Background(), otel.Meter(""))
	require.NoError(t, err)
	target := &scriptedStream{}
	require.NoError(t, srv.registry.Register(peer.NewPeer(peerB, target, func() {})))
	sender := &scriptedStream{queued: []*proto.EncryptedMessage{
		{Key: peerA, RemoteKey: peerB, Body: []byte("forwarded")},
		{Key: peerB, RemoteKey: peerB, Body: []byte("spoofed probe")},
		{Key: peerA, RemoteKey: peerA, Body: []byte("probe")},
	}}

	done := make(chan struct{})
	go func() {
		srv.echoStreamProbes(peer.NewPeer(peerA, sender, func() {}))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the reader must return at EOF")
	}

	assert.Equal(t, 4, sender.reads, "three messages and the EOF must be read")
	require.Len(t, sender.sent, 1, "only the sender's own probe is echoed")
	assert.Equal(t, []byte("probe"), sender.sent[0].Body, "the own probe is the one echoed")
	assert.Empty(t, target.sent, "stream writes must never reach another peer")
}
