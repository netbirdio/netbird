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
	return registerStream(t, client, md, clientStreamVersion(metadata.NewIncomingContext(context.Background(), md)) > 0)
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

// TestStreamReaderEchoesProbesAndDeliversMessages checks the reader echoes only the
// client's own probe, delivers what it addressed to another peer, drops what claims
// another sender, keeps reading after each, and returns at EOF instead of spinning.
func TestStreamReaderEchoesProbesAndDeliversMessages(t *testing.T) {
	peerA, peerB := testPeerKey(t), testPeerKey(t)
	srv, err := NewServer(context.Background(), otel.Meter(""))
	require.NoError(t, err)
	target := &scriptedStream{}
	require.NoError(t, srv.registry.Register(peer.NewPeer(peerB, target, func() {})))
	sender := &scriptedStream{queued: []*proto.EncryptedMessage{
		{Key: peerA, RemoteKey: peerB, Body: []byte("offer")},
		{Key: peerB, RemoteKey: peerB, Body: []byte("spoofed probe")},
		{Key: peerB, RemoteKey: peerA, Body: []byte("spoofed sender")},
		{Key: peerA, RemoteKey: "not-a-key", Body: []byte("bad destination")},
		{Key: peerA, RemoteKey: peerA, Body: []byte("probe")},
	}}
	senderPeer := peer.NewPeer(peerA, sender, func() {})
	require.NoError(t, srv.registry.Register(senderPeer))

	runReader(t, srv, senderPeer)

	assert.Equal(t, 6, sender.reads, "five messages and the EOF must be read")
	require.Len(t, sender.sent, 1, "only the sender's own probe comes back to it")
	assert.Equal(t, []byte("probe"), sender.sent[0].Body, "the own probe is the one echoed")
	require.Len(t, target.sent, 1, "only the message the sender addressed to the target is delivered")
	assert.Equal(t, []byte("offer"), target.sent[0].Body, "the delivered message")
}

// TestStreamReaderDropsMessagesAfterTakeover covers a stream whose registration was
// replaced: it was authenticated for a registration that no longer exists.
func TestStreamReaderDropsMessagesAfterTakeover(t *testing.T) {
	peerA, peerB := testPeerKey(t), testPeerKey(t)
	srv, err := NewServer(context.Background(), otel.Meter(""))
	require.NoError(t, err)
	target := &scriptedStream{}
	require.NoError(t, srv.registry.Register(peer.NewPeer(peerB, target, func() {})))
	stale := peer.NewPeer(peerA, &scriptedStream{queued: []*proto.EncryptedMessage{
		{Key: peerA, RemoteKey: peerB, Body: []byte("offer")},
	}}, func() {})
	require.NoError(t, srv.registry.Register(stale))
	require.NoError(t, srv.registry.Register(peer.NewPeer(peerA, &scriptedStream{}, func() {})))

	runReader(t, srv, stale)

	assert.Empty(t, target.sent, "a replaced stream must not deliver")
}

// runReader runs the stream reader of p until it returns, failing after a deadline.
func runReader(t *testing.T, srv *Server, p *peer.Peer) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		srv.readStream(p, nil, make(chan time.Time, 1))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the reader must return at EOF")
	}
}

// TestConnectStreamDeliversMessagesWrittenOnTheStream covers the end to end path:
// a message one peer writes on its stream reaches the other peer's stream.
func TestConnectStreamDeliversMessagesWrittenOnTheStream(t *testing.T) {
	peerA, peerB := testPeerKey(t), testPeerKey(t)
	client := startProbeTestSignal(t)
	version := strconv.Itoa(proto.StreamVersion)
	streamA, _ := connectStreamWith(t, client, peerA, proto.HeaderStreamVersion, version)
	streamB, _ := connectStreamWith(t, client, peerB, proto.HeaderStreamVersion, version)

	require.NoError(t, streamA.Send(&proto.EncryptedMessage{Key: peerA, RemoteKey: peerB, Body: []byte("offer")}))
	assert.Equal(t, []byte("offer"), recvWithin(t, streamB).Body, "the message must reach the other peer's stream")
}

// TestStreamReaderNeverPublishesInvalidPeerKeys mirrors Send: a stream message to a
// destination that is not a peer key must not reach the dispatcher.
func TestStreamReaderNeverPublishesInvalidPeerKeys(t *testing.T) {
	sender := testPeerKey(t)
	for _, tc := range invalidPeerKeyCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			s, d := newFakeDispatcherServer(t)
			p := peer.NewPeer(sender, &scriptedStream{queued: []*proto.EncryptedMessage{
				{Key: sender, RemoteKey: tc.key, Body: []byte("offer")},
			}}, func() {})
			require.NoError(t, s.registry.Register(p))

			runReader(t, s, p)

			published, _ := d.calls()
			assert.Empty(t, published, "a message to an invalid peer key must never be published")
		})
	}
}

// TestDeliveryDropsPeerAuthCredentials writes a message to another peer carrying peer
// auth credentials, on the stream, through Send and from another Signal instance: the
// destination must not get them.
func TestDeliveryDropsPeerAuthCredentials(t *testing.T) {
	creds := map[string][]byte{"x-netbird-peer-token": []byte("token")}
	t.Run("stream", func(t *testing.T) {
		peerA, peerB := testPeerKey(t), testPeerKey(t)
		srv, err := NewServer(context.Background(), otel.Meter(""))
		require.NoError(t, err)
		target := &scriptedStream{}
		require.NoError(t, srv.registry.Register(peer.NewPeer(peerB, target, func() {})))
		sender := peer.NewPeer(peerA, &scriptedStream{queued: []*proto.EncryptedMessage{
			{Key: peerA, RemoteKey: peerB, Body: []byte("offer"), PeerAuth: creds},
		}}, func() {})
		require.NoError(t, srv.registry.Register(sender))

		runReader(t, srv, sender)

		require.Len(t, target.sent, 1, "the message must be delivered")
		assert.Empty(t, target.sent[0].GetPeerAuth(), "the destination must not receive the sender's credentials")
	})
	t.Run("send", func(t *testing.T) {
		peerA, peerB := testPeerKey(t), testPeerKey(t)
		srv, err := NewServer(context.Background(), otel.Meter(""))
		require.NoError(t, err)
		target := &scriptedStream{}
		require.NoError(t, srv.registry.Register(peer.NewPeer(peerB, target, func() {})))

		_, err = srv.Send(context.Background(), &proto.EncryptedMessage{Key: peerA, RemoteKey: peerB, Body: []byte("offer"), PeerAuth: creds})
		require.NoError(t, err)

		require.Len(t, target.sent, 1, "the message must be delivered")
		assert.Empty(t, target.sent[0].GetPeerAuth(), "the destination must not receive the sender's credentials")
	})
	t.Run("from another Signal instance", func(t *testing.T) {
		peerA, peerB := testPeerKey(t), testPeerKey(t)
		srv, err := NewServer(context.Background(), otel.Meter(""))
		require.NoError(t, err)
		d := &listeningDispatcher{}
		srv.dispatcher = d
		target := newSyncStream()
		target.ctx = metadata.NewIncomingContext(context.Background(), metadata.Pairs(proto.HeaderId, peerB))
		_, err = srv.RegisterPeer(target, func() {})
		require.NoError(t, err)
		require.NotNil(t, d.onMessage, "registration must subscribe to messages for the peer")

		d.onMessage(context.Background(), &proto.EncryptedMessage{Key: peerA, RemoteKey: peerB, Body: []byte("offer"), PeerAuth: creds})

		target.mu.Lock()
		defer target.mu.Unlock()
		require.Len(t, target.sent, 1, "the message must be delivered")
		assert.Empty(t, target.sent[0].GetPeerAuth(), "the destination must not receive the sender's credentials")
	})
}

// listeningDispatcher keeps the callback a registration subscribes, so a test can play
// a message arriving from another Signal instance.
type listeningDispatcher struct {
	fakeDispatcher
	onMessage func(context.Context, *proto.EncryptedMessage)
}

func (d *listeningDispatcher) ListenForMessages(_ context.Context, _ string, onMessage func(context.Context, *proto.EncryptedMessage)) error {
	d.onMessage = onMessage
	return nil
}
