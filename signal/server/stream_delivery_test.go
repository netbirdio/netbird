package server

import (
	"context"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/signal/proto"
	"github.com/netbirdio/netbird/signal/peer"
)

// syncStream is a peer stream safe to inspect while the reader and its deliveries
// run. Recv hands out queued messages, then EOF. Send blocks while hold is open.
type syncStream struct {
	proto.SignalExchange_ConnectStreamServer
	ctx  context.Context
	hold chan struct{}

	mu     sync.Mutex
	queued []*proto.EncryptedMessage
	sent   []*proto.EncryptedMessage
}

func newSyncStream(queued ...*proto.EncryptedMessage) *syncStream {
	return &syncStream{ctx: context.Background(), queued: queued}
}

func (s *syncStream) Context() context.Context { return s.ctx }

func (s *syncStream) Recv() (*proto.EncryptedMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queued) == 0 {
		return nil, io.EOF
	}
	msg := s.queued[0]
	s.queued = s.queued[1:]
	return msg, nil
}

func (s *syncStream) Send(msg *proto.EncryptedMessage) error {
	if s.hold != nil {
		<-s.hold
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, msg)
	return nil
}

func (s *syncStream) bodies() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.sent))
	for _, msg := range s.sent {
		out = append(out, string(msg.Body))
	}
	return out
}

// registerSync registers id on srv with stream and returns the peer.
func registerSync(t *testing.T, srv *Server, id string, stream *syncStream) *peer.Peer {
	t.Helper()
	p := peer.NewPeer(id, stream, func() {})
	require.NoError(t, srv.registry.Register(p))
	return p
}

// TestStreamDeliveryKeepsOrderPerDestination reproduces an answer overtaken by the
// candidates written right after it: each destination must get its messages in
// the order the sender wrote them.
func TestStreamDeliveryKeepsOrderPerDestination(t *testing.T) {
	peerA, peerB := testPeerKey(t), testPeerKey(t)
	srv, _ := newFakeDispatcherServer(t)
	target := newSyncStream()
	registerSync(t, srv, peerB, target)

	var queued []*proto.EncryptedMessage
	var want []string
	for i := 0; i < 50; i++ {
		body := fmt.Sprintf("message %d", i)
		queued = append(queued, &proto.EncryptedMessage{Key: peerA, RemoteKey: peerB, Body: []byte(body)})
		want = append(want, body)
	}
	sender := registerSync(t, srv, peerA, newSyncStream(queued...))

	runReader(t, srv, sender)

	assert.Equal(t, want, target.bodies(), "messages must arrive in the order they were written")
}

// TestStreamDeliveryIsNotHeldByAStuckDestination checks that a destination whose
// stream does not take writes delays neither the sender's probes nor its messages
// to other peers.
func TestStreamDeliveryIsNotHeldByAStuckDestination(t *testing.T) {
	peerA, peerB, peerC := testPeerKey(t), testPeerKey(t), testPeerKey(t)
	srv, _ := newFakeDispatcherServer(t)
	stuck := newSyncStream()
	stuck.hold = make(chan struct{})
	registerSync(t, srv, peerC, stuck)
	healthy := newSyncStream()
	registerSync(t, srv, peerB, healthy)
	senderStream := newSyncStream(
		&proto.EncryptedMessage{Key: peerA, RemoteKey: peerC, Body: []byte("to stuck")},
		&proto.EncryptedMessage{Key: peerA, RemoteKey: peerB, Body: []byte("to healthy")},
		&proto.EncryptedMessage{Key: peerA, RemoteKey: peerA, Body: []byte("probe")},
	)
	sender := registerSync(t, srv, peerA, senderStream)

	done := make(chan struct{})
	go func() {
		srv.readStream(sender, nil, make(chan time.Time, 1))
		close(done)
	}()

	assert.Eventually(t, func() bool { return len(healthy.bodies()) == 1 }, 5*time.Second, 10*time.Millisecond,
		"a message to a healthy peer must not wait for a stuck one")
	assert.Eventually(t, func() bool { return len(senderStream.bodies()) == 1 }, 5*time.Second, 10*time.Millisecond,
		"the probe echo must not wait for a stuck destination")

	close(stuck.hold)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the reader must return once the stuck delivery ends")
	}
}

// TestStreamDeliveryDropsWhenADestinationFallsBehind bounds what one stuck
// destination can hold: past its queue, messages to it are dropped.
func TestStreamDeliveryDropsWhenADestinationFallsBehind(t *testing.T) {
	peerA, peerB := testPeerKey(t), testPeerKey(t)
	srv, _ := newFakeDispatcherServer(t)
	stuck := newSyncStream()
	stuck.hold = make(chan struct{})
	registerSync(t, srv, peerB, stuck)

	const written = streamQueueLength + 10
	var queued []*proto.EncryptedMessage
	for i := 0; i < written; i++ {
		queued = append(queued, &proto.EncryptedMessage{Key: peerA, RemoteKey: peerB, Body: []byte(fmt.Sprintf("message %d", i))})
	}
	senderStream := newSyncStream(queued...)
	sender := registerSync(t, srv, peerA, senderStream)

	done := make(chan struct{})
	go func() {
		srv.readStream(sender, nil, make(chan time.Time, 1))
		close(done)
	}()
	require.Eventually(t, func() bool {
		senderStream.mu.Lock()
		defer senderStream.mu.Unlock()
		return len(senderStream.queued) == 0
	}, 5*time.Second, 10*time.Millisecond, "the reader must read every message while the destination is stuck")
	close(stuck.hold)
	<-done

	delivered := len(stuck.bodies())
	assert.Less(t, delivered, written, "messages past the queue must be dropped, not held")
	assert.GreaterOrEqual(t, delivered, streamQueueLength, "a full queue must still be delivered")
}

// contextDispatcher refuses a publish whose context already ended, as a real
// publish would, and records the others.
type contextDispatcher struct{ fakeDispatcher }

func (d *contextDispatcher) SendMessage(ctx context.Context, msg *proto.EncryptedMessage) (*proto.EncryptedMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return d.fakeDispatcher.SendMessage(ctx, msg)
}

// TestStreamDeliveryOutlivesTheSenderStream delivers what the client wrote before
// its stream ended, as a Send already in flight would be.
func TestStreamDeliveryOutlivesTheSenderStream(t *testing.T) {
	peerA, remote := testPeerKey(t), testPeerKey(t)
	srv, _ := newFakeDispatcherServer(t)
	d := &contextDispatcher{}
	srv.dispatcher = d
	senderStream := newSyncStream(&proto.EncryptedMessage{Key: peerA, RemoteKey: remote, Body: []byte("offer")})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	senderStream.ctx = ctx
	sender := registerSync(t, srv, peerA, senderStream)

	runReader(t, srv, sender)

	published, _ := d.calls()
	require.Len(t, published, 1, "a message written before the stream ended must still be published")
	assert.Equal(t, []byte("offer"), published[0].Body, "the published message")
}

// blockingDispatcher never completes a publish before its context ends.
type blockingDispatcher struct{ fakeDispatcher }

func (d *blockingDispatcher) SendMessage(ctx context.Context, _ *proto.EncryptedMessage) (*proto.EncryptedMessage, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// TestStreamDeliveryGivesUpAfterTheSendTimeout bounds a delivery the dispatcher
// never completes, so it cannot hold its destination's queue for the stream's life.
func TestStreamDeliveryGivesUpAfterTheSendTimeout(t *testing.T) {
	peerA, remote := testPeerKey(t), testPeerKey(t)
	srv, _ := newFakeDispatcherServer(t)
	srv.dispatcher = &blockingDispatcher{}
	srv.sendTimeout = 50 * time.Millisecond
	sender := registerSync(t, srv, peerA, newSyncStream(
		&proto.EncryptedMessage{Key: peerA, RemoteKey: remote, Body: []byte("offer")},
	))

	runReader(t, srv, sender)
}

// TestStreamDeliveryBoundsConcurrentDestinations writes to more destinations than a
// stream may deliver to at once, all stuck: a new destination past the bound must be
// refused at once, while destinations that already have a worker still get queued.
func TestStreamDeliveryBoundsConcurrentDestinations(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	running, maxRunning := 0, 0
	deliveries := newStreamDeliveries(context.Background(), time.Minute, func(context.Context, *proto.EncryptedMessage) {
		mu.Lock()
		running++
		maxRunning = max(maxRunning, running)
		mu.Unlock()
		<-release
		mu.Lock()
		running--
		mu.Unlock()
	})
	t.Cleanup(func() {
		close(release)
		deliveries.wait()
	})

	for i := range streamMaxDestinations {
		require.True(t, deliveries.enqueue(&proto.EncryptedMessage{RemoteKey: fmt.Sprintf("peer-%d", i)}))
	}
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return running == streamMaxDestinations
	}, 5*time.Second, 10*time.Millisecond, "every allowed destination must be delivering")

	assert.False(t, deliveries.enqueue(&proto.EncryptedMessage{RemoteKey: "one too many"}),
		"a destination past the bound must be refused without waiting")
	assert.True(t, deliveries.enqueue(&proto.EncryptedMessage{RemoteKey: "peer-0"}),
		"a destination that already has a worker must still be queued")

	// Release deliveries one at a time until a worker retires and frees its slot.
	assert.Eventually(t, func() bool {
		select {
		case release <- struct{}{}:
		default:
		}
		return deliveries.enqueue(&proto.EncryptedMessage{RemoteKey: "after release"})
	}, 5*time.Second, 10*time.Millisecond, "a freed worker must let a new destination in")
	mu.Lock()
	defer mu.Unlock()
	assert.LessOrEqual(t, maxRunning, streamMaxDestinations, "no more destinations than the bound may deliver at once")
}
