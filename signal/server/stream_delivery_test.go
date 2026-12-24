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

// testStreamMaxQueued is a stream budget that fits a few full destination queues,
// small enough not to start thousands of workers in a test.
const testStreamMaxQueued = 4 * streamQueueLength

// TestStreamDeliveryBoundsPendingMessages reproduces a routing peer that reconnects
// and offers to thousands of peers at once: every offer must be queued, each to its
// own destination, until the stream's budget is spent, while a message past it is
// refused at once and a delivery that ends frees room again.
func TestStreamDeliveryBoundsPendingMessages(t *testing.T) {
	release := make(chan struct{})
	deliveries := newStreamDeliveries(context.Background(), "sender", testStreamMaxQueued, time.Minute, func(context.Context, *proto.EncryptedMessage) {
		<-release
	})
	t.Cleanup(func() {
		close(release)
		deliveries.wait()
	})

	for i := range testStreamMaxQueued {
		require.Empty(t, deliveries.enqueue(&proto.EncryptedMessage{RemoteKey: fmt.Sprintf("peer-%d", i)}),
			"offer %d of a burst within the budget must be queued", i)
	}
	assert.Equal(t, labelDropStreamBudget, deliveries.enqueue(&proto.EncryptedMessage{RemoteKey: "one too many"}),
		"a message past the budget must be refused without waiting")
	assert.Equal(t, labelDropStreamBudget, deliveries.enqueue(&proto.EncryptedMessage{RemoteKey: "peer-0"}),
		"the budget covers destinations that already have a worker too")

	release <- struct{}{}
	assert.Eventually(t, func() bool {
		return deliveries.enqueue(&proto.EncryptedMessage{RemoteKey: "after release"}) == ""
	}, 5*time.Second, 10*time.Millisecond, "a finished delivery must free room in the budget")
}

// TestStreamDeliveryReportsEachExhaustionOnce checks that each limit reports its
// first drop only, so a stream stuck at a limit logs once, and reports again once
// the stream drained.
func TestStreamDeliveryReportsEachExhaustionOnce(t *testing.T) {
	release := make(chan struct{})
	deliveries := newStreamDeliveries(context.Background(), "sender", testStreamMaxQueued, time.Minute, func(context.Context, *proto.EncryptedMessage) {
		<-release
	})
	drain := sync.OnceFunc(func() {
		close(release)
		deliveries.wait()
	})
	t.Cleanup(drain)

	// The worker takes the first message and blocks in its delivery; once it did, the
	// queue holds streamQueueLength more.
	require.Empty(t, deliveries.enqueue(&proto.EncryptedMessage{RemoteKey: "stuck"}))
	require.Eventually(t, func() bool {
		deliveries.mu.Lock()
		defer deliveries.mu.Unlock()
		return len(deliveries.queues["stuck"].messages) == 0
	}, 5*time.Second, 10*time.Millisecond, "the worker must take the first message")
	for range streamQueueLength {
		require.Empty(t, deliveries.enqueue(&proto.EncryptedMessage{RemoteKey: "stuck"}))
	}
	reason, first := deliveries.tryEnqueue(&proto.EncryptedMessage{RemoteKey: "stuck"})
	assert.Equal(t, labelDropQueueFull, reason, "a full destination queue drops")
	assert.True(t, first, "the first drop for a full destination must be reported")
	_, first = deliveries.tryEnqueue(&proto.EncryptedMessage{RemoteKey: "stuck"})
	assert.False(t, first, "later drops for the same full destination must not be reported")

	for i := streamQueueLength + 1; i < testStreamMaxQueued; i++ {
		require.Empty(t, deliveries.enqueue(&proto.EncryptedMessage{RemoteKey: fmt.Sprintf("peer-%d", i)}))
	}
	reason, first = deliveries.tryEnqueue(&proto.EncryptedMessage{RemoteKey: "other"})
	assert.Equal(t, labelDropStreamBudget, reason, "a spent budget drops")
	assert.True(t, first, "the first drop past the budget must be reported")
	_, first = deliveries.tryEnqueue(&proto.EncryptedMessage{RemoteKey: "other"})
	assert.False(t, first, "later drops past the budget must not be reported")

	drain()

	deliveries.mu.Lock()
	pending, queues := deliveries.pending, len(deliveries.queues)
	deliveries.mu.Unlock()
	assert.Zero(t, pending, "a drained stream must have nothing pending")
	assert.Zero(t, queues, "a drained stream must have no destination queue left")
	assert.False(t, deliveries.budgetLogged, "a drained stream must report its next exhaustion again")
}

func TestStreamMaxQueuedFromEnv(t *testing.T) {
	cases := []struct {
		name string
		val  string
		want int
	}{
		{name: "unset", val: "", want: streamMaxQueued},
		{name: "set", val: "20000", want: 20000},
		{name: "not a number", val: "lots", want: streamMaxQueued},
		{name: "zero", val: "0", want: streamMaxQueued},
		{name: "negative", val: "-1", want: streamMaxQueued},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(envStreamMaxQueued, tc.val)
			assert.Equal(t, tc.want, streamMaxQueuedFromEnv(), "stream budget for %q", tc.val)
		})
	}
}

// TestStreamDeliveryReportsAFullDestinationAgainOnceItEmptied checks that a
// destination whose worker never retires, because messages keep coming while it
// delivers, still reports a later overflow once its queue emptied in between.
func TestStreamDeliveryReportsAFullDestinationAgainOnceItEmptied(t *testing.T) {
	release := make(chan struct{})
	deliveries := newStreamDeliveries(context.Background(), "sender", testStreamMaxQueued, time.Minute, func(context.Context, *proto.EncryptedMessage) {
		<-release
	})
	t.Cleanup(func() {
		close(release)
		deliveries.wait()
	})
	queueEmpty := func() bool {
		deliveries.mu.Lock()
		defer deliveries.mu.Unlock()
		return len(deliveries.queues["stuck"].messages) == 0
	}

	// The worker takes the first message and blocks; then the queue fills up.
	require.Empty(t, deliveries.enqueue(&proto.EncryptedMessage{RemoteKey: "stuck"}))
	require.Eventually(t, queueEmpty, 5*time.Second, 10*time.Millisecond, "the worker must take the first message")
	for range streamQueueLength {
		require.Empty(t, deliveries.enqueue(&proto.EncryptedMessage{RemoteKey: "stuck"}))
	}
	_, first := deliveries.tryEnqueue(&proto.EncryptedMessage{RemoteKey: "stuck"})
	require.True(t, first, "the first overflow must be reported")

	// Each send ends one delivery; after streamQueueLength of them the worker holds
	// the last queued message and its queue is empty, while it never retired.
	for range streamQueueLength {
		release <- struct{}{}
	}
	require.Eventually(t, queueEmpty, 5*time.Second, 10*time.Millisecond, "the worker must take the last queued message")

	for range streamQueueLength {
		require.Empty(t, deliveries.enqueue(&proto.EncryptedMessage{RemoteKey: "stuck"}))
	}
	reason, first := deliveries.tryEnqueue(&proto.EncryptedMessage{RemoteKey: "stuck"})
	assert.Equal(t, labelDropQueueFull, reason, "the refilled queue drops again")
	assert.True(t, first, "an overflow after the queue emptied must be reported again")
}
