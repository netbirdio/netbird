package client

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/flow/proto"
	"github.com/netbirdio/netbird/shared/alignedhb"
)

const streamTestTimeout = 5 * time.Second

func TestReceive_AlignedHeartbeatIsAnswered(t *testing.T) {
	// Mobile builds dial a bare TCP connection; the desktop dialer wraps it in
	// a type the keepalive cannot see through.
	t.Setenv("NB_DISABLE_CUSTOM_ROUTING", "true")
	receiver := startFakeReceiver(t, 60)
	client, handled := startAlignedClient(t, receiver.url, askingFor(alignedhb.DefaultPeriod))

	initiator := within(t, receiver.initiators, "the initiator")
	assert.Equal(t, uint32(60), initiator.GetAlignedHeartbeat().GetPeriodSeconds())
	assert.Equal(t, testPublicKey, initiator.GetPublicKey())

	require.Eventually(t, func() bool { return client.AlignedPeriod() == time.Minute },
		streamTestTimeout, 10*time.Millisecond, "the receiver confirmed the period")
	assert.Equal(t, time.Minute, client.aligned.keepAlive.Applied(), "the TCP keepalive follows the period")

	for i := range 3 {
		receiver.toClient <- &proto.FlowEventAck{Heartbeat: &proto.Heartbeat{}}

		answer := within(t, receiver.received, "the heartbeat answer")
		assert.NotNil(t, answer.GetHeartbeat(), "heartbeat %d is answered", i)
		assert.False(t, answer.GetIsInitiator())
		assert.Empty(t, answer.GetEventId(), "the answer carries no event")
		assert.Empty(t, answer.GetPublicKey(), "the answer carries no event")

		within(t, client.Heartbeats(), "the heartbeat signal")
	}

	receiver.toClient <- &proto.FlowEventAck{EventId: []byte("event")}
	first := within(t, handled, "the event ack")
	assert.Equal(t, []byte("event"), first.GetEventId(), "the initiator ack and the heartbeats never reach the ack handler")
}

func TestReceive_HeartbeatOnStockStreamIsIgnored(t *testing.T) {
	tests := []struct {
		name    string
		answer  uint32
		request func() (time.Duration, bool)
	}{
		{name: "receiver answers stock", answer: 0, request: askingFor(alignedhb.DefaultPeriod)},
		{name: "client does not ask", answer: 60, request: notAsking},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			receiver := startFakeReceiver(t, tc.answer)
			client, handled := startAlignedClient(t, receiver.url, tc.request)
			within(t, receiver.initiators, "the initiator")

			receiver.toClient <- &proto.FlowEventAck{Heartbeat: &proto.Heartbeat{}}
			assertStockStream(t, client, receiver, handled)
		})
	}
}

func TestReceive_ReconnectToStockReceiverDropsThePeriod(t *testing.T) {
	receiver := startFakeReceiver(t, 60)
	client, handled := startAlignedClient(t, receiver.url, askingFor(alignedhb.DefaultPeriod))
	within(t, receiver.initiators, "the first initiator")
	require.Eventually(t, func() bool { return client.AlignedPeriod() == time.Minute },
		streamTestTimeout, 10*time.Millisecond, "the receiver confirmed the period")

	receiver.answer.Store(0)
	receiver.closeStream <- struct{}{}

	second := within(t, receiver.initiators, "the initiator of the new stream")
	assert.Equal(t, uint32(60), second.GetAlignedHeartbeat().GetPeriodSeconds(), "the new stream asks again")

	receiver.toClient <- &proto.FlowEventAck{Heartbeat: &proto.Heartbeat{}}
	assertStockStream(t, client, receiver, handled)
}

func TestReceive_BlockedSendNeverStopsTheReceiveLoop(t *testing.T) {
	receiver := startFakeReceiver(t, 60)
	client, handled := startAlignedClient(t, receiver.url, askingFor(alignedhb.DefaultPeriod))
	within(t, receiver.initiators, "the initiator")
	require.Eventually(t, func() bool { return client.AlignedPeriod() == time.Minute },
		streamTestTimeout, 10*time.Millisecond, "the receiver confirmed the period")

	// A send blocked on a full stream holds the send lock, and only the acks
	// the receive loop reads free the stream.
	client.mu.Lock()
	receiver.toClient <- &proto.FlowEventAck{Heartbeat: &proto.Heartbeat{}}
	receiver.toClient <- &proto.FlowEventAck{EventId: []byte("event")}
	var acked *proto.FlowEventAck
	select {
	case acked = <-handled:
	case <-time.After(streamTestTimeout):
	}
	client.mu.Unlock()

	require.NotNil(t, acked, "the ack behind the heartbeat is read while the send lock is held")
	assert.Equal(t, []byte("event"), acked.GetEventId())
	answer := within(t, receiver.received, "the heartbeat answer once the lock is free")
	assert.NotNil(t, answer.GetHeartbeat())
	within(t, client.Heartbeats(), "the heartbeat signal")
}

func TestReceive_EndedStreamDropsThePeriod(t *testing.T) {
	receiver := startFakeReceiver(t, 60)
	client, err := NewClient(receiver.url, "test-payload", "test-signature", time.Second, WithAlignedHeartbeat(testPublicKey))
	require.NoError(t, err)
	client.aligned.request = askingFor(alignedhb.DefaultPeriod)

	received := make(chan error, 1)
	go func() {
		received <- client.Receive(context.Background(), time.Second, func(*proto.FlowEventAck) error { return nil })
	}()
	within(t, receiver.initiators, "the initiator")
	require.Eventually(t, func() bool { return client.AlignedPeriod() == time.Minute },
		streamTestTimeout, 10*time.Millisecond, "the receiver confirmed the period")

	require.NoError(t, client.Close())
	_ = within(t, received, "Receive to return after Close")

	assert.Zero(t, client.AlignedPeriod(), "no stream is open")
}

func TestAnswerHeartbeat_EndedStreamNeverAnswersOnTheNext(t *testing.T) {
	receiver := startFakeReceiver(t, 60)
	client, _ := startAlignedClient(t, receiver.url, askingFor(alignedhb.DefaultPeriod))
	within(t, receiver.initiators, "the first initiator")
	require.Eventually(t, func() bool { return client.AlignedPeriod() == time.Minute },
		streamTestTimeout, 10*time.Millisecond, "the receiver confirmed the period")
	client.mu.Lock()
	ended := client.stream
	client.mu.Unlock()

	receiver.closeStream <- struct{}{}
	within(t, receiver.initiators, "the initiator of the new stream")
	require.Eventually(t, func() bool { return client.AlignedPeriod() == time.Minute },
		streamTestTimeout, 10*time.Millisecond, "the new stream is confirmed")

	// The answer to a heartbeat read on the ended stream goes out late.
	client.answerHeartbeat(ended)

	require.NoError(t, client.Send(&proto.FlowEvent{EventId: []byte("marker")}))
	next := within(t, receiver.received, "the marker")
	assert.Equal(t, []byte("marker"), next.GetEventId(), "the late answer never reaches the new stream")
}

// assertStockStream checks that the client runs the current stream stock and
// left the heartbeat the receiver sent before unanswered and unsignalled.
func assertStockStream(t *testing.T, client *GRPCClient, receiver *fakeReceiver, handled <-chan *proto.FlowEventAck) {
	t.Helper()

	// The stream keeps its order: the heartbeat is handled once the marker
	// reaches the ack handler.
	receiver.toClient <- &proto.FlowEventAck{EventId: []byte("marker")}
	first := within(t, handled, "the marker ack")
	assert.Equal(t, []byte("marker"), first.GetEventId(), "the heartbeat never reaches the ack handler")
	assert.Zero(t, client.AlignedPeriod(), "the stream runs stock")

	// An answer would have been sent before the marker was handled.
	require.NoError(t, client.Send(&proto.FlowEvent{EventId: []byte("after")}))
	next := within(t, receiver.received, "the event sent after the marker")
	assert.Equal(t, []byte("after"), next.GetEventId(), "a heartbeat on a stock stream is not answered")

	select {
	case <-client.Heartbeats():
		t.Error("a heartbeat on a stock stream is not signalled")
	default:
	}
}

// startAlignedClient starts receiving on a client with the test key and the
// given request. It returns the acks passed to the ack handler.
func startAlignedClient(t *testing.T, url string, request func() (time.Duration, bool)) (*GRPCClient, <-chan *proto.FlowEventAck) {
	t.Helper()

	client, err := NewClient(url, "test-payload", "test-signature", time.Second, WithAlignedHeartbeat(testPublicKey))
	require.NoError(t, err)
	client.aligned.request = request

	handled := make(chan *proto.FlowEventAck, 10)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		err := client.Receive(ctx, time.Second, func(ack *proto.FlowEventAck) error {
			handled <- ack
			return nil
		})
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, ErrClientClosed) {
			t.Logf("receive: %v", err)
		}
	}()

	t.Cleanup(func() {
		cancel()
		assert.NoError(t, client.Close())
		select {
		case <-done:
		case <-time.After(streamTestTimeout):
			t.Error("Receive did not return after Close")
		}
	})
	return client, handled
}

// fakeReceiver is a flow receiver that answers the initiator with a set
// period, 0 for stock, and sends what the test puts on toClient.
type fakeReceiver struct {
	proto.UnimplementedFlowServiceServer

	url         string
	answer      atomic.Uint32
	initiators  chan *proto.FlowEvent
	received    chan *proto.FlowEvent
	toClient    chan *proto.FlowEventAck
	closeStream chan struct{}
}

func startFakeReceiver(t *testing.T, answer uint32) *fakeReceiver {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	receiver := &fakeReceiver{
		url:         "http://" + listener.Addr().String(),
		initiators:  make(chan *proto.FlowEvent, 10),
		received:    make(chan *proto.FlowEvent, 10),
		toClient:    make(chan *proto.FlowEventAck, 10),
		closeStream: make(chan struct{}, 1),
	}
	receiver.answer.Store(answer)

	server := grpc.NewServer()
	proto.RegisterFlowServiceServer(server, receiver)
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Logf("serve: %v", err)
		}
	}()
	t.Cleanup(server.Stop)

	return receiver
}

func (r *fakeReceiver) Events(stream proto.FlowService_EventsServer) error {
	initiator, err := stream.Recv()
	if err != nil {
		return err
	}
	r.initiators <- initiator

	ack := &proto.FlowEventAck{IsInitiator: true}
	if period := r.answer.Load(); period > 0 {
		ack.AlignedHeartbeat = &proto.AlignedHeartbeatConfig{PeriodSeconds: period}
	}
	if err := stream.Send(ack); err != nil {
		return err
	}

	ctx := stream.Context()
	go func() {
		for {
			event, err := stream.Recv()
			if err != nil {
				return
			}
			select {
			case r.received <- event:
			case <-ctx.Done():
				return
			}
		}
	}()

	for {
		select {
		case ack := <-r.toClient:
			if err := stream.Send(ack); err != nil {
				return err
			}
		case <-r.closeStream:
			return status.Error(codes.Unavailable, "receiver closes the stream")
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func within[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(streamTestTimeout):
		t.Fatalf("timeout waiting for %s", what)
	}
	var zero T
	return zero
}
