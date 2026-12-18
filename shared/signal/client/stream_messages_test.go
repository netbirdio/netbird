package client

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	sigProto "github.com/netbirdio/netbird/shared/signal/proto"
	"github.com/netbirdio/netbird/signal/server"
)

// messagePeer is a client connected to a test Signal that records the payloads it
// receives from other peers.
type messagePeer struct {
	client *GrpcClient
	key    wgtypes.Key
	mu     sync.Mutex
	got    []string
}

func (p *messagePeer) received() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.got...)
}

// connectMessagePeer connects a client to addr and waits until its stream is up.
func connectMessagePeer(t *testing.T, addr string) *messagePeer {
	t.Helper()
	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	client, err := NewClient(ctx, addr, key, false)
	require.NoError(t, err)
	p := &messagePeer{client: client, key: key}

	// Stop Receive before Close runs (cleanups are LIFO), so the two never overlap.
	t.Cleanup(func() { _ = client.Close() })
	receiveDone := make(chan struct{})
	go func() {
		defer close(receiveDone)
		_ = client.Receive(ctx, func(msg *sigProto.Message) error {
			if msg.GetBody().GetType() == sigProto.Body_HEARTBEAT {
				return nil
			}
			p.mu.Lock()
			p.got = append(p.got, msg.GetBody().GetPayload())
			p.mu.Unlock()
			return nil
		})
	}()
	t.Cleanup(func() {
		cancel()
		<-receiveDone
	})

	waitCtx, waitCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer waitCancel()
	client.WaitStreamConnected(waitCtx)
	require.True(t, client.StreamConnected(), "the stream must connect")
	return p
}

// exchangeOffer sends an offer from a new peer to another one through srv and
// asserts it arrives.
func exchangeOffer(t *testing.T, srv *probeTestSignal) {
	t.Helper()
	addr := serveTestSignalExchange(t, srv)
	a, b := connectMessagePeer(t, addr), connectMessagePeer(t, addr)

	require.NoError(t, a.client.Send(&sigProto.Message{
		Key:       a.key.PublicKey().String(),
		RemoteKey: b.key.PublicKey().String(),
		Body:      &sigProto.Body{Type: sigProto.Body_OFFER, Payload: "offer"},
	}))
	assert.Eventually(t, func() bool { return len(b.received()) == 1 }, 10*time.Second, 20*time.Millisecond,
		"the offer must reach the other peer")
	assert.Equal(t, []string{"offer"}, b.received(), "the offer must arrive once")
}

// TestSendWritesOnTheStreamWhenSignalSpeaksIt drops every unary Send, so the offer
// can only arrive if the client wrote it on its stream.
func TestSendWritesOnTheStreamWhenSignalSpeaksIt(t *testing.T) {
	realServer, err := server.NewServer(context.Background(), otel.Meter(""))
	require.NoError(t, err)
	exchangeOffer(t, &probeTestSignal{Server: realServer, dropSend: true})
}

// TestSendUsesSendWithoutStreamVersion keeps a new client working with a Signal that
// does not confirm the stream version: the offer goes through Send.
func TestSendUsesSendWithoutStreamVersion(t *testing.T) {
	realServer, err := server.NewServer(context.Background(), otel.Meter(""))
	require.NoError(t, err)
	exchangeOffer(t, &probeTestSignal{Server: realServer, hideStreamEcho: true})
}

// stuckClientStream never completes a write until released or cancelled, as a
// stream held by flow control would.
type stuckClientStream struct {
	sigProto.SignalExchange_ConnectStreamClient
	release   chan struct{}
	cancelled chan struct{}
	inFlight  atomic.Int32
}

func (s *stuckClientStream) Send(*sigProto.EncryptedMessage) error {
	s.inFlight.Add(1)
	defer s.inFlight.Add(-1)
	select {
	case <-s.release:
		return nil
	case <-s.cancelled:
		return context.Canceled
	}
}

// TestSendFallsBackToSendWhenTheStreamWriteIsStuck covers a stream write that does
// not complete: the message must still arrive through Send, and later messages must
// skip the stuck stream instead of waiting the same timeout again. The stuck write
// must be over before the fallback, or a late release would deliver a second copy.
func TestSendFallsBackToSendWhenTheStreamWriteIsStuck(t *testing.T) {
	realServer, err := server.NewServer(context.Background(), otel.Meter(""))
	require.NoError(t, err)
	addr := serveTestSignalExchange(t, &probeTestSignal{Server: realServer})
	a, b := connectMessagePeer(t, addr), connectMessagePeer(t, addr)

	stuck := &stuckClientStream{release: make(chan struct{}), cancelled: make(chan struct{})}
	t.Cleanup(func() { close(stuck.release) })
	var cancelOnce sync.Once
	a.client.setMessageStream(&registeredStream{
		SignalExchange_ConnectStreamClient: stuck,
		version:                            1,
		cancel:                             func() { cancelOnce.Do(func() { close(stuck.cancelled) }) },
	})
	a.client.streamWriteTimeout = 50 * time.Millisecond

	bodies := []struct {
		kind    sigProto.Body_Type
		payload string
	}{{sigProto.Body_OFFER, "offer"}, {sigProto.Body_CANDIDATE, "candidate"}}
	for _, body := range bodies {
		require.NoError(t, a.client.Send(&sigProto.Message{
			Key:       a.key.PublicKey().String(),
			RemoteKey: b.key.PublicKey().String(),
			Body:      &sigProto.Body{Type: body.kind, Payload: body.payload},
		}))
		assert.Zero(t, stuck.inFlight.Load(), "the stuck write must be over once Send returns")
	}
	assert.Nil(t, a.client.currentMessageStream(), "a stuck stream must stop carrying messages")
	assert.Eventually(t, func() bool { return len(b.received()) == 2 }, 10*time.Second, 20*time.Millisecond,
		"both messages must arrive through Send")
	assert.Equal(t, []string{"offer", "candidate"}, b.received(), "the fallback must keep the order")
}
