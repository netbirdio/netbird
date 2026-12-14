package signalguard

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	signal "github.com/netbirdio/netbird/shared/signal/client"
	sProto "github.com/netbirdio/netbird/shared/signal/proto"
	signalServer "github.com/netbirdio/netbird/signal/server"
)

type delivery struct {
	msg      *sProto.Message
	accepted bool
}

func startSignalExchange(t *testing.T) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv, err := signalServer.NewServer(context.Background(), otel.Meter(""))
	require.NoError(t, err)
	s := grpc.NewServer()
	sProto.RegisterSignalExchangeServer(s, srv)
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)
	return lis.Addr().String()
}

func newSignalClient(t *testing.T, addr string, key wgtypes.Key, opts ...signal.Option) *signal.GrpcClient {
	t.Helper()
	c, err := signal.NewClient(context.Background(), addr, key, false, opts...)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// TestGuard_AcceptsWhatTheSignalClientStamps sends real offers through an in-process
// Signal exchange, so the (boot, seq) the guard sees are the ones the sending client
// stamps and the receiving client decrypts, not bodies built by hand.
func TestGuard_AcceptsWhatTheSignalClientStamps(t *testing.T) {
	addr := startSignalExchange(t)

	senderKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	receiverKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	sender := senderKey.PublicKey().String()

	guard := &Guard{}
	guard.SetPeerVersions([]*mgmProto.RemotePeerConfig{
		{WgPubKey: sender, SignalMessageVersion: int32(sProto.MessageVersion1), PqMlkemMode: mgmProto.PQMLKEMMode_PQMLKEMModePermissive},
	}, true)

	ctx, cancel := context.WithCancel(context.Background())
	receiver := newSignalClient(t, addr, receiverKey)
	deliveries := make(chan delivery, 8)
	received := make(chan struct{})
	// Registered after the client's Close, so it runs first: Receive must have returned
	// before the client closes and before a later test counts global log entries.
	t.Cleanup(func() {
		cancel()
		<-received
	})
	go func() {
		defer close(received)
		_ = receiver.Receive(ctx, func(msg *sProto.Message) error {
			// The client's own liveness probes come back as self-addressed heartbeats.
			if msg.GetBody().GetType() == sProto.Body_HEARTBEAT {
				return nil
			}
			deliveries <- delivery{msg: msg, accepted: guard.Accept(msg)}
			return nil
		})
	}()
	waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Second)
	defer waitCancel()
	receiver.WaitStreamConnected(waitCtx)
	require.NoError(t, waitCtx.Err(), "the receiver must connect to the Signal stream")

	send := func(from *signal.GrpcClient) delivery {
		t.Helper()
		require.NoError(t, from.Send(&sProto.Message{
			Key:       sender,
			RemoteKey: receiverKey.PublicKey().String(),
			Body:      &sProto.Body{Type: sProto.Body_OFFER},
		}))
		select {
		case d := <-deliveries:
			return d
		case <-time.After(10 * time.Second):
			t.Fatal("the offer never reached the receiver")
			return delivery{}
		}
	}

	firstBoot := newSignalClient(t, addr, senderKey, signal.WithBoot(5))
	first := send(firstBoot)
	assert.True(t, first.accepted, "the first stamped offer must be accepted")
	assert.Equal(t, uint64(5), first.msg.GetBody().GetBoot(), "the offer must carry the sender's boot")

	// Signal re-delivering the same ciphertext decrypts to this same body.
	assert.False(t, guard.Accept(first.msg), "a replay of a delivered offer must be dropped")
	assert.True(t, send(firstBoot).accepted, "the next offer of the same boot must be accepted")

	restarted := newSignalClient(t, addr, senderKey, signal.WithBoot(6))
	assert.True(t, send(restarted).accepted, "an offer from a later boot must be accepted")
	assert.False(t, send(firstBoot).accepted, "an offer from an earlier boot must be dropped")

	unstamped := newSignalClient(t, addr, senderKey)
	assert.False(t, send(unstamped).accepted, "an offer without boot and seq from a version 1 peer must be dropped")
}
