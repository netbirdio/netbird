package server

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/shared/signal/proto"
)

// startProbeTestSignal serves a real Signal over gRPC and returns a client for it.
func startProbeTestSignal(t *testing.T) proto.SignalExchangeClient {
	t.Helper()

	srv, err := NewServer(context.Background(), otel.Meter(""))
	require.NoError(t, err)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	gs := grpc.NewServer()
	proto.RegisterSignalExchangeServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return proto.NewSignalExchangeClient(conn)
}

// connectProbePeer opens a registered stream for id, announcing the stream version
// when probe is set.
func connectProbePeer(t *testing.T, client proto.SignalExchangeClient, id string, probe bool) proto.SignalExchange_ConnectStreamClient {
	t.Helper()

	md := metadata.Pairs(proto.HeaderId, id)
	if probe {
		md.Append(proto.HeaderStreamVersion, strconv.Itoa(proto.StreamVersion))
	}
	stream, _ := registerStream(t, client, md, probe)
	return stream
}

// registerStream opens a stream with md and waits for its registration. With
// probe set it writes the registration probe first, as a client of stream version 1
// does, and consumes its echo.
func registerStream(t *testing.T, client proto.SignalExchangeClient, md metadata.MD, probe bool) (proto.SignalExchange_ConnectStreamClient, metadata.MD) {
	t.Helper()

	ctx, cancel := context.WithCancel(metadata.NewOutgoingContext(context.Background(), md))
	t.Cleanup(cancel)

	stream, err := client.ConnectStream(ctx)
	require.NoError(t, err)
	id := md.Get(proto.HeaderId)[0]
	if probe {
		require.NoError(t, stream.Send(&proto.EncryptedMessage{Key: id, RemoteKey: id, Body: []byte("registration")}))
	}
	header, err := stream.Header()
	require.NoError(t, err)
	require.NotEmpty(t, header.Get(proto.HeaderRegistered), "stream must be registered")
	if probe {
		require.Equal(t, []byte("registration"), recvWithin(t, stream).Body, "the registration probe must come back first")
	}
	return stream, header
}

// recvWithin reads one message from stream, failing the test after the deadline.
func recvWithin(t *testing.T, stream proto.SignalExchange_ConnectStreamClient) *proto.EncryptedMessage {
	t.Helper()

	type result struct {
		msg *proto.EncryptedMessage
		err error
	}
	ch := make(chan result, 1)
	go func() {
		msg, err := stream.Recv()
		ch <- result{msg, err}
	}()
	select {
	case r := <-ch:
		require.NoError(t, r.err)
		return r.msg
	case <-time.After(5 * time.Second):
		t.Fatal("no message on the stream")
		return nil
	}
}

// sendMarker delivers a message to id through Send, ending a check: a stream write
// that Signal wrongly passed on would normally arrive before it.
func sendMarker(t *testing.T, client proto.SignalExchangeClient, id string) {
	t.Helper()
	_, err := client.Send(context.Background(), &proto.EncryptedMessage{Key: id, RemoteKey: id, Body: []byte("marker")})
	require.NoError(t, err)
}

// TestConnectStreamEchoesTheRegistrationProbe covers the probe a client writes to
// release a header held by a proxy: it comes back on the stream it was written to.
func TestConnectStreamEchoesTheRegistrationProbe(t *testing.T) {
	peerA := testPeerKey(t)
	client := startProbeTestSignal(t)
	md := metadata.Pairs(proto.HeaderId, peerA, proto.HeaderStreamVersion, strconv.Itoa(proto.StreamVersion))
	ctx, cancel := context.WithCancel(metadata.NewOutgoingContext(context.Background(), md))
	t.Cleanup(cancel)
	stream, err := client.ConnectStream(ctx)
	require.NoError(t, err)

	// The probe goes out before the header arrives: a proxy may hold the header until then.
	require.NoError(t, stream.Send(&proto.EncryptedMessage{Key: peerA, RemoteKey: peerA, Body: []byte("probe")}))
	header, err := stream.Header()
	require.NoError(t, err)
	require.NotEmpty(t, header.Get(proto.HeaderRegistered), "stream must be registered")
	assert.Equal(t, []byte("probe"), recvWithin(t, stream).Body, "the probe must come back on the stream it was written to")
}

// scriptedStream hands out queued messages, then EOF, and records what is sent.
type scriptedStream struct {
	proto.SignalExchange_ConnectStreamServer
	queued []*proto.EncryptedMessage
	reads  int
	sent   []*proto.EncryptedMessage
}

func (s *scriptedStream) Context() context.Context { return context.Background() }

func (s *scriptedStream) Recv() (*proto.EncryptedMessage, error) {
	s.reads++
	if len(s.queued) == 0 {
		return nil, io.EOF
	}
	msg := s.queued[0]
	s.queued = s.queued[1:]
	return msg, nil
}

func (s *scriptedStream) Send(msg *proto.EncryptedMessage) error {
	s.sent = append(s.sent, msg)
	return nil
}

// TestConnectStreamWithoutProbeIgnoresStreamWrites keeps today's behavior for a
// client that did not announce a probe: nothing is read from its stream.
func TestConnectStreamWithoutProbeIgnoresStreamWrites(t *testing.T) {
	peerA := testPeerKey(t)
	client := startProbeTestSignal(t)
	stream := connectProbePeer(t, client, peerA, false)

	require.NoError(t, stream.Send(&proto.EncryptedMessage{Key: peerA, RemoteKey: peerA, Body: []byte("probe")}))
	sendMarker(t, client, peerA)
	assert.Equal(t, []byte("marker"), recvWithin(t, stream).Body, "a stream write must not be echoed")
}

// TestConnectStreamSurvivesClientCloseSend checks the stream keeps delivering when
// the client closes its side before writing the probe.
func TestConnectStreamSurvivesClientCloseSend(t *testing.T) {
	peerA := testPeerKey(t)
	client := startProbeTestSignal(t)
	stream := connectProbePeer(t, client, peerA, true)

	require.NoError(t, stream.CloseSend())
	sendMarker(t, client, peerA)
	assert.Equal(t, []byte("marker"), recvWithin(t, stream).Body, "the stream must still deliver after the client closed its side")
}

// TestClientStreamVersion pins that a missing or malformed version reads as 0, so
// Signal starts no reader for it.
func TestClientStreamVersion(t *testing.T) {
	tests := []struct {
		name   string
		values []string
		want   int
	}{
		{name: "absent", want: 0},
		{name: "current", values: []string{strconv.Itoa(proto.StreamVersion)}, want: proto.StreamVersion},
		{name: "newer client", values: []string{"7"}, want: 7},
		{name: "not a number", values: []string{"yes"}, want: 0},
		{name: "negative", values: []string{"-1"}, want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			md := metadata.MD{}
			for _, v := range tt.values {
				md.Append(proto.HeaderStreamVersion, v)
			}
			ctx := metadata.NewIncomingContext(context.Background(), md)
			assert.Equal(t, tt.want, clientStreamVersion(ctx), "announced stream version")
		})
	}
}

// TestConnectStreamChecksThePeerIDBeforeTheProbe opens version 1 streams with a missing
// or malformed peer ID and writes nothing: Signal must refuse them at once instead of
// holding them until the registration probe times out.
func TestConnectStreamChecksThePeerIDBeforeTheProbe(t *testing.T) {
	tests := []struct {
		name string
		md   metadata.MD
		code codes.Code
	}{
		{name: "missing", md: metadata.Pairs(proto.HeaderStreamVersion, strconv.Itoa(proto.StreamVersion)), code: codes.FailedPrecondition},
		{name: "malformed", md: metadata.Pairs(proto.HeaderId, "not-a-key", proto.HeaderStreamVersion, strconv.Itoa(proto.StreamVersion)), code: codes.InvalidArgument},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := startProbeTestSignal(t)
			ctx, cancel := context.WithCancel(metadata.NewOutgoingContext(context.Background(), tt.md))
			t.Cleanup(cancel)
			stream, err := client.ConnectStream(ctx)
			require.NoError(t, err)

			errs := make(chan error, 1)
			go func() {
				_, err := stream.Recv()
				errs <- err
			}()
			select {
			case err := <-errs:
				assert.Equal(t, tt.code, status.Code(err), "the peer ID must be refused as on a stream without a version")
			case <-time.After(registrationProbeTimeout / 2):
				t.Fatal("a bad peer ID must be refused before the registration probe timeout")
			}
		})
	}
}
