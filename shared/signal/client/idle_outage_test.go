package client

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
	grpcbackoff "google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	sigProto "github.com/netbirdio/netbird/shared/signal/proto"
	"github.com/netbirdio/netbird/signal/server"
)

const (
	outageIdleTimeout  = 500 * time.Millisecond
	outagePollInterval = 10 * time.Millisecond
	outageStepTimeout  = 5 * time.Second
)

type restartableSignalServer struct {
	impl sigProto.SignalExchangeServer
	addr string
	srv  *grpc.Server
}

func newRestartableSignalServer(t *testing.T) *restartableSignalServer {
	t.Helper()

	impl, err := server.NewServer(context.Background(), otel.Meter(""))
	require.NoError(t, err)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	s := &restartableSignalServer{impl: impl, addr: lis.Addr().String()}
	s.serve(lis)
	t.Cleanup(s.stop)

	return s
}

func (s *restartableSignalServer) restart(t *testing.T) {
	t.Helper()

	lis, err := net.Listen("tcp", s.addr)
	require.NoError(t, err, "Signal address should be free to listen on again")
	s.serve(lis)
}

func (s *restartableSignalServer) stop() {
	s.srv.Stop()
}

func (s *restartableSignalServer) serve(lis net.Listener) {
	srv := grpc.NewServer()
	sigProto.RegisterSignalExchangeServer(srv, s.impl)
	s.srv = srv

	go func() {
		_ = srv.Serve(lis)
	}()
}

func TestReceiveReconnectsAfterOutageLongerThanIdleTimeout(t *testing.T) {
	tests := []struct {
		name          string
		cancelledCall bool
	}{
		{name: "after a call started with a cancelled context", cancelledCall: true},
		{name: "without a cancelled call"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			signalServer := newRestartableSignalServer(t)

			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)

			client := newShortIdleSignalClient(ctx, t, signalServer.addr)

			receiveDone := make(chan struct{})
			go func() {
				defer close(receiveDone)
				_ = client.Receive(ctx, func(*sigProto.Message) error { return nil })
			}()
			t.Cleanup(func() {
				cancel()
				<-receiveDone
			})

			require.Eventually(t, client.StreamConnected, outageStepTimeout, outagePollInterval,
				"Signal stream should register before the outage")

			if tc.cancelledCall {
				// grpc-go v1.78 to v1.83 end a call that starts with a cancelled context twice,
				// which leaves the channel's active call count one too low.
				cancelled, cancelCall := context.WithCancel(ctx)
				cancelCall()
				err := client.sendReceiveProbe(cancelled)
				require.Equal(t, codes.Canceled, status.Code(err), "a call with a cancelled context should end as cancelled")
			}

			signalServer.stop()
			require.Eventually(t, func() bool { return !client.StreamConnected() }, outageStepTimeout, outagePollInterval,
				"client should start reconnecting once the server is gone")

			// The status flips right before the stream is reopened; from there the outage has
			// to outlast the idle timeout while that call is pending.
			time.Sleep(3 * outageIdleTimeout)

			signalServer.restart(t)
			if !assert.Eventually(t, client.StreamConnected, outageStepTimeout, outagePollInterval,
				"Signal stream should reconnect once the server is back") {
				t.Fatalf("channel state with the reconnect pending: %s", client.signalConn.GetState())
			}
		})
	}
}

func newShortIdleSignalClient(ctx context.Context, t *testing.T, addr string) *GrpcClient {
	t.Helper()

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)

	client, err := NewClient(ctx, addr, key, false)
	require.NoError(t, err)
	require.NoError(t, client.signalConn.Close())

	// NewClient takes no dial options, so its channel is replaced by one that idles and
	// redials quickly.
	conn, err := grpc.NewClient(addr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithIdleTimeout(outageIdleTimeout),
		grpc.WithConnectParams(grpc.ConnectParams{
			Backoff: grpcbackoff.Config{
				BaseDelay:  50 * time.Millisecond,
				Multiplier: 1.5,
				Jitter:     0.2,
				MaxDelay:   200 * time.Millisecond,
			},
			MinConnectTimeout: time.Second,
		}),
	)
	require.NoError(t, err)
	client.signalConn = conn
	client.realClient = sigProto.NewSignalExchangeClient(conn)
	t.Cleanup(func() { _ = client.Close() })

	return client
}
