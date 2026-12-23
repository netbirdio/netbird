package client

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"

	"github.com/netbirdio/netbird/client/system"
	"github.com/netbirdio/netbird/shared/alignedhb"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// liveMgmtClient is a Management server whose Sync stream stays open until
// its context ends and delivers what the test pushes.
type liveMgmtClient struct {
	proto.ManagementServiceClient
	t         *testing.T
	serverKey wgtypes.Key
	clientKey wgtypes.Key
	msgs      chan *proto.EncryptedMessage
	health    atomic.Int32
	healthErr error
}

func (m *liveMgmtClient) Sync(ctx context.Context, _ *proto.EncryptedMessage, _ ...grpc.CallOption) (proto.ManagementService_SyncClient, error) {
	return &liveSyncStream{ctx: ctx, msgs: m.msgs}, nil
}

func (m *liveMgmtClient) IsHealthy(context.Context, *proto.Empty, ...grpc.CallOption) (*proto.Empty, error) {
	m.health.Add(1)
	return &proto.Empty{}, m.healthErr
}

func (m *liveMgmtClient) push(resp *proto.SyncResponse) {
	m.t.Helper()
	m.msgs <- encryptedResp(m.t, m.serverKey, m.clientKey, resp)
}

type liveSyncStream struct {
	proto.ManagementService_SyncClient
	ctx  context.Context
	msgs chan *proto.EncryptedMessage
}

func (s *liveSyncStream) Recv() (*proto.EncryptedMessage, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case m := <-s.msgs:
		return m, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

// startSyncStream runs one Sync stream against a liveMgmtClient. ended is
// closed when the stream returns.
func startSyncStream(t *testing.T, handler func(*proto.SyncResponse) error) (server *liveMgmtClient, ended <-chan struct{}) {
	t.Helper()
	clientKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	serverKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)

	server = &liveMgmtClient{
		t:         t,
		serverKey: serverKey,
		clientKey: clientKey,
		msgs:      make(chan *proto.EncryptedMessage, 16),
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &GrpcClient{key: clientKey, ctx: ctx, serverURL: "live.example:443", realClient: server}
	done := make(chan struct{})
	go func() {
		defer close(done)
		info := func(context.Context) *system.Info { return &system.Info{} }
		_ = c.handleSyncStream(ctx, serverKey.PublicKey(), info, handler, &backoff.StopBackOff{})
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return server, done
}

func ignoreUpdates(*proto.SyncResponse) error { return nil }

func stockAnswer() *proto.SyncResponse {
	return &proto.SyncResponse{PeerConfig: &proto.PeerConfig{Address: "100.64.0.1/24"}}
}

func alignedAnswer() *proto.SyncResponse {
	return &proto.SyncResponse{PeerConfig: &proto.PeerConfig{
		AlignedHeartbeat: &proto.AlignedHeartbeatConfig{Enabled: true, PeriodSeconds: 60},
	}}
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// TestStockStreamIsNeverSilent: a stock server sends no heartbeats, so a
// client that asked for them fills the silence itself. A proxy with a 60 s
// idle timeout would otherwise cut the stream between two 70 s gRPC pings.
func TestStockStreamIsNeverSilent(t *testing.T) {
	withAlignedRequest(t, alignedhb.DefaultPeriod, true)
	synctest.Test(t, func(t *testing.T) {
		server, ended := startSyncStream(t, ignoreUpdates)
		server.push(stockAnswer())

		time.Sleep(29 * time.Second)
		assert.Zero(t, server.health.Load(), "no request before 30 s of silence")

		time.Sleep(2 * time.Second)
		assert.EqualValues(t, 1, server.health.Load(), "one request after 30 s of silence")

		time.Sleep(5 * time.Minute)
		assert.EqualValues(t, 11, server.health.Load(), "one request every 30 s")
		assert.False(t, isClosed(ended), "the stream stays open")
	})
}

// TestStockStreamUpdatePostponesCheck: a message from the server is traffic
// too, so the next request waits 30 s from it.
func TestStockStreamUpdatePostponesCheck(t *testing.T) {
	withAlignedRequest(t, alignedhb.DefaultPeriod, true)
	synctest.Test(t, func(t *testing.T) {
		server, _ := startSyncStream(t, ignoreUpdates)
		server.push(stockAnswer())

		time.Sleep(20 * time.Second)
		server.push(stockAnswer())

		time.Sleep(29 * time.Second)
		assert.Zero(t, server.health.Load(), "the update at 20 s postpones the request")
		time.Sleep(2 * time.Second)
		assert.EqualValues(t, 1, server.health.Load(), "the request goes out 30 s after the update")
	})
}

// TestStockStreamSurvivesFailedCheck: an unanswered request is no reason to
// reconnect, that would add load to a slow server.
func TestStockStreamSurvivesFailedCheck(t *testing.T) {
	withAlignedRequest(t, alignedhb.DefaultPeriod, true)
	synctest.Test(t, func(t *testing.T) {
		server, ended := startSyncStream(t, ignoreUpdates)
		server.healthErr = errors.New("unavailable")
		server.push(stockAnswer())

		time.Sleep(95 * time.Second)
		assert.EqualValues(t, 3, server.health.Load(), "a failed request does not stop the next ones")
		assert.False(t, isClosed(ended), "a failed request does not end the stream")
	})
}

// TestNoStockCheckWhenNotNeeded: an aligned stream has its heartbeats, and a
// client that does not ask keeps the 30 s gRPC ping.
func TestNoStockCheckWhenNotNeeded(t *testing.T) {
	tests := map[string]struct {
		asks   bool
		answer *proto.SyncResponse
	}{
		"aligned server":           {asks: true, answer: alignedAnswer()},
		"client that does not ask": {asks: false, answer: stockAnswer()},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			withAlignedRequest(t, alignedhb.DefaultPeriod, tc.asks)
			synctest.Test(t, func(t *testing.T) {
				server, _ := startSyncStream(t, ignoreUpdates)
				server.push(tc.answer)

				time.Sleep(10 * time.Minute)
				assert.Zero(t, server.health.Load(), "no request goes out")
			})
		})
	}
}
