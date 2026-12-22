package client

import (
	"context"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/netbirdio/netbird/client/hbwatch"
	"github.com/netbirdio/netbird/client/system"
	"github.com/netbirdio/netbird/encryption"
	"github.com/netbirdio/netbird/shared/alignedhb"
	"github.com/netbirdio/netbird/shared/management/proto"
)

func withAlignedRequest(t *testing.T, period time.Duration, ok bool) {
	t.Helper()
	prev := alignedRequest
	alignedRequest = func() (time.Duration, bool) { return period, ok }
	t.Cleanup(func() { alignedRequest = prev })
}

func lazyMgmtConn(t *testing.T) *grpc.ClientConn {
	t.Helper()
	cc, err := grpc.NewClient("passthrough:///test", grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = cc.Close() })
	return cc
}

type fakeSyncStream struct {
	proto.ManagementService_SyncClient
	msgs []*proto.EncryptedMessage
	idx  int
}

func (s *fakeSyncStream) Recv() (*proto.EncryptedMessage, error) {
	if s.idx >= len(s.msgs) {
		return nil, io.EOF
	}
	m := s.msgs[s.idx]
	s.idx++
	return m, nil
}

type fakeMgmtClient struct {
	proto.ManagementServiceClient
	stream proto.ManagementService_SyncClient
	gotReq *proto.EncryptedMessage
}

func (f *fakeMgmtClient) Sync(_ context.Context, req *proto.EncryptedMessage, _ ...grpc.CallOption) (proto.ManagementService_SyncClient, error) {
	f.gotReq = req
	return f.stream, nil
}

func encryptedResp(t *testing.T, serverKey, clientKey wgtypes.Key, resp *proto.SyncResponse) *proto.EncryptedMessage {
	t.Helper()
	body, err := encryption.EncryptMessage(serverKey.PublicKey(), clientKey, resp)
	require.NoError(t, err)
	return &proto.EncryptedMessage{WgPubKey: serverKey.PublicKey().String(), Body: body}
}

func newAlignedTestClient(t *testing.T, stream proto.ManagementService_SyncClient) (*GrpcClient, wgtypes.Key, wgtypes.Key) {
	t.Helper()
	clientKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	serverKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	c := &GrpcClient{key: clientKey, ctx: context.Background(), serverURL: "aligned-test.example:443"}
	c.conn = lazyMgmtConn(t)
	c.realClient = &fakeMgmtClient{stream: stream}
	return c, clientKey, serverKey
}

func TestPeerCapabilitiesAlignedOnlyWhenAsking(t *testing.T) {
	withAlignedRequest(t, 0, false)
	assert.NotContains(t, peerCapabilities(system.Info{}), proto.PeerCapability_PeerCapabilityAlignedHeartbeat)

	withAlignedRequest(t, alignedhb.DefaultPeriod, true)
	assert.Contains(t, peerCapabilities(system.Info{}), proto.PeerCapability_PeerCapabilityAlignedHeartbeat,
		"a mobile client sends the capability")
}

func TestSyncRequestCarriesPeriod(t *testing.T) {
	withAlignedRequest(t, alignedhb.DefaultPeriod, true)
	stream := &fakeSyncStream{}
	c, clientKey, serverKey := newAlignedTestClient(t, stream)
	fake := c.realClient.(*fakeMgmtClient)

	got, err := c.connectToSyncStream(context.Background(), serverKey.PublicKey(), &system.Info{})
	require.NoError(t, err)
	assert.Same(t, stream, got)

	req := &proto.SyncRequest{}
	require.NoError(t, encryption.DecryptMessage(clientKey.PublicKey(), serverKey, fake.gotReq.Body, req))
	assert.Equal(t, uint32(60), req.GetAlignedHeartbeat().GetPeriodSeconds())
}

func TestReceiveAlignedAnswerAndHeartbeat(t *testing.T) {
	withAlignedRequest(t, alignedhb.DefaultPeriod, true)
	serverKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	clientKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)

	addr := "aligned-answer.example:443"

	w := hbwatch.New(wallClock{}, time.Minute)
	t.Cleanup(hbwatch.SetDefault(w))
	w.Register(hbwatch.Management, hbwatch.Registration{Addr: addr})

	// A response without a peer config decides nothing: the answer is read
	// from the first response that carries one.
	noPeerConfig := &proto.SyncResponse{Checks: []*proto.Checks{}}
	first := &proto.SyncResponse{PeerConfig: &proto.PeerConfig{
		AlignedHeartbeat: &proto.AlignedHeartbeatConfig{Enabled: true, PeriodSeconds: 10},
	}}
	heartbeat := &proto.SyncResponse{Heartbeat: &proto.Heartbeat{}}
	update := &proto.SyncResponse{PeerConfig: &proto.PeerConfig{Address: "100.64.0.1/24"}}
	stream := &fakeSyncStream{msgs: []*proto.EncryptedMessage{
		encryptedResp(t, serverKey, clientKey, noPeerConfig),
		encryptedResp(t, serverKey, clientKey, first),
		encryptedResp(t, serverKey, clientKey, heartbeat),
		encryptedResp(t, serverKey, clientKey, update),
	}}

	c := &GrpcClient{key: clientKey, ctx: context.Background(), serverURL: addr}
	c.conn = lazyMgmtConn(t)
	c.realClient = &fakeMgmtClient{stream: stream}

	var handled []*proto.SyncResponse
	err = c.receiveUpdatesEvents(stream, serverKey.PublicKey(), func(msg *proto.SyncResponse) error {
		handled = append(handled, msg)
		return nil
	})
	assert.ErrorIs(t, err, io.EOF)
	assert.Len(t, handled, 3, "the heartbeat never reaches the handler")
	assert.Equal(t, alignedhb.MinPeriod, c.getAlignedPeriod(), "the answer period is clamped")

	snap := w.Snapshot()
	require.Len(t, snap.Streams, 1)
	assert.True(t, snap.Streams[0].Aligned, "the heartbeat reaches hbwatch")
	assert.Equal(t, alignedhb.MinPeriod, snap.Streams[0].Period)
}

// TestAlignedAnswerConfirmsPeriodBeforeHeartbeat checks that the aligned
// answer alone hands the period to hbwatch: the stream registered before the
// answer, and the wake check must judge it before its first heartbeat.
func TestAlignedAnswerConfirmsPeriodBeforeHeartbeat(t *testing.T) {
	withAlignedRequest(t, alignedhb.DefaultPeriod, true)
	serverKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	clientKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)

	addr := "aligned-confirm.example:443"

	w := hbwatch.New(wallClock{}, time.Minute)
	t.Cleanup(hbwatch.SetDefault(w))
	w.Register(hbwatch.Management, hbwatch.Registration{Addr: addr})

	first := &proto.SyncResponse{PeerConfig: &proto.PeerConfig{
		AlignedHeartbeat: &proto.AlignedHeartbeatConfig{Enabled: true, PeriodSeconds: 60},
	}}
	stream := &fakeSyncStream{msgs: []*proto.EncryptedMessage{encryptedResp(t, serverKey, clientKey, first)}}
	c := &GrpcClient{key: clientKey, ctx: context.Background(), serverURL: addr}
	c.conn = lazyMgmtConn(t)
	c.realClient = &fakeMgmtClient{stream: stream}

	err = c.receiveUpdatesEvents(stream, serverKey.PublicKey(), func(*proto.SyncResponse) error { return nil })
	assert.ErrorIs(t, err, io.EOF)

	snap := w.Snapshot()
	require.Len(t, snap.Streams, 1)
	assert.Equal(t, time.Minute, snap.Streams[0].Period, "the answer confirms the period to hbwatch")
	assert.False(t, snap.Streams[0].Aligned, "no heartbeat came yet")
}

type wallClock struct{}

func (wallClock) Now() time.Time                      { return time.Now() }
func (wallClock) AfterFunc(d time.Duration, f func()) { time.AfterFunc(d, f) }

// TestReceiveStockAnswerKeepsConnection: a client that asks reads a stock
// answer and keeps the connection it has. A redial would make Management
// compute the network map a second time.
func TestReceiveStockAnswerKeepsConnection(t *testing.T) {
	withAlignedRequest(t, alignedhb.DefaultPeriod, true)
	serverKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	clientKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)

	first := &proto.SyncResponse{PeerConfig: &proto.PeerConfig{Address: "100.64.0.1/24"}}
	stream := &fakeSyncStream{msgs: []*proto.EncryptedMessage{
		encryptedResp(t, serverKey, clientKey, first),
	}}

	c := &GrpcClient{key: clientKey, ctx: context.Background(), serverURL: "stock-answer.example:443"}
	conn := lazyMgmtConn(t)
	c.conn = conn
	c.realClient = &fakeMgmtClient{stream: stream}

	var handled int
	err = c.receiveUpdatesEvents(stream, serverKey.PublicKey(), func(*proto.SyncResponse) error {
		handled++
		return nil
	})
	assert.ErrorIs(t, err, io.EOF)
	assert.Equal(t, 1, handled, "the stock answer reaches the handler once")
	assert.Zero(t, c.getAlignedPeriod(), "the stream runs stock")
	assert.Same(t, conn, c.conn, "the connection stays")
	assert.NotEqual(t, connectivity.Shutdown, conn.GetState(), "the connection is not closed")
}

// signalHeartbeats feeds hbwatch the heartbeats of a live Signal stream for
// n periods. Its ticks are what finds a silent Management stream stale.
func signalHeartbeats(w *hbwatch.Watcher, n int) {
	for range n {
		w.Seen(hbwatch.Signal, time.Minute)
		time.Sleep(time.Minute)
	}
}

// TestSlowUpdateKeepsStream: while an update is applied the receive loop
// reads no heartbeats, so hbwatch finds the healthy stream stale. It must not
// be cancelled, and it must go on once the update is done.
func TestSlowUpdateKeepsStream(t *testing.T) {
	withAlignedRequest(t, alignedhb.DefaultPeriod, true)
	synctest.Test(t, func(t *testing.T) {
		w := hbwatch.New(wallClock{}, time.Minute)
		t.Cleanup(hbwatch.SetDefault(w))
		w.Register(hbwatch.Signal, hbwatch.Registration{AlignedPeriod: time.Minute})

		const slow = "100.64.0.9/24"
		var handled atomic.Int32
		server, ended := startSyncStream(t, func(msg *proto.SyncResponse) error {
			if msg.GetPeerConfig().GetAddress() == slow {
				time.Sleep(5 * time.Minute)
			}
			handled.Add(1)
			return nil
		})
		server.push(alignedAnswer())
		server.push(&proto.SyncResponse{Heartbeat: &proto.Heartbeat{}})
		synctest.Wait()

		server.push(&proto.SyncResponse{PeerConfig: &proto.PeerConfig{Address: slow}})
		for range 6 {
			server.push(&proto.SyncResponse{Heartbeat: &proto.Heartbeat{}})
			signalHeartbeats(w, 1)
		}
		synctest.Wait()
		require.False(t, isClosed(ended), "a stream busy with an update must not be cancelled")

		server.push(stockAnswer())
		synctest.Wait()
		assert.EqualValues(t, 3, handled.Load(), "the stream delivers updates after the slow one")
	})
}

// TestSilentAlignedStreamReconnects: the guard for slow updates must not hide
// a stream that is really silent.
func TestSilentAlignedStreamReconnects(t *testing.T) {
	withAlignedRequest(t, alignedhb.DefaultPeriod, true)
	synctest.Test(t, func(t *testing.T) {
		w := hbwatch.New(wallClock{}, time.Minute)
		t.Cleanup(hbwatch.SetDefault(w))
		w.Register(hbwatch.Signal, hbwatch.Registration{AlignedPeriod: time.Minute})

		server, ended := startSyncStream(t, ignoreUpdates)
		server.push(alignedAnswer())
		server.push(&proto.SyncResponse{Heartbeat: &proto.Heartbeat{}})
		synctest.Wait()

		signalHeartbeats(w, 4)
		assert.True(t, isClosed(ended), "a silent stream is cancelled so the client reconnects")
	})
}
