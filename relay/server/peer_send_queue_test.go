package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/netbirdio/netbird/relay/metrics"
	"github.com/netbirdio/netbird/relay/server/store"
	"github.com/netbirdio/netbird/shared/relay/auth/allow"
	"github.com/netbirdio/netbird/shared/relay/messages"
)

// sendQueueTestPeer is a destination peer whose writer is not running, so the test decides
// when queued messages are taken and the queue state is deterministic.
type sendQueueTestPeer struct {
	*Peer
	conn   *scriptedConn
	reader *sdkmetric.ManualReader
}

func newSendQueueTestPeer(t *testing.T, cfg SendQueueConfig) sendQueueTestPeer {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	m, err := metrics.NewMetrics(ctx, sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test"))
	require.NoError(t, err)

	conn := newScriptedConn()
	peer := NewPeer(m, messages.HashID("destination"), messages.CurrentProtocolVersion, conn, store.NewStore(), store.NewPeerNotifier(), cfg)
	t.Cleanup(peer.Close)
	return sendQueueTestPeer{Peer: peer, conn: conn, reader: reader}
}

// enqueue queues a transport message in a pooled buffer, as the sender's read loop hands it over.
func (p sendQueueTestPeer) enqueue(t *testing.T, payload string) {
	t.Helper()
	msg, err := messages.MarshalTransportMsg(messages.CurrentProtocolVersion, p.id, []byte(payload))
	require.NoError(t, err)
	bufPtr := msgBufPool.Get().(*[]byte)
	n := copy((*bufPtr)[:bufferSize], msg)
	*bufPtr = (*bufPtr)[:n]
	p.enqueueTransport(bufPtr)
}

// dropped returns relay_transport_dropped_total by reason.
func (p sendQueueTestPeer) dropped(t *testing.T) map[metrics.DropReason]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, p.reader.Collect(context.Background(), &rm))
	out := map[metrics.DropReason]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "relay_transport_dropped_total" {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			require.True(t, ok, "relay_transport_dropped_total must be an int64 counter")
			for _, dp := range sum.DataPoints {
				reason, _ := dp.Attributes.Value("reason")
				out[metrics.DropReason(reason.AsString())] = dp.Value
			}
		}
	}
	return out
}

func payloadOf(t *testing.T, frame []byte) string {
	t.Helper()
	_, payload, err := messages.UnmarshalTransportMsg(frame)
	require.NoError(t, err)
	return string(payload)
}

func TestPeer_SendQueueSize(t *testing.T) {
	for name, tc := range map[string]struct {
		size int
		want int
	}{
		"unset uses the default": {size: 0, want: DefaultSendQueueSize},
		"configured":             {size: 4, want: 4},
	} {
		t.Run(name, func(t *testing.T) {
			p := newSendQueueTestPeer(t, SendQueueConfig{Size: tc.size})
			assert.Equal(t, tc.want, cap(p.sendQueue), "the send queue must hold the configured number of messages")
		})
	}
}

func TestPeer_FullSendQueueDropsOldestAndCountsIt(t *testing.T) {
	p := newSendQueueTestPeer(t, SendQueueConfig{Size: 4})

	for _, payload := range []string{"m0", "m1", "m2", "m3", "m4", "m5"} {
		p.enqueue(t, payload)
	}

	require.Len(t, p.sendQueue, 4, "the queue must stay at its configured size")
	for len(p.sendQueue) > 0 {
		require.NoError(t, p.sendQueued(context.Background(), <-p.sendQueue))
	}
	var got []string
	for _, frame := range p.conn.frames() {
		got = append(got, payloadOf(t, frame))
	}
	assert.Equal(t, []string{"m2", "m3", "m4", "m5"}, got, "the oldest messages must make room for the new ones")
	assert.Equal(t, map[metrics.DropReason]int64{metrics.DropReasonQueueFull: 2}, p.dropped(t), "each message dropped from a full queue must be counted")
}

func TestPeer_MaxDelayDropsStaleMessage(t *testing.T) {
	p := newSendQueueTestPeer(t, SendQueueConfig{MaxDelay: 100 * time.Millisecond})
	p.enqueue(t, "stale")
	p.enqueue(t, "fresh")

	// Backdate the first message instead of sleeping, so the test does not depend on timing.
	stale := <-p.sendQueue
	require.False(t, stale.enqueued.IsZero(), "a message must be stamped when a max delay is set")
	stale.enqueued = time.Now().Add(-time.Second)
	require.NoError(t, p.sendQueued(context.Background(), stale))
	require.NoError(t, p.sendQueued(context.Background(), <-p.sendQueue))

	frames := p.conn.frames()
	require.Len(t, frames, 1, "only the message within the max delay may be written")
	assert.Equal(t, "fresh", payloadOf(t, frames[0]), "the message within the max delay must be written")
	assert.Equal(t, map[metrics.DropReason]int64{metrics.DropReasonStale: 1}, p.dropped(t), "the stale drop must be counted")
}

func TestPeer_NoMaxDelayKeepsOldMessages(t *testing.T) {
	p := newSendQueueTestPeer(t, SendQueueConfig{})
	p.enqueue(t, "old")

	qm := <-p.sendQueue
	assert.True(t, qm.enqueued.IsZero(), "without a max delay the queue must not read the clock")
	require.NoError(t, p.sendQueued(context.Background(), qm))

	frames := p.conn.frames()
	require.Len(t, frames, 1, "without a max delay every dequeued message must be written")
	assert.Equal(t, "old", payloadOf(t, frames[0]), "the payload must be preserved")
	assert.Empty(t, p.dropped(t), "nothing may be dropped")
}

func TestRelay_PassesSendQueueConfigToPeers(t *testing.T) {
	cfg := SendQueueConfig{Size: 4, MaxDelay: 50 * time.Millisecond}
	relay, err := NewRelay(Config{
		ExposedAddress: "rel://127.0.0.1:1234",
		AuthValidator:  &allow.Auth{},
		SendQueue:      cfg,
	})
	require.NoError(t, err)
	t.Cleanup(func() { relay.Shutdown(context.Background()) })

	_, peerID := acceptPeer(t, relay, "alice")
	item, ok := relay.store.Peer(peerID)
	require.True(t, ok, "the accepted peer must be stored")
	peer := item.(*Peer)
	assert.Equal(t, cfg.Size, cap(peer.sendQueue), "the peer must use the configured queue size")
	assert.Equal(t, cfg.MaxDelay, peer.maxDelay, "the peer must use the configured max delay")
}

func TestRelay_RejectsNegativeSendQueueConfig(t *testing.T) {
	for name, cfg := range map[string]SendQueueConfig{
		"negative size":      {Size: -1},
		"negative max delay": {MaxDelay: -time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewRelay(Config{
				ExposedAddress: "rel://127.0.0.1:1234",
				AuthValidator:  &allow.Auth{},
				SendQueue:      cfg,
			})
			assert.Error(t, err, "a negative send queue bound must fail startup")
		})
	}
}
