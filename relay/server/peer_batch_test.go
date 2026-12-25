package server

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/relay/metrics"
	"github.com/netbirdio/netbird/shared/relay/auth/allow"
	"github.com/netbirdio/netbird/shared/relay/messages"
)

const queuedTestMessages = 10

type batchRecorderConn struct {
	*scriptedConn
	batchSize int
	firstErr  error

	batchMu sync.Mutex
	batches [][][]byte
}

func (c *batchRecorderConn) WriteBatch(_ context.Context, bufs [][]byte) (int, error) {
	batch := make([][]byte, 0, len(bufs))
	n := 0
	for _, b := range bufs {
		batch = append(batch, slices.Clone(b))
		n += len(b)
	}

	c.batchMu.Lock()
	c.batches = append(c.batches, batch)
	first := len(c.batches) == 1
	c.batchMu.Unlock()

	if first && c.firstErr != nil {
		return 0, c.firstErr
	}
	return n, nil
}

func (c *batchRecorderConn) BatchSize() int {
	return c.batchSize
}

func (c *batchRecorderConn) recorded() [][][]byte {
	c.batchMu.Lock()
	defer c.batchMu.Unlock()
	return slices.Clone(c.batches)
}

func (c *batchRecorderConn) waitMessages(t *testing.T, want int) [][][]byte {
	t.Helper()
	deadline := time.Now().Add(testWaitTimeout)
	for {
		batches := c.recorded()
		got := len(slices.Concat(batches...))
		if got >= want {
			return batches
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected %d written messages, got %d", want, got)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestPeer_SendLoopBatchesQueuedMessages(t *testing.T) {
	cases := []struct {
		name      string
		batchSize int
		want      []int
	}{
		{"connection without batching", 1, slices.Repeat([]int{1}, queuedTestMessages)},
		{"batch smaller than the queue", 4, []int{4, 4, 2}},
		{"batch larger than the queue", 32, []int{queuedTestMessages}},
		{"batch size below one", 0, slices.Repeat([]int{1}, queuedTestMessages)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn := &batchRecorderConn{scriptedConn: newScriptedConn(), batchSize: tc.batchSize}
			peer, sent := newPeerWithQueuedMessages(t, conn)
			startSendLoop(t, peer)

			batches := conn.waitMessages(t, queuedTestMessages)
			assert.Equal(t, tc.want, batchLens(batches), "queued messages must be grouped up to the connection's batch size")
			assert.Equal(t, sent, slices.Concat(batches...), "every message must be written once and in queue order")
		})
	}
}

func TestPeer_SendLoopContinuesAfterWriteError(t *testing.T) {
	conn := &batchRecorderConn{scriptedConn: newScriptedConn(), batchSize: 4, firstErr: errWriteFailed}
	peer, sent := newPeerWithQueuedMessages(t, conn)
	startSendLoop(t, peer)

	batches := conn.waitMessages(t, queuedTestMessages)
	assert.Equal(t, []int{4, 4, 2}, batchLens(batches), "the batches after a failed one must still be written")
	assert.Equal(t, sent, slices.Concat(batches...), "a failed batch must not be retried or reordered")
}

func TestPeer_SendLoopStopsOnClosedConnection(t *testing.T) {
	conn := &batchRecorderConn{scriptedConn: newScriptedConn(), batchSize: 4, firstErr: net.ErrClosed}
	peer, _ := newPeerWithQueuedMessages(t, conn)
	done := startSendLoop(t, peer)

	require.True(t, signaled(done), "the send loop must stop once the connection is closed")
	assert.Len(t, conn.recorded(), 1, "nothing may be written after the connection is closed")
	assert.Empty(t, peer.sendQueue, "the queue must be emptied when the send loop stops")
}

func newPeerWithQueuedMessages(t *testing.T, conn *batchRecorderConn) (*Peer, [][]byte) {
	t.Helper()
	relay := newTestRelay(t, &allow.Auth{})
	peer := NewPeer(relay.metrics, metrics.NewPeerActivity(), messages.HashID("peer"), messages.CurrentProtocolVersion, conn, relay.store, relay.notifier)

	sent := make([][]byte, 0, queuedTestMessages)
	for i := range queuedTestMessages {
		msg := fmt.Appendf(nil, "message-%d", i)
		// The send loop returns every buffer to the shared pool, whose users rely on the
		// full buffer capacity, so the queued buffers have to come from that pool.
		bufPtr := msgBufPool.Get().(*[]byte)
		*bufPtr = append((*bufPtr)[:0], msg...)
		peer.enqueueTransport(bufPtr)
		sent = append(sent, msg)
	}
	return peer, sent
}

func startSendLoop(t *testing.T, peer *Peer) <-chan struct{} {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		peer.sendLoop(peer.ctx)
	}()
	t.Cleanup(func() {
		peer.Close()
		assert.True(t, signaled(done), "the send loop must stop when the peer is closed")
	})
	return done
}

func batchLens(batches [][][]byte) []int {
	lens := make([]int, 0, len(batches))
	for _, batch := range batches {
		lens = append(lens, len(batch))
	}
	return lens
}
