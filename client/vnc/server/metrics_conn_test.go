//go:build !js && !ios && !android

package server

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A session's last write is often one stuck on a peer that stopped reading,
// and Close is what unblocks it. The final tick has to be taken after that
// write returns, or the session's closing metrics leave it out.
func TestMetricsConn_FinalTickCountsInFlightWrite(t *testing.T) {
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = remote.Close() })

	var mu sync.Mutex
	var ticks []SessionTick
	conn := newMetricsConn(local, func(tick SessionTick) {
		mu.Lock()
		ticks = append(ticks, tick)
		mu.Unlock()
	})

	// Nothing reads remote, so this Write blocks until the pipe is closed.
	writing := make(chan struct{})
	wrote := make(chan struct{})
	go func() {
		close(writing)
		_, _ = conn.Write([]byte("frame"))
		close(wrote)
	}()
	<-writing
	time.Sleep(20 * time.Millisecond)

	require.NoError(t, conn.Close())
	select {
	case <-wrote:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not unblock the in-flight write")
	}

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, ticks, "Close must emit a final tick")
	final := ticks[len(ticks)-1]
	assert.Equal(t, uint64(1), final.Writes, "the write in flight at Close must be counted in the final tick")
}

// A proxied service-mode connection never sees FBU boundaries, so its ticks
// must say so rather than report zero updates.
func TestMetricsConn_ProxyReportsFBUsUntracked(t *testing.T) {
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = remote.Close() })
	go func() { buf := make([]byte, 64); _, _ = remote.Read(buf) }()

	var got []SessionTick
	var mu sync.Mutex
	conn := newProxyMetricsConn(local, func(tick SessionTick) {
		mu.Lock()
		got = append(got, tick)
		mu.Unlock()
	})
	_, _ = conn.Write([]byte("x"))
	require.NoError(t, conn.Close())

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, got)
	assert.False(t, got[len(got)-1].FBUsTracked, "a proxied connection's FBU fields are unknown, not zero")
}

// A connection first wrapped for proxying and then served by this process's
// own encoder reports its FramebufferUpdates.
func TestMetricsConn_ProxyServedLocallyTracksFBUs(t *testing.T) {
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = remote.Close() })
	go func() { buf := make([]byte, 64); _, _ = remote.Read(buf) }()

	var got []SessionTick
	var mu sync.Mutex
	conn := newProxyMetricsConn(local, func(tick SessionTick) {
		mu.Lock()
		got = append(got, tick)
		mu.Unlock()
	})
	markServedLocally(conn)
	m, ok := conn.(fbuMarker)
	require.True(t, ok)
	m.beginFBU(1)
	_, _ = conn.Write([]byte("x"))
	m.endFBU()
	require.NoError(t, conn.Close())

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, got)
	last := got[len(got)-1]
	assert.True(t, last.FBUsTracked, "a locally encoded session marks its updates")
	// Ticks carry deltas, and the periodic tick may run between the write and
	// Close, so the update can land in any of them.
	var fbus uint64
	for _, tick := range got {
		fbus += tick.FBUs
	}
	assert.Equal(t, uint64(1), fbus, "the update is counted once across all ticks")
}

// A periodic tick that lands after an update began but before anything of it
// was written emits nothing, and must leave the update for the tick that
// carries its write rather than drop it.
func TestMetricsConn_SkippedTickKeepsFBUForTheNextTick(t *testing.T) {
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = remote.Close(); _ = local.Close() })
	go func() { buf := make([]byte, 64); _, _ = remote.Read(buf) }()

	var got []SessionTick
	// Built without the background sampler, so the test decides when ticks run.
	m := &metricsConn{
		Conn:      local,
		recorder:  func(tick SessionTick) { got = append(got, tick) },
		tickStart: time.Now(),
		done:      make(chan struct{}),
	}
	m.framed.Store(true)

	time.Sleep(20 * time.Millisecond)
	m.beginFBU(1)
	sinceStart := time.Since(m.tickStart)
	m.flushTick(false)
	require.Empty(t, got, "a tick with no writes emits nothing")

	_, err := m.Write([]byte("x"))
	require.NoError(t, err)
	m.endFBU()
	m.flushTick(false)

	require.Len(t, got, 1, "the tick with the write must be emitted")
	assert.Equal(t, uint64(1), got[0].FBUs, "the update begun before the skipped tick must be counted")
	assert.Equal(t, uint64(1), got[0].Writes, "the write must be counted")
	assert.GreaterOrEqual(t, got[0].Period, sinceStart,
		"the period must span the skipped tick, as the deltas do")
}
