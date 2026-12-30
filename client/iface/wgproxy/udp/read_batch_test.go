//go:build linux && !android

package udp

import (
	"net"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadBatchReturnsQueuedDatagramsInOrder(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer.Close() })

	// The proxy reads from a dialed socket as well, so the batch read has to work on a
	// connected one.
	conn, err := net.Dial("udp4", peer.LocalAddr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	want := [][]byte{[]byte("one"), []byte("two"), []byte("three")}
	for _, payload := range want {
		_, err := peer.WriteTo(payload, conn.LocalAddr())
		require.NoError(t, err)
	}

	rb := newReadBatch(conn, 1500)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	// Every datagram is already queued on the loopback socket, so one read has to return all
	// of them.
	bufs, err := rb.read()
	require.NoError(t, err)
	require.Len(t, bufs, len(want), "one batch read must return every queued datagram")
	got := make([][]byte, 0, len(bufs))
	for _, buf := range bufs {
		got = append(got, slices.Clone(buf))
	}
	assert.Equal(t, want, got, "every datagram must come back unchanged and in order")
}

func TestReadBatchFallsBackToSingleReads(t *testing.T) {
	local, remote := net.Pipe()
	t.Cleanup(func() {
		_ = local.Close()
		_ = remote.Close()
	})

	go func() {
		_, _ = remote.Write([]byte("payload"))
	}()

	rb := newReadBatch(local, 1500)
	require.NoError(t, local.SetReadDeadline(time.Now().Add(5*time.Second)))
	bufs, err := rb.read()
	require.NoError(t, err)
	require.Len(t, bufs, 1, "a connection that is not a UDP socket must be read one message at a time")
	assert.Equal(t, []byte("payload"), bufs[0], "the message must come back unchanged")
}
