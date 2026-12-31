package client

import (
	"context"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/relay/client/dialer"
	"github.com/netbirdio/netbird/shared/relay/messages"
)

type scriptedRelayConn struct {
	dialer.Conn
	reads     chan []byte
	closed    chan struct{}
	closeOnce sync.Once
}

func newScriptedRelayConn() *scriptedRelayConn {
	return &scriptedRelayConn{
		reads:  make(chan []byte, 16),
		closed: make(chan struct{}),
	}
}

func (c *scriptedRelayConn) Read(_ context.Context, b []byte) (int, error) {
	select {
	case msg := <-c.reads:
		return copy(b, msg), nil
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *scriptedRelayConn) Write(b []byte) (int, error) {
	return len(b), nil
}

func (c *scriptedRelayConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *scriptedRelayConn) CloseGracefully(context.Context) error {
	return c.Close()
}

func (c *scriptedRelayConn) Protocol() string {
	return "scripted"
}

func (c *scriptedRelayConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

func TestSession_RelayMessagesKeepBusySessionConnected(t *testing.T) {
	// The timing below expects the default of one failed attempt.
	t.Setenv("NB_RELAY_HC_ATTEMPT_THRESHOLD", "1")
	synctest.Test(t, func(t *testing.T) {
		conn := newScriptedRelayConn()
		t.Cleanup(func() { _ = conn.Close() })
		s := newBatchTestSession(t, conn)
		// Without an open connection to bob the frames land in the early message buffer,
		// whose cleanup timer never settles on the bubble's clock.
		addBatchTestConn(s, "bob")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go s.ListenForStopEvents(ctx)
		go s.ReadLoop()

		transport, err := messages.MarshalTransportMsg(s.encoder.Version(), messages.HashID("bob"), []byte("payload"))
		require.NoError(t, err)

		// The relay never sends a health check, as when each one is lost on the way. The
		// stock receive timeout is 35s, so two minutes spans several windows.
		const sendFor = 2 * time.Minute
		for elapsed := time.Second; elapsed <= sendFor; elapsed += time.Second {
			conn.reads <- transport
			time.Sleep(time.Second)
			synctest.Wait()
			require.Falsef(t, conn.isClosed(), "a session receiving data must stay connected, closed after %s", elapsed)
		}

		// The last message covers its own window; the next one carries nothing.
		time.Sleep(2 * 35 * time.Second)
		synctest.Wait()

		assert.True(t, conn.isClosed(), "a session that receives nothing must close its connection")
		assert.True(t, s.Wait(ctx), "the read loop must end with the closed connection")
	})
}
