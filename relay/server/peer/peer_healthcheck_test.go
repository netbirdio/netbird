package peer

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/relay/healthcheck"
	"github.com/netbirdio/netbird/shared/relay/messages"
)

func TestPeer_HealthcheckWriteErrorClosesConnection(t *testing.T) {
	conn := &fakeConn{failWrites: true}
	p := newTestPeer(messages.HashID("peer"), false, conn)
	hc := healthcheck.NewSender(p.Log)
	hc.HealthCheck <- struct{}{}

	done := make(chan struct{})
	go func() {
		defer close(done)
		p.handleHealthcheckEvents(context.Background(), hc)
	}()

	require.True(t, signaled(done), "the healthcheck handler must stop after a write error")
	assert.True(t, conn.closed.Load(), "a failed healthcheck write must close the connection")
}

func TestPeer_HealthcheckHandlerAfterSenderExit(t *testing.T) {
	cases := []struct {
		name     string
		timedOut bool
	}{
		{"sender timed out", true},
		{"sender was cancelled", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The handler picks among the ready channels at random, so a single run
			// cannot show every order.
			for range 50 {
				conn := &fakeConn{}
				p := newTestPeer(messages.HashID("peer"), false, conn)
				hc := healthcheck.NewSender(p.Log)
				if tc.timedOut {
					hc.Timeout <- struct{}{}
				}
				close(hc.HealthCheck)
				close(hc.Timeout)

				done := make(chan struct{})
				go func() {
					defer close(done)
					p.handleHealthcheckEvents(context.Background(), hc)
				}()

				require.True(t, signaled(done), "the healthcheck handler must stop once the sender has exited")
				assert.Zero(t, conn.writes.Load(), "no healthcheck may be written after the sender has exited")
				assert.Equal(t, tc.timedOut, conn.closed.Load(), "the connection must be closed only on a timeout")
			}
		})
	}
}

func signaled(signal <-chan struct{}) bool {
	select {
	case <-signal:
		return true
	case <-time.After(storeWaitTimeout):
		return false
	}
}
