package grpc

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/netbirdio/netbird/client/netevents/sweep"
	"github.com/netbirdio/netbird/shared/alignedhb"
	"github.com/netbirdio/netbird/shared/alignedhb/keepalive"
)

func withClientPeriod(t *testing.T, period time.Duration, ok bool) {
	t.Helper()
	t.Cleanup(SetClientPeriodForTest(func() (time.Duration, bool) { return period, ok }))
}

func TestKeepaliveTime(t *testing.T) {
	withClientPeriod(t, 0, false)
	assert.Equal(t, stockKeepaliveTime, keepaliveTime(), "a client that does not ask keeps the stock time")

	withClientPeriod(t, alignedhb.DefaultPeriod, true)
	assert.Equal(t, alignedhb.ReceiveTimeout(alignedhb.DefaultPeriod), keepaliveTime(),
		"a client that asks pings after the receive timeout")
}

func TestTCPKeepAliveSwitchesTrackedConn(t *testing.T) {
	if _, err := keepalive.Idle(nil); errors.Is(err, errors.ErrUnsupported) {
		t.Skip(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	server := <-accepted
	t.Cleanup(func() { _ = server.Close() })

	var ka TCPKeepAlive
	assert.Zero(t, ka.Applied(), "stock before the answer")
	ka.SetAligned(time.Minute)
	assert.Zero(t, ka.Applied(), "no connection tracked yet")

	ka.Track(conn)
	ka.SetAligned(time.Minute)
	assert.Equal(t, time.Minute, ka.Applied())
	idle, err := keepalive.Idle(conn)
	require.NoError(t, err)
	assert.Equal(t, 2*time.Minute, idle, "aligned idle at a 60 s period")

	ka.SetAligned(0)
	assert.Equal(t, time.Minute, ka.Applied(), "a bad period changes nothing")

	var nilKA *TCPKeepAlive
	nilKA.Track(conn)
	nilKA.SetAligned(time.Minute)
	assert.Zero(t, nilKA.Applied(), "a nil keepalive does nothing")
}

// TestDialHooksTrackTheTCPSocketWithSweeper covers a client with the network
// monitor on: the sweeper wraps every dialed connection, and the aligned
// answer must still reach the TCP socket below it.
func TestDialHooksTrackTheTCPSocketWithSweeper(t *testing.T) {
	if _, err := keepalive.Idle(nil); errors.Is(err, errors.ErrUnsupported) {
		t.Skip(err)
	}
	// Dial plain TCP, as mobile clients do, without the desktop routing hooks.
	t.Setenv("NB_DISABLE_CUSTOM_ROUTING", "true")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)

	var ka TCPKeepAlive
	cc, err := grpc.NewClient("passthrough:///"+ln.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		WithDialHooks(sweep.New(), &ka))
	require.NoError(t, err)
	t.Cleanup(func() { _ = cc.Close() })
	cc.Connect()
	require.Eventually(t, func() bool { return cc.GetState() == connectivity.Ready }, 5*time.Second, 10*time.Millisecond)

	ka.SetAligned(time.Minute)
	assert.Equal(t, time.Minute, ka.Applied(), "the keepalive of the swept connection is switched")
}

// TestWithSweeperDials covers WithSweeper on top of WithDialHooks: with a
// sweeper and with none, the connection must come up.
func TestWithSweeperDials(t *testing.T) {
	t.Setenv("NB_DISABLE_CUSTOM_ROUTING", "true")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)

	for name, sweeper := range map[string]Sweeper{"sweeper": sweep.New(), "none": nil} {
		t.Run(name, func(t *testing.T) {
			cc, err := grpc.NewClient("passthrough:///"+ln.Addr().String(),
				grpc.WithTransportCredentials(insecure.NewCredentials()),
				WithSweeper(sweeper))
			require.NoError(t, err)
			t.Cleanup(func() { _ = cc.Close() })
			cc.Connect()
			assert.Eventually(t, func() bool { return cc.GetState() == connectivity.Ready }, 5*time.Second, 10*time.Millisecond,
				"the connection must come up")
		})
	}
}
