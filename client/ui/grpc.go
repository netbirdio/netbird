//go:build !android && !ios && !freebsd && !js

package main

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"

	"github.com/netbirdio/netbird/client/internal/daemonaddr"
	"github.com/netbirdio/netbird/client/proto"
	"github.com/netbirdio/netbird/client/ui/desktop"
)

// Conn is the lazy, lock-protected gRPC connection shared by all services so they reuse one channel.
type Conn struct {
	addr    string
	resolve func(string) string

	mu         sync.Mutex
	client     proto.DaemonServiceClient
	cc         *grpc.ClientConn
	dialedAddr string
}

func NewConn(addr string) *Conn {
	return &Conn{addr: addr, resolve: resolveDaemonAddr}
}

// resolveDaemonAddr applies the same address discovery as the CLI: when the
// default Unix socket is missing it falls back to the single socket under
// /var/run/netbird/, which is where the netbird@<instance>.service template
// places it. It then applies the platform transport resolution.
func resolveDaemonAddr(addr string) string {
	return daemonaddr.ResolveDaemonAddr(daemonaddr.ResolveUnixDaemonAddr(addr))
}

func (c *Conn) Client() (proto.DaemonServiceClient, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Resolve on every call, not once: the UI often starts at login before the
	// daemon has created its socket, and discovery at that moment finds nothing.
	// Redial when the resolved address changes so the UI follows the socket.
	addr := c.resolve(c.addr)
	if c.client != nil && addr == c.dialedAddr {
		return c.client, nil
	}
	if c.cc != nil {
		_ = c.cc.Close()
		c.cc, c.client = nil, nil
	}

	// Lazy on purpose: grpc.NewClient does not connect here, so a daemon that
	// is down surfaces as a per-RPC Unavailable instead of blocking the UI.
	target, opts := daemonaddr.DialTarget(addr)
	opts = append(opts,
		grpc.WithUserAgent(desktop.GetUIUserAgent()),
		// Cap reconnect backoff at 5s; gRPC's default 120s MaxDelay would
		// leave the UI waiting 30-60s to notice a freshly-started daemon.
		grpc.WithConnectParams(grpc.ConnectParams{
			Backoff: backoff.Config{
				BaseDelay:  1 * time.Second,
				Multiplier: 1.6,
				Jitter:     0.2,
				MaxDelay:   5 * time.Second,
			},
		}),
	)

	cc, err := grpc.NewClient(target, opts...)
	if err != nil {
		return nil, fmt.Errorf("dial daemon: %w", err)
	}
	c.cc = cc
	c.dialedAddr = addr
	c.client = proto.NewDaemonServiceClient(cc)
	return c.client, nil
}

// DeniesCaller reports whether the daemon socket refuses this user.
func (c *Conn) DeniesCaller(ctx context.Context) bool {
	return daemonaddr.DeniesCaller(ctx, c.resolve(c.addr))
}

// DaemonAddr returns the default daemon gRPC address: a Unix socket on
// Linux/macOS, a named pipe on Windows. The pipe carries the caller's token,
// which loopback TCP does not, so the daemon can tell who is calling.
func DaemonAddr() string {
	if runtime.GOOS == "windows" {
		return daemonaddr.WindowsPipeAddr
	}
	return "unix:///var/run/netbird.sock"
}
