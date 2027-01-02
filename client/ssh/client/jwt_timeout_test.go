package client

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc"

	"github.com/netbirdio/netbird/client/proto"
	"github.com/netbirdio/netbird/client/ssh/detection"
)

type jwtTimeoutDaemon struct {
	proto.UnimplementedDaemonServiceServer
	mu           sync.Mutex
	expiresIn    int64
	waitDeadline time.Time
	waitSeen     bool
}

func (d *jwtTimeoutDaemon) RequestJWTAuth(context.Context, *proto.RequestJWTAuthRequest) (*proto.RequestJWTAuthResponse, error) {
	return &proto.RequestJWTAuthResponse{
		DeviceCode: "device-code",
		UserCode:   "user-code",
		ExpiresIn:  d.expiresIn,
	}, nil
}

func (d *jwtTimeoutDaemon) WaitJWTToken(ctx context.Context, _ *proto.WaitJWTTokenRequest) (*proto.WaitJWTTokenResponse, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.waitSeen = true
	if deadline, ok := ctx.Deadline(); ok {
		d.waitDeadline = deadline
	}
	return &proto.WaitJWTTokenResponse{Token: "jwt-token"}, nil
}

// startJWTBannerServer serves only the SSH banner a NetBird JWT-required server
// sends, then closes the connection so the SSH handshake fails fast.
func startJWTBannerServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = c.Write([]byte("SSH-2.0-" + detection.ServerIdentifier + " " + detection.JWTRequiredMarker + "\r\n"))
				time.Sleep(50 * time.Millisecond)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestDialWithJWT_DoesNotCapAuthWaitAtDialTimeout(t *testing.T) {
	bannerAddr := startJWTBannerServer(t)

	daemon := &jwtTimeoutDaemon{expiresIn: 5}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	proto.RegisterDaemonServiceServer(srv, daemon)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	cfg := &ssh.ClientConfig{
		User:            "user",
		Timeout:         200 * time.Millisecond,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}

	// The dial itself fails after authentication against the banner-only
	// server; the assertion is about the deadline handed to WaitJWTToken.
	_, _ = dialWithJWT(context.Background(), "tcp", bannerAddr, cfg, lis.Addr().String(), true, true)

	daemon.mu.Lock()
	defer daemon.mu.Unlock()
	require.True(t, daemon.waitSeen, "WaitJWTToken should have been called")
	require.False(t, daemon.waitDeadline.IsZero(), "WaitJWTToken should receive a deadline")

	remaining := time.Until(daemon.waitDeadline)
	assert.Greater(t, remaining, time.Second, "auth wait must not be capped at the 200ms dial timeout")
	assert.LessOrEqual(t, remaining, 6*time.Second, "auth wait should follow the daemon-reported device code lifetime")
}
