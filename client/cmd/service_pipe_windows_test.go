//go:build windows

package cmd

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/daemonaddr"
	"github.com/netbirdio/netbird/client/internal/ipcauth"
)

// A client handle held across a restart keeps the protected name taken. A daemon that
// may create that name must not fall back to the plain one, and must return to the
// protected name once the handle is released.
func TestListenNamedPipe_HeldClientHandleDoesNotForceThePlainName(t *testing.T) {
	if !ipcauth.SelfMayCreateProtectedPipe() {
		t.Skip("creating a protected pipe requires an administrator")
	}
	name := fmt.Sprintf("netbird-test-%d-%d", os.Getpid(), time.Now().UnixNano())

	first, path, err := listenNamedPipe(name, nil)
	require.NoError(t, err)
	require.True(t, daemonaddr.IsProtectedPipePath(path), "the first daemon serves %s", path)

	accepted := make(chan error, 1)
	go func() {
		conn, err := first.Accept()
		if err == nil {
			err = conn.Close()
		}
		accepted <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	held, err := winio.DialPipeContext(ctx, path)
	require.NoError(t, err)
	require.NoError(t, <-accepted)
	require.NoError(t, first.Close())

	// The held handle keeps the name alive, so a restart now must not take the plain
	// name instead.
	second, path, err := listenNamedPipe(name, nil)
	if err == nil {
		require.NoError(t, second.Close())
		require.True(t, daemonaddr.IsProtectedPipePath(path), "the restarted daemon serves %s", path)
	}

	// Released just after the next daemon starts, as a client slow to notice the
	// restart would: the daemon waits for the name.
	time.AfterFunc(2*protectedPipeRetry, func() { _ = held.Close() })

	third, path, err := listenNamedPipe(name, nil)
	require.NoError(t, err)
	require.NoError(t, third.Close())
	require.True(t, daemonaddr.IsProtectedPipePath(path), "the daemon serves %s once the handle is closed", path)
}
