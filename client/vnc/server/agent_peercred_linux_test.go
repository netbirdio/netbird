//go:build linux && !android

package server

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// dialedUnixPair returns the client end of a Unix socket whose peer is this
// process, so the kernel reports this process's own credentials for it.
func dialedUnixPair(t *testing.T) net.Conn {
	t.Helper()
	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "peer.sock"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			accepted <- nil
			return
		}
		accepted <- c
	}()

	c, err := net.Dial("unix", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	if peer := <-accepted; peer != nil {
		t.Cleanup(func() { _ = peer.Close() })
	}
	return c
}

func TestValidateAgentPeerAcceptsOwnUID(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("a root peer is refused by design")
	}
	c := dialedUnixPair(t)
	assert.NoError(t, validateAgentPeer(c, uint32(os.Getuid())))
}

func TestValidateAgentPeerRejectsWrongUID(t *testing.T) {
	c := dialedUnixPair(t)
	err := validateAgentPeer(c, uint32(os.Getuid())+1)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not match expected")
}

func TestValidateAgentPeerRefusesRoot(t *testing.T) {
	c := dialedUnixPair(t)
	err := validateAgentPeer(c, 0)
	require.Error(t, err, "an expected uid of 0 must never validate, even when the peer really is root")
}

func TestValidateAgentPeerRejectsNonUnix(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		if c, err := ln.Accept(); err == nil {
			_ = c.Close()
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	assert.Error(t, validateAgentPeer(c, 1000), "a TCP connection carries no kernel credentials and must be refused")
}
