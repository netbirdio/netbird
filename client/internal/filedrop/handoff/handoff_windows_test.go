//go:build windows

package handoff

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/ipcauth"
)

func TestReceiveRefusesChannelsOtherThanFileDropPipes(t *testing.T) {
	tests := []struct {
		name string
		addr string
	}{
		{name: "daemon pipe", addr: `\\.\pipe\netbird`},
		{name: "short nonce", addr: pipePrefix + "abcd"},
		{name: "non-hex nonce", addr: pipePrefix + "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"},
		{name: "nested path", addr: pipePrefix + `00000000000000000000000000000000\x`},
		{name: "regular file", addr: `C:\Windows\win.ini`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := Receive(selfIdentity(t), tc.addr)
			assert.ErrorContains(t, err, "not a file drop pipe")
		})
	}
}

func TestReceiveRefusesPipeOfAnotherUser(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), "a")

	sel, err := Collect([]string{filepath.Join(dir, "a.txt")}, false)
	require.NoError(t, err)
	sender, err := NewSender(sel)
	require.NoError(t, err)
	t.Cleanup(sender.Close)
	assert.True(t, validPipeName(sender.Addr()), "the sender should name its pipe the way the daemon accepts")
	go func() { _ = sender.Serve(context.Background()) }()

	// An unprivileged caller whose SID does not own the pipe: the daemon must not
	// read a file list served by someone else on its behalf.
	other := ipcauth.KnownForTest(ipcauth.Identity{SID: "S-1-5-21-9-9-9-9999"})
	require.False(t, other.IsPrivileged())

	_, _, err = Receive(other, sender.Addr())
	assert.ErrorContains(t, err, "pipe owned by")
}
