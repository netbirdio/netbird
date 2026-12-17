package peerauthcmd

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/peerauth"
)

func runKeygen(args ...string) (string, error) {
	cmd := NewKeygenCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestKeygenCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "peer_auth.pem")
	out, err := runKeygen(path)
	require.NoError(t, err)

	key, err := peerauth.LoadSigningKeyFile(path)
	require.NoError(t, err, "the key must load as Management loads it")
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	require.Len(t, lines, 2, "output: %q", out)
	assert.Equal(t, fmt.Sprintf("key id: %d", key.Public().ID()), lines[0], "the key id of the written key")

	// Relay and Signal parse the printed public key from --peer-auth-public-keys.
	pub, ok := strings.CutPrefix(lines[1], "public key: ")
	require.True(t, ok, "public key line: %q", lines[1])
	keys, err := peerauth.ParsePublicKeys([]string{pub})
	require.NoError(t, err, "Relay and Signal must accept the printed public key")
	assert.Equal(t, []peerauth.KeyID{key.Public().ID()}, keys.KeyIDs(), "the printed public key must be the written key's")

	before, err := os.ReadFile(path)
	require.NoError(t, err)
	out, err = runKeygen(path)
	assert.Error(t, err, "an existing file must be refused")
	assert.Empty(t, out, "no key may be printed for a refused file")
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, before, after, "an existing key must never be replaced")

	for name, args := range map[string][]string{
		"no file":   {},
		"two files": {filepath.Join(t.TempDir(), "a.pem"), filepath.Join(t.TempDir(), "b.pem")},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := runKeygen(args...)
			assert.ErrorContains(t, err, "accepts 1 arg(s)", "exactly one file must be given")
		})
	}
}
