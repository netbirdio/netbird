//go:build linux && !android && (!cgo || osusergo)

package server

import (
	"os"
	"os/user"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeNSS puts getent and id commands on PATH that describe an account
// /etc/passwd and /etc/group do not hold.
func fakeNSS(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	for name, script := range map[string]string{
		"getent": "#!/bin/sh\necho 'nssuser:x:4000000123:4000000123::/home/nssuser:/bin/sh'\n",
		"id":     "#!/bin/sh\necho '4000000123 4000000200'\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700))
	}
	t.Setenv("PATH", dir)
}

func TestCredentialForIncludesNSSGroups(t *testing.T) {
	fakeNSS(t)

	cred, err := credentialFor(&user.User{Uid: "4000000123", Gid: "4000000123", Username: "nssuser"})
	require.NoError(t, err)
	assert.Equal(t, []uint32{4000000123, 4000000200}, cred.Groups, "groups only NSS knows must be kept")
}

func TestSpawnAgentResolvesNSSUser(t *testing.T) {
	fakeNSS(t)
	prev := agentExecutable
	agentExecutable = func() (string, error) { return "/bin/true", nil }
	t.Cleanup(func() { agentExecutable = prev })

	// Unprivileged, the start itself fails: only the lookup is under test.
	agent, err := spawnAgentForSession(logindSession{UID: 4000000123}, "/nonexistent", "token", nil)
	if err != nil {
		assert.NotContains(t, err.Error(), "look up uid", "a user only NSS knows must resolve")
		return
	}
	agent.end()
}
