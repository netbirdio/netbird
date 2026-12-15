package grpc

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/management/proto"
)

func TestSetAuthToken_MockRelayServers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "servers.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"servers": [
		{"id": "eu", "stunPort": 3478, "urls": [{"url": "rels://eu1.example.com:443", "priority": 0}]},
		{"id": "us", "token": "dXMtdG9rZW4=", "urls": [{"url": "rels://us1.example.com:443"}]}
	]}`), 0o600))
	t.Setenv(envMockRelayServersFile, path)

	cfg := &proto.NetbirdConfig{Relay: &proto.RelayConfig{Urls: []string{"rels://relay.netbird.io:443"}}}
	setAuthToken(cfg, []byte("auth-token"))

	assert.Equal(t, []string{"rels://relay.netbird.io:443"}, cfg.GetRelay().GetUrls(), "urls must stay for old peers")
	servers := cfg.GetRelay().GetServers()
	require.Len(t, servers, 2)

	assert.Equal(t, []byte("auth-token"), servers[0].GetToken(), "a group without token gets the auth token")
	assert.Equal(t, uint32(3478), servers[0].GetStunPort())
	require.NotNil(t, servers[0].GetUrls()[0].Priority, "priority 0 must be kept as a home candidate")

	assert.Equal(t, []byte("us-token"), servers[1].GetToken(), "a group token from the file must be kept")
	assert.Nil(t, servers[1].GetUrls()[0].Priority, "a URL without priority must stay visit only")
}

func TestSetAuthToken_MockRelayServersUnset(t *testing.T) {
	t.Setenv(envMockRelayServersFile, "")

	cfg := &proto.NetbirdConfig{}
	setAuthToken(cfg, []byte("auth-token"))

	assert.Nil(t, cfg.GetRelay(), "without the mock file the relay config must be untouched")
}

func TestSetAuthToken_MockRelayServersLegacyPeer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "servers.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"servers": [{"id": "eu"}]}`), 0o600))
	t.Setenv(envMockRelayServersFile, path)

	cfg := &proto.NetbirdConfig{}
	setAuthToken(cfg, nil)

	assert.Nil(t, cfg.GetRelay(), "a peer without auth token must not get servers")
}
