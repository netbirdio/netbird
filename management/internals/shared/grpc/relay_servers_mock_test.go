package grpc

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/peerauth"
)

func writeMockFile(t *testing.T, content string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "servers.json")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	t.Setenv(envMockRelayServersFile, path)
}

func writeSigningKey(t *testing.T) (string, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pemData, err := peerauth.MarshalSigningKeyPEM(priv)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "group.pem")
	require.NoError(t, os.WriteFile(path, pemData, 0o600))
	return path, pub
}

func testPeerKeys(t *testing.T) (PeerAuthKeys, wgtypes.Key, ed25519.PublicKey) {
	t.Helper()
	wgKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	authPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	keys := PeerAuthKeys{
		WGPubKey:   wgKey.PublicKey().String(),
		AuthPubKey: base64.StdEncoding.EncodeToString(authPub),
	}
	return keys, wgKey.PublicKey(), authPub
}

func TestSetAuthToken_MockRelayServers(t *testing.T) {
	writeMockFile(t, `{"relay": {"servers": [
		{"id": "eu", "stunPort": 3478, "urls": [{"url": "rels://eu1.example.com:443", "priority": 0}]},
		{"id": "us", "token": "dXMtdG9rZW4=", "urls": [{"url": "rels://us1.example.com:443"}]}
	]}}`)

	cfg := &proto.NetbirdConfig{Relay: &proto.RelayConfig{Urls: []string{"rels://relay.netbird.io:443"}}}
	setAuthToken(cfg, []byte("auth-token"), PeerAuthKeys{})

	assert.Equal(t, []string{"rels://relay.netbird.io:443"}, cfg.GetRelay().GetUrls(), "urls must stay for old peers")
	servers := cfg.GetRelay().GetServers()
	require.Len(t, servers, 2)

	assert.Equal(t, []byte("auth-token"), servers[0].GetToken(), "a group without token or key gets the auth token")
	assert.Equal(t, uint32(3478), servers[0].GetStunPort())
	require.NotNil(t, servers[0].GetUrls()[0].Priority, "priority 0 must be kept as a home candidate")

	assert.Equal(t, []byte("us-token"), servers[1].GetToken(), "a group token from the file must be kept")
	assert.Nil(t, servers[1].GetUrls()[0].Priority, "a URL without priority must stay visit only")
}

// TestSetAuthToken_MockRelayServersGroupKey checks that a group with its own key gets a token a
// Relay holding only that group's public key accepts, and Relays of other groups refuse.
func TestSetAuthToken_MockRelayServersGroupKey(t *testing.T) {
	euKeyFile, euPub := writeSigningKey(t)
	usKeyFile, usPub := writeSigningKey(t)
	writeMockFile(t, `{
		"relay": {"servers": [
			{"id": "eu", "urls": [{"url": "rels://eu1.example.com:443", "priority": 1}]},
			{"id": "us", "urls": [{"url": "rels://us1.example.com:443", "priority": 2}]}
		]},
		"signingKeyFiles": {"eu": "`+euKeyFile+`", "us": "`+usKeyFile+`"}
	}`)
	keys, wgPub, authPub := testPeerKeys(t)

	cfg := &proto.NetbirdConfig{}
	setAuthToken(cfg, []byte("auth-token"), keys)

	servers := cfg.GetRelay().GetServers()
	require.Len(t, servers, 2)
	euToken, usToken := servers[0].GetToken(), servers[1].GetToken()
	assert.NotEqual(t, euToken, usToken, "groups with different keys must get different tokens")

	euRelayKeys, err := peerauth.NewEd25519Keys([]ed25519.PublicKey{euPub})
	require.NoError(t, err)
	usRelayKeys, err := peerauth.NewEd25519Keys([]ed25519.PublicKey{usPub})
	require.NoError(t, err)

	tok, err := peerauth.VerifyToken(euToken, euRelayKeys, time.Now())
	require.NoError(t, err, "the eu Relay must accept the eu group token")
	assert.Equal(t, wgPub, tok.WGPub, "the token must be bound to the peer WireGuard key")
	assert.Equal(t, authPub, tok.AuthPub, "the token must be bound to the peer auth key")

	_, err = peerauth.VerifyToken(euToken, usRelayKeys, time.Now())
	assert.ErrorIs(t, err, peerauth.ErrUnknownKeyID, "the us Relay must refuse the eu group token")

	_, err = peerauth.VerifyToken(usToken, usRelayKeys, time.Now())
	assert.NoError(t, err, "the us Relay must accept the us group token")
}

func TestSetAuthToken_MockRelayServersUnset(t *testing.T) {
	t.Setenv(envMockRelayServersFile, "")

	cfg := &proto.NetbirdConfig{}
	setAuthToken(cfg, []byte("auth-token"), PeerAuthKeys{})

	assert.Nil(t, cfg.GetRelay(), "without the mock file the relay config must be untouched")
}

func TestSetAuthToken_MockRelayServersLegacyPeer(t *testing.T) {
	writeMockFile(t, `{"relay": {"servers": [{"id": "eu"}]}}`)

	cfg := &proto.NetbirdConfig{}
	setAuthToken(cfg, nil, PeerAuthKeys{})

	assert.Nil(t, cfg.GetRelay(), "a peer without auth token must not get servers")
}
