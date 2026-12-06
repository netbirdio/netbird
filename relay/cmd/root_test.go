package cmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/peerauth"
)

// The relay checks legacy tokens with the auth secret until the flag day, when
// --peer-auth-required replaces it: exactly one of the two is set.
func TestConfigValidate_AuthSecretOrRequired(t *testing.T) {
	for name, tc := range map[string]struct {
		secret   string
		required bool
		wantErr  bool
	}{
		"auth secret":        {secret: "relay-secret"},
		"peer auth required": {required: true},
		"both":               {secret: "relay-secret", required: true, wantErr: true},
		"neither":            {wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := Config{ExposedAddress: "rels://relay.example.com:443", AuthSecret: tc.secret, PeerAuthRequired: tc.required, PeerSendQueueSize: 128}
			err := cfg.Validate()
			if tc.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestPeerAuthTokenKeys(t *testing.T) {
	t.Run("no public keys", func(t *testing.T) {
		keys, err := peerAuthTokenKeys(&Config{AuthSecret: "relay-secret"})
		require.NoError(t, err)
		assert.Empty(t, keys.Ed25519, "without public keys no bound token may verify, whatever the auth secret")
	})

	t.Run("public keys", func(t *testing.T) {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		keys, err := peerAuthTokenKeys(&Config{PeerAuthPublicKeys: []string{base64.StdEncoding.EncodeToString(pub)}})
		require.NoError(t, err)
		require.NoError(t, keys.Validate())
		assert.Equal(t, pub, keys.Ed25519[peerauth.Ed25519KeyID(pub)], "the configured key must verify bound tokens")
	})

	t.Run("malformed public key", func(t *testing.T) {
		_, err := peerAuthTokenKeys(&Config{PeerAuthPublicKeys: []string{"bm90LWEta2V5"}})
		assert.Error(t, err, "a malformed public key must fail startup")
	})
}

func TestConfigValidate_PeerSendQueue(t *testing.T) {
	for name, tc := range map[string]struct {
		size     int
		maxDelay time.Duration
		wantErr  bool
	}{
		"defaults":           {size: 128},
		"max delay set":      {size: 1024, maxDelay: 200 * time.Millisecond},
		"zero size":          {size: 0, wantErr: true},
		"negative max delay": {size: 128, maxDelay: -time.Millisecond, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := Config{ExposedAddress: "rels://relay.example.com:443", AuthSecret: "relay-secret", PeerSendQueueSize: tc.size, PeerSendQueueMaxDelay: tc.maxDelay}
			err := cfg.Validate()
			if tc.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
		})
	}
}

// The defaults keep the relay behaviour from before the flags existed.
func TestPeerSendQueueFlagDefaults(t *testing.T) {
	size := rootCmd.PersistentFlags().Lookup("peer-send-queue-size")
	require.NotNil(t, size)
	assert.Equal(t, "128", size.DefValue, "the default queue size must stay 128")
	maxDelay := rootCmd.PersistentFlags().Lookup("peer-send-queue-max-delay")
	require.NotNil(t, maxDelay)
	assert.Equal(t, "0s", maxDelay.DefValue, "the max delay must be off by default")
}
