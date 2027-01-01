package proxy

import (
	"crypto/tls"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTLSOptionsApply(t *testing.T) {
	cfg := &tls.Config{}
	require.NoError(t, TLSOptions{}.apply(cfg))
	assert.Zero(t, cfg.MinVersion)
	assert.Nil(t, cfg.CipherSuites)
	assert.False(t, cfg.SessionTicketsDisabled)

	require.NoError(t, TLSOptions{
		MinVersion:            "1.2",
		CipherSuites:          "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
		DisableSessionTickets: true,
	}.apply(cfg))
	assert.Equal(t, uint16(tls.VersionTLS12), cfg.MinVersion)
	assert.Equal(t, []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305}, cfg.CipherSuites)
	assert.True(t, cfg.SessionTicketsDisabled)

	assert.Error(t, TLSOptions{MinVersion: "1.1"}.apply(&tls.Config{}))
	assert.Error(t, TLSOptions{CipherSuites: "TLS_RSA_WITH_RC4_128_SHA"}.apply(&tls.Config{}), "insecure suites are rejected")
}

func TestTLSOptionsApplyMinVersion13(t *testing.T) {
	cfg := &tls.Config{}
	require.NoError(t, TLSOptions{MinVersion: "1.3"}.apply(cfg))
	assert.Equal(t, uint16(tls.VersionTLS13), cfg.MinVersion)
}

func TestTLSOptionsApplyRejectsCipherSuites(t *testing.T) {
	tests := map[string]struct {
		suites  string
		wantErr string
	}{
		"only empty entries": {" , ", "no TLS cipher suite"},
		"only spaces":        {" ", "no TLS cipher suite"},
		"TLS 1.3 suite":      {"TLS_AES_128_GCM_SHA256", "TLS 1.3"},
		"TLS 1.3 among others": {
			"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_CHACHA20_POLY1305_SHA256", "TLS 1.3",
		},
		"insecure suite": {"TLS_RSA_WITH_RC4_128_SHA", "unknown or insecure"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := &tls.Config{}
			err := TLSOptions{CipherSuites: tt.suites}.apply(cfg)
			require.ErrorContains(t, err, tt.wantErr)
			assert.Nil(t, cfg.CipherSuites)
		})
	}
}
