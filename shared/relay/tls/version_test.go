package tls

import (
	"crypto/tls"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTLS13Enforced(t *testing.T) {
	tests := []struct {
		name  string
		value string
		unset bool
		want  bool
	}{
		{name: "unset", unset: true, want: false},
		{name: "empty", value: "", want: false},
		{name: "true", value: "true", want: true},
		{name: "one", value: "1", want: true},
		{name: "false", value: "false", want: false},
		// Setting the variable is a request to enforce, so a typo must not disable it.
		{name: "unparseable", value: "yes", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(EnvForceTLS13, tt.value)
			if tt.unset {
				_ = os.Unsetenv(EnvForceTLS13)
			}
			assert.Equal(t, tt.want, TLS13Enforced(), "TLS13Enforced for %q", tt.value)
		})
	}
}

func TestApplyPolicy(t *testing.T) {
	// These cases cover EnvForceTLS13 alone; an inherited EnvForcePQ would also raise MinVersion.
	t.Setenv(EnvForcePQ, "")

	t.Run("enforced raises the minimum to TLS 1.3", func(t *testing.T) {
		t.Setenv(EnvForceTLS13, "true")
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		ApplyPolicy(cfg)
		assert.Equal(t, uint16(tls.VersionTLS13), cfg.MinVersion, "MinVersion should be TLS 1.3")
	})

	t.Run("not enforced leaves the config untouched", func(t *testing.T) {
		t.Setenv(EnvForceTLS13, "false")
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		ApplyPolicy(cfg)
		assert.Equal(t, uint16(tls.VersionTLS12), cfg.MinVersion, "MinVersion should be unchanged")
	})

	t.Run("nil config is ignored", func(t *testing.T) {
		t.Setenv(EnvForceTLS13, "true")
		assert.NotPanics(t, func() { ApplyPolicy(nil) })
	})

	t.Run("client and server QUIC configs pick it up", func(t *testing.T) {
		t.Setenv(EnvForceTLS13, "true")
		assert.Equal(t, uint16(tls.VersionTLS13), ClientQUICTLSConfig().MinVersion, "client QUIC MinVersion")

		origin := &tls.Config{}
		srv, err := ServerQUICTLSConfig(origin)
		assert.NoError(t, err)
		assert.Equal(t, uint16(tls.VersionTLS13), srv.MinVersion, "server QUIC MinVersion")
		assert.Zero(t, origin.MinVersion, "the caller's config must not be mutated")
	})
}
