package tls

import (
	"crypto/tls"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPQEnforced(t *testing.T) {
	tests := []struct {
		name  string
		value string
		unset bool
		want  bool
	}{
		{name: "unset", unset: true, want: false},
		{name: "empty", value: "", want: false},
		{name: "true", value: "true", want: true},
		{name: "false", value: "false", want: false},
		// Setting the variable is a request to enforce, so a typo must not disable it.
		{name: "unparseable", value: "enable", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(EnvForcePQ, tt.value)
			if tt.unset {
				_ = os.Unsetenv(EnvForcePQ)
			}
			assert.Equal(t, tt.want, PQEnforced(), "PQEnforced for %q", tt.value)
		})
	}
}

func TestApplyPolicy_PQ(t *testing.T) {
	tests := []struct {
		name       string
		pq         string
		tls13      string
		wantMin    uint16
		wantCurves []tls.CurveID
	}{
		{name: "pq alone also requires TLS 1.3", pq: "true", wantMin: tls.VersionTLS13, wantCurves: pqCurves},
		{name: "pq with tls13", pq: "true", tls13: "true", wantMin: tls.VersionTLS13, wantCurves: pqCurves},
		{name: "tls13 alone keeps default curves", tls13: "true", wantMin: tls.VersionTLS13},
		{name: "neither set leaves the config untouched"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(EnvForcePQ, tt.pq)
			t.Setenv(EnvForceTLS13, tt.tls13)

			cfg := &tls.Config{}
			ApplyPolicy(cfg)
			assert.Equal(t, tt.wantMin, cfg.MinVersion, "MinVersion")
			assert.Equal(t, tt.wantCurves, cfg.CurvePreferences, "CurvePreferences")
		})
	}
}

func TestApplyPolicy_PQQUICConfigs(t *testing.T) {
	t.Setenv(EnvForcePQ, "true")

	assert.Equal(t, pqCurves, ClientQUICTLSConfig().CurvePreferences, "client QUIC curves")

	origin := &tls.Config{}
	srv, err := ServerQUICTLSConfig(origin)
	require.NoError(t, err)
	assert.Equal(t, pqCurves, srv.CurvePreferences, "server QUIC curves")
	assert.Nil(t, origin.CurvePreferences, "the caller's config must not be mutated")
}

func TestApplyPolicy_PQCurvesAreCopied(t *testing.T) {
	t.Setenv(EnvForcePQ, "true")

	cfg := &tls.Config{}
	ApplyPolicy(cfg)
	cfg.CurvePreferences[0] = tls.X25519
	assert.Equal(t, tls.X25519MLKEM768, pqCurves[0], "editing a config must not change the shared curve list")
}
