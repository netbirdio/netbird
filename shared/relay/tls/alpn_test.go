package tls

import (
	"crypto/tls"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServerALPNs(t *testing.T) {
	cases := []struct {
		name  string
		value string
		set   bool
		want  []string
	}{
		{"unset offers the control stream first", "", false, []string{NBalpnCtrl, NBalpn}},
		{"true removes the control stream", "true", true, []string{NBalpn}},
		{"false keeps the control stream", "false", true, []string{NBalpnCtrl, NBalpn}},
		{"an unparseable value keeps the control stream", "maybe", true, []string{NBalpnCtrl, NBalpn}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Setenv registers the restore, so the unset case can remove the variable.
			t.Setenv(EnvDisableQUICCtrlStream, tc.value)
			if !tc.set {
				require.NoError(t, os.Unsetenv(EnvDisableQUICCtrlStream))
			}

			assert.Equal(t, tc.want, serverALPNs())
		})
	}
}

func TestClientQUICTLSConfig_OffersBothALPNs(t *testing.T) {
	// The server kill switch must not change what the client offers.
	t.Setenv(EnvDisableQUICCtrlStream, "true")

	cfg := ClientQUICTLSConfig()
	assert.Equal(t, []string{NBalpnCtrl, NBalpn}, cfg.NextProtos, "an old server must still find the datagram protocol")
}

func TestServerQUICTLSConfig_OffersServerALPNs(t *testing.T) {
	t.Setenv(EnvDisableQUICCtrlStream, "false")
	origin := &tls.Config{NextProtos: []string{"h2"}}

	cfg, err := ServerQUICTLSConfig(origin)
	require.NoError(t, err)
	assert.Equal(t, []string{NBalpnCtrl, NBalpn}, cfg.NextProtos, "the control stream must be preferred")
	assert.Equal(t, []string{"h2"}, origin.NextProtos, "the given config must not be modified")

	t.Setenv(EnvDisableQUICCtrlStream, "true")
	cfg, err = ServerQUICTLSConfig(origin)
	require.NoError(t, err)
	assert.Equal(t, []string{NBalpn}, cfg.NextProtos, "the kill switch must leave only the datagram protocol")
}
