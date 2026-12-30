//go:build !js

package client

import (
	"net/netip"
	"os"
	"testing"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"

	"github.com/netbirdio/netbird/client/iface"
	nbRelay "github.com/netbirdio/netbird/shared/relay"
	"github.com/netbirdio/netbird/shared/relay/client/dialer"
	netErr "github.com/netbirdio/netbird/shared/relay/client/dialer/net"
	"github.com/netbirdio/netbird/shared/relay/client/dialer/quic"
	"github.com/netbirdio/netbird/shared/relay/client/dialer/ws"
)

// TestDatagramSizedCapability locks the capability the generic fallback relies
// on: QUIC is datagram-sized, WebSocket is not.
func TestDatagramSizedCapability(t *testing.T) {
	assert.True(t, dialer.IsDatagramSized(quic.Dialer{}), "QUIC must advertise datagram-sized")
	assert.False(t, dialer.IsDatagramSized(ws.Dialer{}), "WebSocket must not advertise datagram-sized")
}

func TestGetDialers_AuthLargerThanADatagram(t *testing.T) {
	c := &Client{log: log.WithField("test", t.Name()), connectionURL: "rels://relay.example:443", mtu: iface.DefaultMTU}

	assert.Equal(t, []dialer.DialeFn{quic.Dialer{}, ws.Dialer{}},
		c.getDialers(TransportModeAuto, nbRelay.QUICMaxDatagramSize), "auth message that fits a datagram")
	assert.Equal(t, []dialer.DialeFn{quic.Dialer{CtrlStreamOnly: true}, ws.Dialer{}},
		c.getDialers(TransportModeAuto, nbRelay.QUICMaxDatagramSize+1), "auth message larger than a datagram")
}

func protocols(dialers []dialer.DialeFn) []string {
	out := make([]string, len(dialers))
	for i, d := range dialers {
		out[i] = d.Protocol()
	}
	return out
}

func TestGetDialers(t *testing.T) {
	const url = "rels://relay.example:443"

	tests := []struct {
		name     string
		mode     string
		mtu      uint16
		preferWS bool
		want     []string
	}{
		{name: "auto races quic and ws", mode: "auto", mtu: iface.DefaultMTU, want: []string{"quic", "ws"}},
		{name: "ws pinned", mode: "ws", mtu: iface.DefaultMTU, want: []string{"ws"}},
		{name: "quic pinned", mode: "quic", mtu: iface.DefaultMTU, want: []string{"quic"}},
		{name: "prefer-quic orders quic first", mode: "prefer-quic", mtu: iface.DefaultMTU, want: []string{"quic", "ws"}},
		{name: "prefer-ws orders ws first", mode: "prefer-ws", mtu: iface.DefaultMTU, want: []string{"ws", "quic"}},
		{name: "mtu above default forces ws", mode: "auto", mtu: iface.DefaultMTU + 100, want: []string{"ws"}},
		{name: "sticky fallback forces ws in auto", mode: "auto", mtu: iface.DefaultMTU, preferWS: true, want: []string{"ws"}},
		{name: "sticky fallback forces ws in prefer-quic", mode: "prefer-quic", mtu: iface.DefaultMTU, preferWS: true, want: []string{"ws"}},
		{name: "quic pin overrides sticky fallback", mode: "quic", mtu: iface.DefaultMTU, preferWS: true, want: []string{"quic"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvRelayTransport, tc.mode)
			if tc.mode == "" {
				os.Unsetenv(EnvRelayTransport)
			}

			tf := newTransportFallback()
			if tc.preferWS {
				tf.recordFailure(url)
			}

			c := &Client{
				log:               log.WithField("test", t.Name()),
				connectionURL:     url,
				mtu:               tc.mtu,
				transportFallback: tf,
			}

			assert.Equal(t, tc.want, protocols(c.getDialers(transportModeFromEnv(), 0)))
		})
	}
}

// TestStickyFallbackAfterDatagramTooLarge verifies the full chain: an oversized
// datagram records a fallback that makes the next dial pick WebSocket, the way a
// reconnect would after the connection is closed.
func TestStickyFallbackAfterDatagramTooLarge(t *testing.T) {
	const url = "rels://relay.example:443"
	t.Setenv(EnvRelayTransport, string(TransportModeAuto))

	c := &Client{
		log:               log.WithField("test", t.Name()),
		connectionURL:     url,
		mtu:               iface.DefaultMTU,
		transportFallback: newTransportFallback(),
	}

	// First dial races both transports.
	assert.Equal(t, []string{"quic", "ws"}, protocols(c.getDialers(transportModeFromEnv(), 0)))

	// An oversized datagram records the fallback for this server.
	s := &session{client: c, log: c.log, conn: &closeTrackingConn{}}
	s.onDatagramTooLarge(netErr.ErrDatagramTooLarge)

	// The reconnect now sticks to WebSocket.
	assert.Equal(t, []string{"ws"}, protocols(c.getDialers(transportModeFromEnv(), 0)))
}

// TestGetDialersThroughConnectProxy verifies that a relay reached through an
// HTTP CONNECT proxy only uses WebSocket, since QUIC cannot cross the proxy.
func TestGetDialersThroughConnectProxy(t *testing.T) {
	tests := []struct {
		name string
		url  string
		env  map[string]string
		want []string
	}{
		{name: "no proxy", url: "rels://relay.example:443", want: []string{"quic", "ws"}},
		{
			name: "proxy applies",
			url:  "rels://relay.example:443",
			env:  map[string]string{"NB_PROXY_URL": "http://proxy.example:3128"},
			want: []string{"ws"},
		},
		{
			name: "proxy from HTTPS_PROXY, default rels port",
			url:  "rels://relay.example",
			env:  map[string]string{"HTTPS_PROXY": "http://proxy.example:3128"},
			want: []string{"ws"},
		},
		{
			name: "relay excluded by NO_PROXY",
			url:  "rels://relay.example:443",
			env:  map[string]string{"NB_PROXY_URL": "http://proxy.example:3128", "NO_PROXY": "relay.example"},
			want: []string{"quic", "ws"},
		},
		{
			name: "proxy overrides pinned quic",
			url:  "rels://relay.example:443",
			env:  map[string]string{"NB_PROXY_URL": "http://proxy.example:3128", EnvRelayTransport: "quic"},
			want: []string{"ws"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvRelayTransport, string(TransportModeAuto))
			for k, v := range tc.env {
				t.Setenv(k, v)
			}

			c := &Client{
				log:               log.WithField("test", t.Name()),
				connectionURL:     tc.url,
				mtu:               iface.DefaultMTU,
				transportFallback: newTransportFallback(),
			}
			assert.Equal(t, tc.want, protocols(c.getDialers(transportModeFromEnv(), 0)))
		})
	}
}

// TestServerIPDialAllowed verifies the server-IP shortcut never changes the
// proxy decision made for the relay name.
func TestServerIPDialAllowed(t *testing.T) {
	const url = "rels://relay.example:443"
	ip := netip.MustParseAddr("203.0.113.5")

	tests := []struct {
		name string
		env  map[string]string
		want bool
	}{
		{name: "no proxy keeps the shortcut", want: true},
		{
			name: "proxy applies by name",
			env:  map[string]string{"NB_PROXY_URL": "http://proxy.example:3128"},
			want: false,
		},
		{
			// Excluding only the IP must not let the shortcut send a relay
			// whose name is proxied around the proxy.
			name: "name proxied, only IP excluded",
			env:  map[string]string{"NB_PROXY_URL": "http://proxy.example:3128", "NO_PROXY": "203.0.113.0/24"},
			want: false,
		},
		{
			// The hostname pattern cannot match the IP, so dialing the IP
			// would send an excluded relay through the proxy.
			name: "name excluded, IP would be proxied",
			env:  map[string]string{"NB_PROXY_URL": "http://proxy.example:3128", "NO_PROXY": "relay.example"},
			want: false,
		},
		{
			name: "name and IP both excluded",
			env:  map[string]string{"NB_PROXY_URL": "http://proxy.example:3128", "NO_PROXY": "relay.example,203.0.113.0/24"},
			want: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			c := &Client{log: log.WithField("test", t.Name()), connectionURL: url, serverIP: ip}
			assert.Equal(t, tc.want, c.serverIPDialAllowed())
		})
	}
}
