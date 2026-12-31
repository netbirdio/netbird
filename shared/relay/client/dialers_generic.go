//go:build !js

package client

import (
	"net"
	"net/url"

	"github.com/netbirdio/netbird/client/iface"
	"github.com/netbirdio/netbird/client/net/connectproxy"
	nbRelay "github.com/netbirdio/netbird/shared/relay"
	"github.com/netbirdio/netbird/shared/relay/client/dialer"
	"github.com/netbirdio/netbird/shared/relay/client/dialer/quic"
	"github.com/netbirdio/netbird/shared/relay/client/dialer/ws"
)

// getDialers returns the ordered dialers for connecting to the relay server. It
// applies the datagram fallback generically: if this server recently rejected a
// datagram-sized transport, those dialers are dropped, leaving the rest. An auth
// message larger than a datagram limits QUIC to the control stream.
func (c *Client) getDialers(mode TransportMode, authMsgSize int) []dialer.DialeFn {
	// An aligned mobile client dials WebSocket only: QUIC on cellular
	// fails when the carrier NAT mapping expires before the period.
	if _, ok := c.askedPeriod(); ok {
		return []dialer.DialeFn{ws.Dialer{}}
	}
	dialers := c.baseDialers(mode)
	if authMsgSize > nbRelay.QUICMaxDatagramSize {
		dialers = withCtrlStreamOnly(dialers)
	}

	if c.transportFallback != nil && c.transportFallback.avoidDatagramSized(c.connectionURL) {
		if filtered := nonDatagramSized(dialers); len(filtered) > 0 {
			c.log.Infof("relay recently rejected a datagram-sized transport, avoiding it")
			return filtered
		}
	}
	return dialers
}

// baseDialers returns the ordered dialers for the mode, before any datagram
// fallback filtering. For racing modes (auto) the order is irrelevant; for
// prefer modes the first entry is tried before falling back to the second.
func (c *Client) baseDialers(mode TransportMode) []dialer.DialeFn {
	if c.viaConnectProxy() {
		c.log.Infof("relay is reached through an HTTP proxy, using WebSocket transport")
		return []dialer.DialeFn{ws.Dialer{}}
	}

	switch mode {
	case TransportModeWS:
		c.log.Infof("%s=ws, using WebSocket transport", EnvRelayTransport)
		return []dialer.DialeFn{ws.Dialer{}}
	case TransportModeQUIC:
		c.log.Infof("%s=quic, using QUIC transport", EnvRelayTransport)
		return []dialer.DialeFn{quic.Dialer{}}
	}

	all := []dialer.DialeFn{quic.Dialer{}, ws.Dialer{}}
	if mode == TransportModePreferWS {
		all = []dialer.DialeFn{ws.Dialer{}, quic.Dialer{}}
	}

	if c.mtu > 0 && c.mtu > iface.DefaultMTU {
		c.log.Infof("MTU %d exceeds default (%d), avoiding datagram-sized transports", c.mtu, iface.DefaultMTU)
		return nonDatagramSized(all)
	}
	return all
}

func withCtrlStreamOnly(dialers []dialer.DialeFn) []dialer.DialeFn {
	out := make([]dialer.DialeFn, len(dialers))
	for i, d := range dialers {
		if _, ok := d.(quic.Dialer); ok {
			d = quic.Dialer{CtrlStreamOnly: true}
		}
		out[i] = d
	}
	return out
}

// viaConnectProxy reports whether the WebSocket transport reaches this relay
// through an HTTP CONNECT proxy. QUIC is UDP and cannot cross it.
func (c *Client) viaConnectProxy() bool {
	host, port, ok := c.relayHostPort()
	if !ok {
		return false
	}
	return connectproxy.Applies(net.JoinHostPort(host, port))
}

// serverIPDialAllowed reports whether the relay may be dialed by its server IP
// hint. NO_PROXY patterns and proxy allowlists work on the name, so when a
// proxy applies to the relay by name or by IP, the name is dialed instead and
// the proxy resolves it.
func (c *Client) serverIPDialAllowed() bool {
	host, port, ok := c.relayHostPort()
	if !ok {
		return true
	}
	if connectproxy.Applies(net.JoinHostPort(host, port)) {
		return false
	}
	return !connectproxy.Applies(net.JoinHostPort(c.serverIP.Unmap().String(), port))
}

// relayHostPort splits the relay URL into the host and port it is dialed on,
// using the scheme's default port when the URL has none.
func (c *Client) relayHostPort() (host, port string, ok bool) {
	u, err := url.Parse(c.connectionURL)
	if err != nil || u.Hostname() == "" {
		return "", "", false
	}
	port = u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "rels" {
			port = "443"
		}
	}
	return u.Hostname(), port, true
}
