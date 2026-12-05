package modeldiscovery

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
)

// ProxyTarget binds a registered service's hostname to its account's current
// embedded proxy peers. The caller must authorize the service before supplying it.
type ProxyTarget struct {
	Host      string
	Addresses []netip.Addr
}

func (c *Client) proxyHTTPClient(target *ProxyTarget) (*http.Client, func(), error) {
	if target.Host == "" || len(target.Addresses) == 0 {
		return nil, nil, fmt.Errorf("%w: private discovery has no proxy addresses", ErrInvalidRequest)
	}
	for _, addr := range target.Addresses {
		if !addr.Unmap().IsGlobalUnicast() || addr.IsLinkLocalUnicast() {
			return nil, nil, fmt.Errorf("%w: invalid proxy address", ErrInvalidRequest)
		}
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if c.HTTPClient != nil {
		base, ok = c.HTTPClient.Transport.(*http.Transport)
	}
	if !ok {
		return nil, nil, fmt.Errorf("%w: private discovery requires a pinned transport", ErrInvalidRequest)
	}
	transport := base.Clone()
	// A forward proxy would resolve the hostname again outside our address pin.
	transport.Proxy = nil
	transport.DialTLS = nil //nolint:staticcheck // Clear the legacy hook to enforce pinning.
	transport.DialTLSContext = nil
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	transport.TLSClientConfig.InsecureSkipVerify = false
	transport.TLSClientConfig.ServerName = target.Host
	dial := transport.DialContext
	if dial == nil {
		dialer := &net.Dialer{Timeout: fetchTimeout}
		dial = dialer.DialContext
	}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != net.JoinHostPort(target.Host, "443") {
			return nil, fmt.Errorf("discovery dial does not match the authorized proxy")
		}
		var lastErr error
		for _, addr := range target.Addresses {
			conn, err := dial(ctx, network, net.JoinHostPort(addr.Unmap().String(), "443"))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
	return &http.Client{
		Transport: transport, Timeout: fetchTimeout, CheckRedirect: refuseRedirect,
	}, transport.CloseIdleConnections, nil
}
