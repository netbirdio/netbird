package modeldiscovery

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Only the final socket is redirected to the test listener. Hostname validation,
// address pinning, TLS, HTTP authentication, parsing and limits run as shipped.
func proxyTestClient(t *testing.T, handler http.Handler) (*Client, *atomic.Int32) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	dials := &atomic.Int32{}
	base := server.Client().Transport.(*http.Transport).Clone()
	base.Proxy = func(*http.Request) (*url.URL, error) {
		t.Error("private discovery must not use a forward proxy")
		return nil, errors.New("unexpected forward proxy")
	}
	base.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "100.64.0.10:443" {
			return nil, fmt.Errorf("unapproved discovery destination %s", address)
		}
		dials.Add(1)
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, server.Listener.Addr().String())
	}
	return &Client{
		HTTPClient: &http.Client{Transport: base},
		Resolver: &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
			t.Error("a pinned proxy must not consult caller-controlled DNS")
			return nil, errors.New("unexpected DNS lookup")
		}},
	}, dials
}

func privateRequest() Request {
	return Request{
		CatalogID: "custom", UpstreamURL: "https://example.com", APIKey: "test-secret",
		Proxy: &ProxyTarget{Host: "example.com", Addresses: []netip.Addr{netip.MustParseAddr("100.64.0.10")}},
	}
}

func TestFetchPrivateProxy(t *testing.T) {
	for _, catalogID := range []string{"custom", "openai_api"} {
		t.Run(catalogID, func(t *testing.T) {
			client, dials := proxyTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "Bearer test-secret", r.Header.Get("Authorization"), "send the provider credential")
				assert.Equal(t, "/v1/models", r.URL.Path, "request the OpenAI model list")
				assert.Equal(t, "example.com", r.Host, "route to the registered service")
				assert.Equal(t, "example.com", r.TLS.ServerName, "verify the registered service's certificate")
				_, _ = w.Write([]byte(`{"data":[{"id":"local-model"},{"id":"gpt-4o-mini"}]}`))
			}))
			req := privateRequest()
			req.CatalogID = catalogID
			models, err := client.Fetch(t.Context(), req)
			require.NoError(t, err)
			require.Len(t, models, 2, "return both discovered models")
			assert.False(t, models[0].PricingKnown, "unknown models stay unpriced")
			assert.Equal(t, catalogID == "openai_api", models[1].PricingKnown, "retain catalog-specific pricing")
			assert.EqualValues(t, 1, dials.Load(), "dial only the current proxy address")
		})
	}
}

func TestPrivateProxyRejectsOtherDestinations(t *testing.T) {
	for _, host := range []string{"example.com.attacker.invalid", "169.254.169.254", "127.0.0.1", "10.0.0.1", "[::1]"} {
		t.Run(host, func(t *testing.T) {
			req := privateRequest()
			req.UpstreamURL = "https://" + host
			_, err := (&Client{}).Fetch(t.Context(), req)
			require.ErrorIs(t, err, ErrInvalidRequest)
		})
	}
	for _, ip := range []string{"127.0.0.1", "::1", "169.254.169.254", "::ffff:169.254.169.254", "fe80::1", "0.0.0.0", "224.0.0.1"} {
		t.Run(ip, func(t *testing.T) {
			req := privateRequest()
			req.Proxy.Addresses = []netip.Addr{netip.MustParseAddr(ip)}
			_, err := (&Client{}).Fetch(t.Context(), req)
			require.ErrorIs(t, err, ErrInvalidRequest)
		})
	}
}

func TestPrivateProxyRefusesRedirects(t *testing.T) {
	for _, code := range []int{301, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			client, dials := proxyTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "https://169.254.169.254/latest/meta-data/", code)
			}))
			_, err := client.Fetch(t.Context(), privateRequest())
			var vendor *VendorStatusError
			require.ErrorAs(t, err, &vendor)
			assert.Equal(t, code, vendor.Status, "report the redirect without following it")
			assert.EqualValues(t, 1, dials.Load(), "never dial the redirected destination")
		})
	}
}

func TestPrivateProxyVerifiesTLS(t *testing.T) {
	for _, wrongName := range []bool{false, true} {
		t.Run(fmt.Sprint(wrongName), func(t *testing.T) {
			client, _ := proxyTestClient(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("no credential may reach an unverified server")
			}))
			req := privateRequest()
			if wrongName {
				req.UpstreamURL = "https://wrong.example"
				req.Proxy.Host = "wrong.example"
			} else {
				tlsConfig := client.HTTPClient.Transport.(*http.Transport).TLSClientConfig
				tlsConfig.RootCAs = x509.NewCertPool()
				tlsConfig.InsecureSkipVerify = true // The private path must still verify.
			}
			_, err := client.Fetch(t.Context(), req)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "certificate", "reject untrusted certificates and hostname mismatches")
		})
	}
}

func TestPrivateProxyResponseLimit(t *testing.T) {
	client, _ := proxyTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"data":[{"id":"%s"}]}`, strings.Repeat("x", maxListingBytes))
	}))
	_, err := client.Fetch(t.Context(), privateRequest())
	require.ErrorIs(t, err, ErrUnparseableListing)
}

func TestPrivateProxyCancellation(t *testing.T) {
	client, _ := proxyTestClient(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, err := client.Fetch(ctx, privateRequest())
	require.ErrorIs(t, err, context.DeadlineExceeded)
}
