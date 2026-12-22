package client

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDialTarget(t *testing.T) {
	for _, k := range []string{"NB_PROXY_URL", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(k, "")
	}
	const target = "flow.example.test:443"

	assert.Equal(t, target, dialTarget(target), "no proxy keeps the dns resolver")

	t.Setenv("NB_PROXY_URL", "http://proxy.example.test:3128")
	assert.Equal(t, "passthrough:///"+target, dialTarget(target), "proxy keeps the hostname for the dialer")

	// An excluded host still needs its name at the dialer: the dns resolver
	// would hand over an IP that the NO_PROXY hostname cannot match.
	t.Setenv("NO_PROXY", "flow.example.test")
	assert.Equal(t, "passthrough:///"+target, dialTarget(target), "excluded host keeps its name for the dialer")
}

// A flow URL without a port must reach the dialer with the port the dns
// resolver would have added, so a proxy gets a valid CONNECT target.
func TestNewClientDefaultsPort(t *testing.T) {
	for _, k := range []string{"NB_PROXY_URL", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(k, "")
	}

	tests := map[string]string{
		"https://flow.example":       "flow.example:443",
		"https://flow.example:8443":  "flow.example:8443",
		"http://flow.example":        "flow.example:443",
		"https://[2001:db8::1]":      "[2001:db8::1]:443",
		"https://[2001:db8::1]:8443": "[2001:db8::1]:8443",
		"https://flow.example:":      "flow.example:443",
	}
	for url, want := range tests {
		c, err := NewClient(url, "payload", "signature", time.Minute)
		require.NoError(t, err, url)
		assert.Equal(t, want, c.target, url)
		require.NoError(t, c.Close())
	}
}
