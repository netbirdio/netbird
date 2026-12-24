package acme

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCertNameFor(t *testing.T) {
	tests := []struct {
		name     string
		host     string
		wildcard bool
		want     certName
		wantErr  bool
	}{
		{name: "exact mode keeps the host", host: "app.proxy.example.com", want: "app.proxy.example.com"},
		{name: "exact mode apex", host: "example.com", want: "example.com"},
		{name: "wildcard covers siblings", host: "app.proxy.example.com", wildcard: true, want: "*.proxy.example.com"},
		{name: "wildcard at registrable domain", host: "app.example.com", wildcard: true, want: "*.example.com"},
		{name: "apex has a public suffix parent", host: "example.com", wildcard: true, want: "example.com"},
		{name: "multi-label public suffix parent", host: "example.co.uk", wildcard: true, want: "example.co.uk"},
		{name: "below multi-label public suffix", host: "app.example.co.uk", wildcard: true, want: "*.example.co.uk"},
		{name: "private public suffix parent", host: "user.github.io", wildcard: true, want: "user.github.io"},
		{name: "unlisted single-label parent", host: "app.internal", wildcard: true, want: "app.internal"},
		{name: "below unlisted TLD", host: "app.corp.internal", wildcard: true, want: "*.corp.internal"},
		{name: "single label", host: "localhost", wildcard: true, want: "localhost"},
		{name: "case and trailing dot normalized", host: "App.Proxy.Example.COM.", wildcard: true, want: "*.proxy.example.com"},
		{name: "punycode host", host: "xn--bcher-kva.example.com", wildcard: true, want: "*.example.com"},
		{name: "punycode parent", host: "app.xn--bcher-kva.example", wildcard: true, want: "*.xn--bcher-kva.example"},
		{name: "empty host", host: "", wantErr: true},
		{name: "wildcard service domain", host: "*.example.com", wildcard: true, wantErr: true},
		{name: "path traversal", host: "../etc/passwd", wantErr: true},
		{name: "slash", host: "a/b.example.com", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := certNameFor(tc.host, tc.wildcard)
			if tc.wantErr {
				assert.Error(t, err, "host %q must be rejected", tc.host)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got, "certificate name for %q", tc.host)
		})
	}
}

func TestCertNameFileAndLockNames(t *testing.T) {
	exact := certName("app.example.com")
	assert.Equal(t, "app.example.com", exact.fileName(), "exact names use autocert's DirCache key")
	assert.Equal(t, "app.example.com", exact.lockKey(), "exact names lock on the host")
	assert.Equal(t, "app.example.com+authority", exact.authorityKey(), "the issuer record sits next to the certificate")

	wc := certName("*.example.com")
	assert.True(t, wc.isWildcard(), "wildcard detected")
	assert.Equal(t, "example.com+wildcard", wc.fileName(), "wildcard file name must not be a valid host name")
	assert.Equal(t, "_wildcard.example.com", wc.lockKey(), "wildcard lock key must be a valid host name for flock")
	assert.Equal(t, "example.com+wildcard+authority", wc.authorityKey(), "the issuer record sits next to the wildcard file")

	// The flock locker accepts the wildcard lock key.
	unlock, err := newFlockLocker(t.TempDir(), nil).Lock(t.Context(), wc.lockKey())
	require.NoError(t, err)
	unlock()
}
