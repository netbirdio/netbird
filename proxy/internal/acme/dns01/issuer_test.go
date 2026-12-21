package dns01

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	legodns01 "github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// nopProvider satisfies challenge.Provider without touching DNS.
type nopProvider struct{}

func (nopProvider) Present(string, string, string) error { return nil }
func (nopProvider) CleanUp(string, string, string) error { return nil }

// isolateCNAMEEnv unsets lego's CNAME switch for the test and restores the
// previous value afterwards, since NewIssuer sets it process-wide.
func isolateCNAMEEnv(t *testing.T) {
	t.Helper()
	unsetEnv(t, envDisableCNAMESupport)
}

func TestAccountKey_CreatedOnceAndReloaded(t *testing.T) {
	dir := t.TempDir()

	first, err := loadOrCreateAccountKey(dir)
	require.NoError(t, err)
	path := filepath.Join(dir, accountKeyFile)
	require.FileExists(t, path)
	if runtime.GOOS != "windows" {
		st, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), st.Mode().Perm(), "the account key must be private")
	}

	second, err := loadOrCreateAccountKey(dir)
	require.NoError(t, err)
	assert.True(t, first.Equal(second), "the stored key must be reloaded, not replaced")

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "no temporary files may be left behind")
}

func TestAccountKey_ConcurrentCreationConverges(t *testing.T) {
	dir := t.TempDir()
	const racers = 16

	keys := make([][]byte, racers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			key, err := loadOrCreateAccountKey(dir)
			if !assert.NoError(t, err) {
				return
			}
			der, err := x509.MarshalECPrivateKey(key)
			if assert.NoError(t, err) {
				keys[i] = der
			}
		}()
	}
	close(start)
	wg.Wait()

	for i := 1; i < racers; i++ {
		assert.Equal(t, keys[0], keys[i], "every caller must end up with the same account key")
	}
	stored, err := readAccountKey(filepath.Join(dir, accountKeyFile))
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(stored)
	require.NoError(t, err)
	assert.Equal(t, keys[0], der, "the key on disk must be the one returned")
}

func TestAccountKey_CorruptFileIsAnError(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, accountKeyFile), []byte("garbage"), 0o600))

	_, err := loadOrCreateAccountKey(dir)
	assert.Error(t, err, "a corrupt key must not be silently replaced")
}

func TestParseResolvers(t *testing.T) {
	got, err := parseResolvers([]string{" 1.1.1.1 ", "8.8.8.8:53", "", "dns.example.com", "[2606:4700:4700::1111]:53", "2001:db8::1"})
	require.NoError(t, err)
	assert.Equal(t, []string{"1.1.1.1", "8.8.8.8:53", "dns.example.com", "[2606:4700:4700::1111]:53", "2001:db8::1"}, got, "valid resolvers")

	for _, bad := range []string{"1.1.1.1:notaport", "1.1.1.1:70000", ":53", "a:b:c"} {
		_, err := parseResolvers([]string{bad})
		assert.Error(t, err, "resolver %q must be rejected", bad)
	}
}

func TestNewIssuer_Validation(t *testing.T) {
	clearCloudflareEnv(t)

	_, err := NewIssuer(Config{CertDir: t.TempDir(), Provider: ProviderCloudflare})
	require.Error(t, err, "missing provider credentials must fail at construction")
	assert.Contains(t, err.Error(), "CLOUDFLARE_DNS_API_TOKEN")

	_, err = NewIssuer(Config{CertDir: t.TempDir(), Provider: "powerdns"})
	assert.Error(t, err, "an unknown provider must fail at construction")

	_, err = NewIssuer(Config{CertDir: t.TempDir(), Resolvers: []string{"1.1.1.1:x"}}, withChallengeProvider(nopProvider{}))
	assert.Error(t, err, "an invalid resolver must fail at construction")

	_, err = NewIssuer(Config{CertDir: t.TempDir(), EABKID: "kid", EABHMACKey: "not base64!"}, withChallengeProvider(nopProvider{}))
	assert.Error(t, err, "an undecodable EAB key must fail at construction")

	_, err = NewIssuer(Config{}, withChallengeProvider(nopProvider{}))
	assert.Error(t, err, "a certificate directory is required")
}

func TestNewIssuer_DoesNotContactCA(t *testing.T) {
	isolateCNAMEEnv(t)
	var hits int
	var mu sync.Mutex
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	issuer, err := NewIssuer(Config{CertDir: dir, DirectoryURL: srv.URL + "/dir", EABKID: "kid", EABHMACKey: "c2VjcmV0"},
		withChallengeProvider(nopProvider{}), withHTTPClient(srv.Client()))
	require.NoError(t, err)
	assert.NotNil(t, issuer)
	assert.FileExists(t, filepath.Join(dir, accountKeyFile), "the account key is created at construction")
	mu.Lock()
	assert.Zero(t, hits, "construction must not contact the CA")
	mu.Unlock()

	// The CA failing is reported by Obtain and retried on the next call.
	_, _, err = issuer.Obtain(context.Background(), []string{"app.example.com"})
	assert.Error(t, err, "an unavailable CA must fail the order")
	_, _, err = issuer.Obtain(context.Background(), []string{"app.example.com"})
	assert.Error(t, err)
	mu.Lock()
	assert.GreaterOrEqual(t, hits, 2, "client setup must be retried after a failure")
	mu.Unlock()
}

func TestObtain_ReturnsOnContextCancel(t *testing.T) {
	isolateCNAMEEnv(t)
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	// Unblock the handler before Close waits for it.
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	issuer, err := NewIssuer(Config{CertDir: t.TempDir(), DirectoryURL: srv.URL + "/dir"},
		withChallengeProvider(nopProvider{}), withHTTPClient(srv.Client()))
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, err = issuer.Obtain(ctx, []string{"app.example.com"})
	require.Error(t, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded, "the caller's deadline must end the wait")
	assert.Less(t, time.Since(start), 5*time.Second, "Obtain must not wait for the stalled CA")
}

func TestNewIssuer_ChallengeOptionsOrder(t *testing.T) {
	isolateCNAMEEnv(t)
	var applied []string
	extra := func(*legodns01.Challenge) error {
		applied = append(applied, "extra")
		return nil
	}
	issuer, err := NewIssuer(Config{CertDir: t.TempDir(), Resolvers: []string{"192.0.2.53"}},
		withChallengeProvider(nopProvider{}), withChallengeOptions(extra))
	require.NoError(t, err)
	require.Len(t, issuer.challengeOpts, 2, "the resolver option and the injected one")

	// The injected option runs last, so a test can override the resolvers.
	require.NoError(t, issuer.challengeOpts[1](nil))
	assert.Equal(t, []string{"extra"}, applied, "the injected option must come after the resolver option")
}

func TestNewIssuer_CNAMEFollowing(t *testing.T) {
	tests := []struct {
		name    string
		follow  bool
		preset  string
		want    string
		warning bool
	}{
		{name: "off by default", want: "true"},
		{name: "on when configured", follow: true, want: "false"},
		{name: "matching environment is kept quietly", preset: "true", want: "true"},
		{name: "conflicting environment is overridden", preset: "false", want: "true", warning: true},
		{name: "conflict with following on", follow: true, preset: "1", want: "false", warning: true},
		{name: "unparseable environment is overridden", preset: "maybe", want: "true", warning: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			isolateCNAMEEnv(t)
			if tc.preset != "" {
				t.Setenv(envDisableCNAMESupport, tc.preset)
			}
			var out bytes.Buffer
			logger := log.New()
			logger.SetOutput(&out)

			_, err := NewIssuer(Config{CertDir: t.TempDir(), FollowCNAME: tc.follow, Logger: logger},
				withChallengeProvider(nopProvider{}))
			require.NoError(t, err)

			assert.Equal(t, tc.want, os.Getenv(envDisableCNAMESupport), "lego's CNAME switch must follow the setting")
			if tc.warning {
				assert.Contains(t, out.String(), "level=warning", "a conflicting environment value must be reported")
				assert.Contains(t, out.String(), "--acme-dns-follow-cname", "the warning must say the flag wins")
			} else {
				assert.NotContains(t, out.String(), "level=warning", "no warning without a conflict")
			}
		})
	}
}

func TestIssuer_Authority(t *testing.T) {
	isolateCNAMEEnv(t)

	issuer, err := NewIssuer(Config{CertDir: t.TempDir()}, withChallengeProvider(nopProvider{}))
	require.NoError(t, err)
	assert.Equal(t, lego.LEDirectoryProduction, issuer.Authority(), "an empty directory defaults to Let's Encrypt production")

	const staging = "https://acme-staging-v02.api.letsencrypt.org/directory"
	issuer, err = NewIssuer(Config{CertDir: t.TempDir(), DirectoryURL: staging}, withChallengeProvider(nopProvider{}))
	require.NoError(t, err)
	assert.Equal(t, staging, issuer.Authority(), "a configured directory is reported as is")
}

func TestSingleCause(t *testing.T) {
	cause := errors.New("[app.example.com] acme: error presenting token")
	other := errors.New("[www.example.com] acme: error presenting token")

	// errors.Join stands in for lego's per-domain error list, which exposes
	// its causes the same way.
	list := errors.Join(cause)
	assert.Same(t, cause, singleCause([]string{"app.example.com"}, list), "a one-name order returns its only cause")

	two := errors.Join(cause, other)
	assert.Same(t, two, singleCause([]string{"app.example.com", "www.example.com"}, two), "several names keep the full list")
	assert.Same(t, two, singleCause([]string{"app.example.com"}, two), "several causes keep the full list")

	plain := errors.New("acme: error: 429")
	assert.Same(t, plain, singleCause([]string{"app.example.com"}, plain), "an error without a cause list is returned unchanged")
}
