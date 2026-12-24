package dns01

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/certificate"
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
	fastAccountKeyRetries(t, func(time.Duration) {})

	_, err := loadOrCreateAccountKey(dir)
	assert.Error(t, err, "a corrupt key must not be silently replaced")
}

func TestParseResolvers(t *testing.T) {
	got, err := parseResolvers([]string{" 1.1.1.1 ", "8.8.8.8:53", "", "dns.example.com", "[2606:4700:4700::1111]:53", "2001:db8::1"})
	require.NoError(t, err)
	assert.Equal(t, []string{"1.1.1.1", "8.8.8.8:53", "dns.example.com", "[2606:4700:4700::1111]:53", "2001:db8::1"}, got, "valid resolvers")

	for _, bad := range []string{"1.1.1.1:notaport", "1.1.1.1:70000", ":53", "a:b:c", "1.1.1.1:0", "[2001:db8::1]:0", "dns.example.com:00"} {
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

func TestNewIssuer_BadCACertificatesFile(t *testing.T) {
	tests := []struct {
		name  string
		write bool
	}{
		{name: "missing file"},
		{name: "no PEM certificate", write: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			isolateCNAMEEnv(t)
			caFile := filepath.Join(t.TempDir(), "ca.pem")
			if tc.write {
				require.NoError(t, os.WriteFile(caFile, []byte("not a certificate"), 0o600))
			}
			t.Setenv(envCACertificates, caFile)

			dir := t.TempDir()
			_, err := NewIssuer(Config{CertDir: dir}, withChallengeProvider(nopProvider{}))
			require.Error(t, err, "an unloadable CA file must fail at construction")
			assert.Contains(t, err.Error(), "LEGO_CA_CERTIFICATES", "the error must name the variable to fix")
			assert.Contains(t, err.Error(), caFile, "the error must name the file")
			assert.NoFileExists(t, filepath.Join(dir, accountKeyFile), "no account key may be created")
		})
	}
}

func TestNewIssuer_CACertificatesFileIsReadOnce(t *testing.T) {
	isolateCNAMEEnv(t)
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	require.NoError(t, os.WriteFile(caFile, data, 0o600))
	t.Setenv(envCACertificates, caFile)

	issuer, err := NewIssuer(Config{CertDir: t.TempDir(), DirectoryURL: srv.URL + "/dir"},
		withChallengeProvider(nopProvider{}))
	require.NoError(t, err, "a valid CA file must be accepted")

	// The file disappears between startup and the first order. setupClient is
	// called directly because a panic inside Obtain would end the test binary.
	require.NoError(t, os.Remove(caFile))
	assert.NotPanics(t, func() { _, err = issuer.setupClient() }, "client setup must not load the CA file again")
	assert.Error(t, err, "the CA's failure must be reported")
	assert.Positive(t, hits.Load(), "the CA must be reached using the certificate loaded at construction")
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

func TestNewIssuer_EABPair(t *testing.T) {
	tests := []struct {
		name    string
		kid     string
		hmacKey string
		wantErr bool
	}{
		{name: "neither set"},
		{name: "both set", kid: "kid", hmacKey: "c2VjcmV0"},
		{name: "key ID only", kid: "kid", wantErr: true},
		{name: "HMAC key only", hmacKey: "c2VjcmV0", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			isolateCNAMEEnv(t)

			issuer, err := NewIssuer(Config{CertDir: t.TempDir(), EABKID: tc.kid, EABHMACKey: tc.hmacKey},
				withChallengeProvider(nopProvider{}))
			if tc.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "must be set together", "a half-configured EAB pair must be rejected")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.kid, issuer.eabKID, "the EAB key ID must be kept")
			assert.Equal(t, tc.hmacKey, issuer.eabHMACKey, "the EAB HMAC key must be kept")
		})
	}
}

// waitingContext reports when Obtain starts waiting on it, which happens only
// after Obtain has joined or started the order for its names.
type waitingContext struct {
	context.Context
	once    sync.Once
	waiting chan struct{}
}

func newWaitingContext(ctx context.Context) *waitingContext {
	return &waitingContext{Context: ctx, waiting: make(chan struct{})}
}

func (c *waitingContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

// blockingOrder stands in for lego's order: it records each call and blocks
// until release is closed, then returns a certificate naming its domains.
type blockingOrder struct {
	calls   atomic.Int32
	started chan []string
	release chan struct{}
}

func newBlockingOrder() *blockingOrder {
	return &blockingOrder{started: make(chan []string, 8), release: make(chan struct{})}
}

func (o *blockingOrder) order(names []string) (*certificate.Resource, error) {
	o.calls.Add(1)
	o.started <- names
	<-o.release
	joined := strings.Join(names, ",")
	return &certificate.Resource{PrivateKey: []byte("key:" + joined), Certificate: []byte("cert:" + joined)}, nil
}

type obtainResult struct {
	key, cert []byte
	err       error
}

func obtainAsync(issuer *Issuer, ctx context.Context, names []string) <-chan obtainResult {
	out := make(chan obtainResult, 1)
	go func() {
		key, cert, err := issuer.Obtain(ctx, names)
		out <- obtainResult{key: key, cert: cert, err: err}
	}()
	return out
}

func newOrderIssuer(t *testing.T, order *blockingOrder) *Issuer {
	t.Helper()
	isolateCNAMEEnv(t)
	issuer, err := NewIssuer(Config{CertDir: t.TempDir()},
		withChallengeProvider(nopProvider{}), withOrder(order.order))
	require.NoError(t, err)
	return issuer
}

func TestObtain_CancelledContextStartsNoOrder(t *testing.T) {
	order := newBlockingOrder()
	close(order.release)
	issuer := newOrderIssuer(t, order)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := issuer.Obtain(ctx, []string{"app.example.com"})
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled, "the caller's cancellation must be returned")

	// A follow-up order for other names completes, so an order started by the
	// cancelled call would have been recorded before this one returns.
	_, _, err = issuer.Obtain(context.Background(), []string{"other.example.com"})
	require.NoError(t, err)
	select {
	case names := <-order.started:
		assert.Equal(t, []string{"other.example.com"}, names, "only the live call may start an order")
	default:
		t.Fatal("the live call must start an order")
	}
	select {
	case names := <-order.started:
		t.Fatalf("a cancelled call started an order for %v", names)
	case <-time.After(100 * time.Millisecond):
	}
	assert.Equal(t, int32(1), order.calls.Load(), "a cancelled context must not start an order")
}

func TestObtain_JoinsInFlightOrder(t *testing.T) {
	order := newBlockingOrder()
	issuer := newOrderIssuer(t, order)

	// The first caller gives up while its order is still running.
	ctx, cancel := context.WithCancel(context.Background())
	first := obtainAsync(issuer, ctx, []string{"app.example.com", "www.example.com"})
	<-order.started
	cancel()
	r := <-first
	assert.ErrorIs(t, r.err, context.Canceled, "the first caller must stop waiting on cancellation")

	// Two later callers ask for the same names, one in another order. Both
	// are waiting before the running order is allowed to finish.
	ctx2 := newWaitingContext(context.Background())
	ctx3 := newWaitingContext(context.Background())
	second := obtainAsync(issuer, ctx2, []string{"www.example.com", "app.example.com"})
	third := obtainAsync(issuer, ctx3, []string{"app.example.com", "www.example.com"})
	<-ctx2.waiting
	<-ctx3.waiting
	close(order.release)

	for _, ch := range []<-chan obtainResult{second, third} {
		r := <-ch
		require.NoError(t, r.err)
		assert.Equal(t, []byte("key:app.example.com,www.example.com"), r.key, "the in-flight order's key must be returned")
		assert.Equal(t, []byte("cert:app.example.com,www.example.com"), r.cert, "the in-flight order's chain must be returned")
	}
	assert.Equal(t, int32(1), order.calls.Load(), "callers for the same names must share one order")
}

// abandonOrder starts an order for names whose only caller stops waiting, then
// lets the order finish and returns once singleflight has forgotten it.
func abandonOrder(t *testing.T, issuer *Issuer, started <-chan []string, release chan<- struct{}, names []string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	first := obtainAsync(issuer, ctx, names)
	<-started
	cancel()
	r := <-first
	require.ErrorIs(t, r.err, context.Canceled, "the only caller must stop waiting on cancellation")

	close(release)
	// Do joins the order's flight while it is registered and returns only
	// after singleflight removed it, so a later Obtain cannot join it.
	_, _, _ = issuer.flights.Do(flightKey(names), func() (any, error) { return struct{}{}, nil })
}

func TestObtain_KeepsResultOfAbandonedOrder(t *testing.T) {
	order := newBlockingOrder()
	issuer := newOrderIssuer(t, order)
	names := []string{"app.example.com", "www.example.com"}

	abandonOrder(t, issuer, order.started, order.release, names)

	// The certificate the CA issued for nobody is handed to the next caller,
	// whose names may come in another order, instead of a second order.
	key, cert, err := issuer.Obtain(context.Background(), []string{"www.example.com", "app.example.com"})
	require.NoError(t, err)
	assert.Equal(t, []byte("key:app.example.com,www.example.com"), key, "the abandoned order's key must be returned")
	assert.Equal(t, []byte("cert:app.example.com,www.example.com"), cert, "the abandoned order's chain must be returned")
	assert.Equal(t, int32(1), order.calls.Load(), "the abandoned order's result must be reused, not ordered again")
}

func TestObtain_KeptResultIsHandedOutOnce(t *testing.T) {
	order := newBlockingOrder()
	issuer := newOrderIssuer(t, order)
	names := []string{"app.example.com"}

	abandonOrder(t, issuer, order.started, order.release, names)
	_, _, err := issuer.Obtain(context.Background(), names)
	require.NoError(t, err)
	require.Equal(t, int32(1), order.calls.Load(), "the kept result must serve the first later caller")

	// Once collected, the kept result is gone and a renewal places a new order.
	_, cert, err := issuer.Obtain(context.Background(), names)
	require.NoError(t, err)
	assert.Equal(t, []byte("cert:app.example.com"), cert, "the new order's chain must be returned")
	assert.Equal(t, int32(2), order.calls.Load(), "a collected result must not be handed out again")
}

// fakeClock is a clock the test advances; the order's flight reads it from
// another goroutine.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func TestObtain_ExpiredKeptResultIsNotHandedOut(t *testing.T) {
	isolateCNAMEEnv(t)
	order := newBlockingOrder()
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	issuer, err := NewIssuer(Config{CertDir: t.TempDir()},
		withChallengeProvider(nopProvider{}), withOrder(order.order), withClock(clock.Now))
	require.NoError(t, err)
	names := []string{"app.example.com"}

	abandonOrder(t, issuer, order.started, order.release, names)
	issuer.keptMu.Lock()
	require.Len(t, issuer.kept, 1, "the abandoned order's result must be kept at first")
	issuer.keptMu.Unlock()

	// Another replica's certificate served this one meanwhile, so the next
	// Obtain is a renewal long after the order finished.
	clock.Advance(keptResultMaxAge + time.Second)

	_, cert, err := issuer.Obtain(context.Background(), names)
	require.NoError(t, err)
	assert.Equal(t, []byte("cert:app.example.com"), cert, "the new order's chain must be returned")
	assert.Equal(t, int32(2), order.calls.Load(), "an expired kept result must not answer a renewal")
	issuer.keptMu.Lock()
	assert.Empty(t, issuer.kept, "the expired result must be dropped and the new one collected")
	issuer.keptMu.Unlock()
}

func TestObtain_FailedAbandonedOrderKeepsNothing(t *testing.T) {
	isolateCNAMEEnv(t)
	started := make(chan []string, 2)
	release := make(chan struct{})
	var calls atomic.Int32
	order := func(names []string) (*certificate.Resource, error) {
		started <- names
		if calls.Add(1) == 1 {
			<-release
			return nil, errors.New("CA rejected the order")
		}
		return &certificate.Resource{PrivateKey: []byte("key"), Certificate: []byte("cert")}, nil
	}
	issuer, err := NewIssuer(Config{CertDir: t.TempDir()}, withChallengeProvider(nopProvider{}), withOrder(order))
	require.NoError(t, err)
	names := []string{"app.example.com"}

	abandonOrder(t, issuer, started, release, names)

	_, cert, err := issuer.Obtain(context.Background(), names)
	require.NoError(t, err, "the next caller must get a certificate from a new order")
	assert.Equal(t, []byte("cert"), cert, "the new order's chain must be returned")
	assert.Equal(t, int32(2), calls.Load(), "a failed abandoned order must not satisfy a later caller")
}

func TestObtain_DifferentNamesDoNotShareAnOrder(t *testing.T) {
	order := newBlockingOrder()
	issuer := newOrderIssuer(t, order)

	ctxA := newWaitingContext(context.Background())
	ctxB := newWaitingContext(context.Background())
	a := obtainAsync(issuer, ctxA, []string{"a.example.com"})
	b := obtainAsync(issuer, ctxB, []string{"b.example.com"})
	<-ctxA.waiting
	<-ctxB.waiting
	<-order.started
	<-order.started
	close(order.release)

	ra, rb := <-a, <-b
	require.NoError(t, ra.err)
	require.NoError(t, rb.err)
	assert.Equal(t, []byte("cert:a.example.com"), ra.cert, "each caller must get its own certificate")
	assert.Equal(t, []byte("cert:b.example.com"), rb.cert, "each caller must get its own certificate")
	assert.Equal(t, int32(2), order.calls.Load(), "different names must place separate orders")
}
