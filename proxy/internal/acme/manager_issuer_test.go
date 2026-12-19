package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/proxy/internal/types"
	"github.com/netbirdio/netbird/shared/management/domain"
)

// fakeIssuer mints certificates from an in-test CA in place of a real ACME
// CA reached through DNS-01.
type fakeIssuer struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	serial atomic.Int64

	mu    sync.Mutex
	calls map[string]int
	// failWith, when set, is returned by every Obtain.
	failWith error
	// gate, when set, blocks Obtain until it is closed or ctx ends.
	gate chan struct{}
	// entered receives a value each time Obtain starts.
	entered chan string
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fake issuer CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	f := &fakeIssuer{caCert: caCert, caKey: caKey, calls: make(map[string]int), entered: make(chan string, 64)}
	f.serial.Store(100)
	return f
}

func (f *fakeIssuer) Obtain(ctx context.Context, names []string) ([]byte, []byte, error) {
	f.mu.Lock()
	for _, n := range names {
		f.calls[n]++
	}
	failWith, gate := f.failWith, f.gate
	f.mu.Unlock()
	select {
	case f.entered <- names[0]:
	default:
	}

	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}
	if failWith != nil {
		return nil, nil, failWith
	}
	return f.mint(names, time.Now().Add(-time.Minute), time.Now().Add(90*24*time.Hour))
}

func (f *fakeIssuer) mint(names []string, notBefore, notAfter time.Time) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(f.serial.Add(1)),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, f.caCert, &key.PublicKey, f.caKey)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	var chain bytes.Buffer
	if err := pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		return nil, nil, err
	}
	if err := pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: f.caCert.Raw}); err != nil {
		return nil, nil, err
	}
	return keyPEM, chain.Bytes(), nil
}

func (f *fakeIssuer) callsFor(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[name]
}

func (f *fakeIssuer) totalCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	var n int
	for _, c := range f.calls {
		n += c
	}
	return n
}

func (f *fakeIssuer) setFail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failWith = err
}

func (f *fakeIssuer) setGate(gate chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gate = gate
}

type notification struct {
	serviceID types.ServiceID
	domain    string
}

type recordingNotifier struct {
	mu   sync.Mutex
	seen []notification
}

func (n *recordingNotifier) NotifyCertificateIssued(_ context.Context, _ types.AccountID, serviceID types.ServiceID, d string, _ time.Time) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.seen = append(n.seen, notification{serviceID: serviceID, domain: d})
	return nil
}

func (n *recordingNotifier) domains() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]string, 0, len(n.seen))
	for _, s := range n.seen {
		out = append(out, s.domain)
	}
	slices.Sort(out)
	return out
}

type issuerTestEnv struct {
	mgr      *Manager
	issuer   *fakeIssuer
	notifier *recordingNotifier
	certDir  string
	logs     *syncBuffer
}

func newIssuerTestEnv(t *testing.T, wildcard bool) *issuerTestEnv {
	t.Helper()
	return newIssuerTestEnvInDir(t, t.TempDir(), wildcard)
}

func newIssuerTestEnvInDir(t *testing.T, certDir string, wildcard bool) *issuerTestEnv {
	t.Helper()
	env := &issuerTestEnv{
		issuer:   newFakeIssuer(t),
		notifier: &recordingNotifier{},
		certDir:  certDir,
		logs:     &syncBuffer{},
	}
	logger := log.New()
	logger.SetOutput(env.logs)
	logger.SetLevel(log.DebugLevel)

	mgr, err := NewManager(ManagerConfig{
		CertDir:        certDir,
		ACMEURL:        "https://acme.invalid/directory",
		LockMethod:     CertLockFlock,
		Issuer:         env.issuer,
		IssuerWildcard: wildcard,
	}, env.notifier, logger, nil)
	require.NoError(t, err)
	mgr.retryDelay = func(int) time.Duration { return 20 * time.Millisecond }
	env.mgr = mgr

	// Background issuance must finish before the temp dir is removed.
	t.Cleanup(func() {
		env.issuer.setGate(nil)
		assert.Eventually(t, func() bool { return mgr.PendingCerts() == 0 }, 10*time.Second, 10*time.Millisecond)
	})
	return env
}

func (e *issuerTestEnv) add(t *testing.T, d string) {
	t.Helper()
	wildcardHit := e.mgr.AddDomain(domain.Domain(d), types.AccountID("acc"), types.ServiceID("svc-"+d))
	require.False(t, wildcardHit, "issuer-managed domains are not static wildcard hits")
}

func (e *issuerTestEnv) waitReady(t *testing.T, domains ...string) {
	t.Helper()
	require.Eventually(t, func() bool {
		ready := e.mgr.ReadyDomains()
		for _, d := range domains {
			if !slices.Contains(ready, d) {
				return false
			}
		}
		return true
	}, 10*time.Second, 10*time.Millisecond, "domains %v should become ready", domains)
}

func (e *issuerTestEnv) served(t *testing.T, serverName string) *x509.Certificate {
	t.Helper()
	cert, err := e.mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: serverName})
	require.NoError(t, err, "a certificate for %q must be served", serverName)
	require.NotNil(t, cert.Leaf)
	return cert.Leaf
}

func TestIssuer_ObtainThenServe(t *testing.T) {
	env := newIssuerTestEnv(t, false)
	env.add(t, "app.example.com")
	env.waitReady(t, "app.example.com")

	leaf := env.served(t, "app.example.com")
	assert.Equal(t, []string{"app.example.com"}, leaf.DNSNames, "served certificate must be the issued one")
	assert.Equal(t, 1, env.issuer.callsFor("app.example.com"), "exactly one order")
	assert.Equal(t, []string{"app.example.com"}, env.notifier.domains(), "the service must be notified once")

	// The on-disk copy uses autocert's DirCache layout and key name.
	path := filepath.Join(env.certDir, "app.example.com")
	data, err := os.ReadFile(path)
	require.NoError(t, err, "issued certificate must be stored")
	block, rest := pem.Decode(data)
	require.NotNil(t, block)
	assert.Contains(t, block.Type, "PRIVATE KEY", "file must start with the private key")
	assert.Contains(t, string(rest), "BEGIN CERTIFICATE", "file must continue with the chain")
	if runtime.GOOS != "windows" {
		st, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), st.Mode().Perm(), "certificate file must be private")
	}

	cert, err := env.mgr.loadCachedCert(context.Background(), "app.example.com")
	require.NoError(t, err)
	assert.Equal(t, leaf.SerialNumber, cert.Leaf.SerialNumber, "disk and memory must hold the same certificate")
}

func TestIssuer_WildcardSharedBySiblings(t *testing.T) {
	env := newIssuerTestEnv(t, true)
	gate := make(chan struct{})
	env.issuer.setGate(gate)

	siblings := []string{"a.proxy.example.com", "b.proxy.example.com", "c.proxy.example.com"}
	for _, d := range siblings {
		env.add(t, d)
	}
	// Wait until the single order is in flight, then let it finish.
	select {
	case name := <-env.issuer.entered:
		assert.Equal(t, "*.proxy.example.com", name, "the order must be for the wildcard")
	case <-time.After(5 * time.Second):
		t.Fatal("no order was placed")
	}
	assert.Equal(t, 3, env.mgr.PendingCerts(), "every sibling waits for the shared order")
	close(gate)

	env.waitReady(t, siblings...)
	assert.Equal(t, 1, env.issuer.totalCalls(), "siblings must share one order")
	assert.Equal(t, siblings, env.notifier.domains(), "every waiting service must be notified")

	for _, d := range siblings {
		assert.Equal(t, []string{"*.proxy.example.com"}, env.served(t, d).DNSNames, "%s must be served the wildcard", d)
	}
	assert.FileExists(t, filepath.Join(env.certDir, "proxy.example.com+wildcard"))
	_, err := env.mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "unregistered.proxy.example.com"})
	assert.Error(t, err, "an unregistered sibling must not be served the wildcard")

	// A sibling added after issuance is ready without another order.
	env.add(t, "d.proxy.example.com")
	env.waitReady(t, "d.proxy.example.com")
	assert.Equal(t, 1, env.issuer.totalCalls(), "a later sibling must reuse the certificate")
}

func TestIssuer_WildcardFallsBackToExact(t *testing.T) {
	env := newIssuerTestEnv(t, true)
	env.add(t, "example.com")
	env.add(t, "user.github.io")
	env.waitReady(t, "example.com", "user.github.io")

	assert.Equal(t, 1, env.issuer.callsFor("example.com"), "apex gets its own certificate")
	assert.Equal(t, 1, env.issuer.callsFor("user.github.io"), "a public suffix parent gets no wildcard")
	assert.Zero(t, env.issuer.callsFor("*.com"), "never order a wildcard for a TLD")
	assert.Zero(t, env.issuer.callsFor("*.github.io"), "never order a wildcard for a public suffix")
	assert.Equal(t, []string{"example.com"}, env.served(t, "example.com").DNSNames)
}

func TestIssuer_UsesCertificateOnDisk(t *testing.T) {
	certDir := t.TempDir()
	writeCachedCert(t, certDir, "cached.example.com", 30*24*time.Hour)

	env := newIssuerTestEnvInDir(t, certDir, false)
	env.add(t, "cached.example.com")
	env.waitReady(t, "cached.example.com")

	assert.Zero(t, env.issuer.totalCalls(), "a valid certificate on disk must not be ordered again")
	assert.Equal(t, int64(2), env.served(t, "cached.example.com").SerialNumber.Int64(), "the cached certificate must be served")
	assert.Contains(t, env.logs.String(), "already on disk")
}

func TestIssuer_FailureIsRetried(t *testing.T) {
	env := newIssuerTestEnv(t, false)
	var delays []int
	var delaysMu sync.Mutex
	env.mgr.retryDelay = func(failures int) time.Duration {
		delaysMu.Lock()
		delays = append(delays, failures)
		delaysMu.Unlock()
		return 20 * time.Millisecond
	}
	env.issuer.setFail(errors.New("fake DNS provider: zone not found"))

	env.add(t, "retry.example.com")
	require.Eventually(t, func() bool {
		return env.issuer.callsFor("retry.example.com") >= 2
	}, 10*time.Second, 10*time.Millisecond, "a failed issuance must be retried")
	require.Eventually(t, func() bool {
		_, failed := env.mgr.FailedDomains()["retry.example.com"]
		return failed
	}, 10*time.Second, 10*time.Millisecond)
	assert.Contains(t, env.mgr.FailedDomains()["retry.example.com"], "zone not found", "the failure must carry the issuer error")
	_, err := env.mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "retry.example.com"})
	assert.Error(t, err, "nothing is served before issuance succeeds")

	env.issuer.setFail(nil)
	env.waitReady(t, "retry.example.com")
	assert.Equal(t, []string{"retry.example.com"}, env.served(t, "retry.example.com").DNSNames)
	assert.Equal(t, []string{"retry.example.com"}, env.notifier.domains(), "the service is notified once issuance succeeds")

	delaysMu.Lock()
	defer delaysMu.Unlock()
	require.GreaterOrEqual(t, len(delays), 2)
	assert.Equal(t, 1, delays[0], "the first retry uses the first backoff step")
	assert.Equal(t, 2, delays[1], "consecutive failures advance the backoff")
}

func TestIssueRetryDelay(t *testing.T) {
	assert.Equal(t, 5*time.Minute, issueRetryDelay(1), "first retry")
	assert.Equal(t, 10*time.Minute, issueRetryDelay(2), "second retry doubles")
	assert.Equal(t, 40*time.Minute, issueRetryDelay(4), "fourth retry")
	assert.Equal(t, time.Hour, issueRetryDelay(5), "capped at one hour")
	assert.Equal(t, time.Hour, issueRetryDelay(50), "stays capped")
}

func TestIssuer_UnknownSNIIsRefused(t *testing.T) {
	env := newIssuerTestEnv(t, true)
	gate := make(chan struct{})
	env.issuer.setGate(gate)
	env.add(t, "pending.example.com")
	<-env.issuer.entered

	for _, sni := range []string{"unknown.example.net", "", "pending.example.com", "a.b.example.com", "other.example.com"} {
		_, err := env.mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: sni})
		assert.Error(t, err, "SNI %q must not be served", sni)
	}
	assert.Equal(t, 1, env.issuer.totalCalls(), "unknown SNI must never trigger an order")
	close(gate)
}

func TestIssuer_RenewalSwapsCertificate(t *testing.T) {
	env := newIssuerTestEnv(t, false)
	env.add(t, "renew.example.com")
	env.waitReady(t, "renew.example.com")
	<-env.issuer.entered
	old := env.served(t, "renew.example.com")

	gate := make(chan struct{})
	env.issuer.setGate(gate)
	// 70 days in, the 90-day certificate is past its renewal point.
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.mgr.checkExpiry(context.Background(), time.Now().Add(70*24*time.Hour))
	}()
	select {
	case <-env.issuer.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("renewal did not start")
	}

	assert.Equal(t, old.SerialNumber, env.served(t, "renew.example.com").SerialNumber,
		"the old certificate must be served while renewal is in flight")
	close(gate)
	<-done

	renewed := env.served(t, "renew.example.com")
	assert.NotEqual(t, old.SerialNumber, renewed.SerialNumber, "the renewed certificate must be served")
	assert.Equal(t, 2, env.issuer.callsFor("renew.example.com"), "one issuance and one renewal")
	onDisk, err := env.mgr.loadCachedCert(context.Background(), "renew.example.com")
	require.NoError(t, err)
	assert.Equal(t, renewed.SerialNumber, onDisk.Leaf.SerialNumber, "the renewed certificate must be stored")
	assert.Contains(t, env.mgr.ReadyDomains(), "renew.example.com")
}

func TestIssuer_FailedRenewalKeepsCertificate(t *testing.T) {
	env := newIssuerTestEnv(t, false)
	env.add(t, "keep.example.com")
	env.waitReady(t, "keep.example.com")
	old := env.served(t, "keep.example.com")

	env.issuer.setFail(errors.New("fake CA unavailable"))
	env.mgr.checkExpiry(context.Background(), time.Now().Add(70*24*time.Hour))

	assert.Equal(t, 2, env.issuer.callsFor("keep.example.com"), "renewal must have been attempted")
	assert.Equal(t, old.SerialNumber, env.served(t, "keep.example.com").SerialNumber, "a failed renewal must keep the certificate")
	assert.Contains(t, env.mgr.ReadyDomains(), "keep.example.com", "a still-valid certificate keeps the domain ready")
	assert.Contains(t, env.logs.String(), "keeping the current one")

	env.mgr.checkExpiry(context.Background(), time.Now().Add(91*24*time.Hour))
	assert.Contains(t, env.mgr.FailedDomains(), "keep.example.com", "an expired certificate must mark the domain failed")
}

func TestIssuer_AdoptsCertificateRenewedByAnotherReplica(t *testing.T) {
	env := newIssuerTestEnv(t, true)
	env.add(t, "app.example.com")
	env.waitReady(t, "app.example.com")
	old := env.served(t, "app.example.com")

	// Another replica sharing the directory renewed the wildcard.
	keyPEM, chainPEM, err := env.issuer.mint([]string{"*.example.com"}, time.Now(), time.Now().Add(120*24*time.Hour))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(env.certDir, "example.com+wildcard"), slices.Concat(keyPEM, chainPEM), 0o600))

	env.mgr.checkExpiry(context.Background(), time.Now())
	adopted := env.served(t, "app.example.com")
	assert.NotEqual(t, old.SerialNumber, adopted.SerialNumber, "the newer certificate on disk must be served")
	assert.Equal(t, 1, env.issuer.totalCalls(), "adopting from disk must not order")
}

func TestIssuer_RemoveDomainDropsUnreferencedCertificate(t *testing.T) {
	env := newIssuerTestEnv(t, true)
	env.add(t, "a.example.com")
	env.add(t, "b.example.com")
	env.waitReady(t, "a.example.com", "b.example.com")

	env.mgr.RemoveDomain("a.example.com")
	env.served(t, "b.example.com")
	assert.Equal(t, 1, env.mgr.TotalDomains())

	env.mgr.RemoveDomain("b.example.com")
	_, err := env.mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "b.example.com"})
	assert.Error(t, err, "a certificate no domain references must not be served")
	assert.FileExists(t, filepath.Join(env.certDir, "example.com+wildcard"), "the file stays on disk")

	// Registering again reuses the file instead of ordering.
	env.add(t, "c.example.com")
	env.waitReady(t, "c.example.com")
	assert.Equal(t, 1, env.issuer.totalCalls(), "the stored certificate must be reused")
}

func TestIssuer_ServerTLSConfig(t *testing.T) {
	env := newIssuerTestEnv(t, false)
	cfg := env.mgr.ServerTLSConfig()
	assert.Equal(t, []string{"h2", "http/1.1"}, cfg.NextProtos, "dns-01 mode must not advertise acme-tls/1")
	require.NotNil(t, cfg.GetCertificate)

	autocertMgr, err := NewManager(ManagerConfig{CertDir: t.TempDir(), ACMEURL: "https://acme.invalid/directory"}, nil, nil, nil)
	require.NoError(t, err)
	assert.Contains(t, autocertMgr.ServerTLSConfig().NextProtos, "acme-tls/1", "autocert mode keeps tls-alpn-01")

	// autocert itself must refuse to order in issuer mode.
	assert.ErrorIs(t, env.mgr.Manager.HostPolicy(context.Background(), "app.example.com"), errIssuerManaged)
}
