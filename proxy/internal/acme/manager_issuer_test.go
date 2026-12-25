package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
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

const (
	authorityA = "https://ca-a.test/directory"
	authorityB = "https://ca-b.test/directory"
)

// fakeSerialBlock gives every fake issuer its own serial range, so a served
// certificate's serial tells which issuer minted it.
var fakeSerialBlock atomic.Int64

// fakeIssuer mints certificates from an in-test CA in place of a real ACME
// CA reached through DNS-01.
type fakeIssuer struct {
	caCert    *x509.Certificate
	caKey     *ecdsa.PrivateKey
	serial    atomic.Int64
	authority string

	mu    sync.Mutex
	calls map[string]int
	// failWith, when set, is returned by every Obtain.
	failWith error
	// notAfter, when set, is the expiry of every certificate Obtain mints.
	notAfter time.Time
	// gate, when set, blocks Obtain until it is closed or ctx ends.
	gate chan struct{}
	// entered receives a value each time Obtain starts.
	entered chan string
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	return newFakeIssuerFor(t, authorityA)
}

func newFakeIssuerFor(t *testing.T, authority string) *fakeIssuer {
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
	f := &fakeIssuer{
		caCert:    caCert,
		caKey:     caKey,
		authority: authority,
		calls:     make(map[string]int),
		entered:   make(chan string, 64),
	}
	f.serial.Store(fakeSerialBlock.Add(1) * 1000)
	return f
}

func (f *fakeIssuer) Authority() string {
	return f.authority
}

func (f *fakeIssuer) Obtain(ctx context.Context, names []string) ([]byte, []byte, error) {
	f.mu.Lock()
	for _, n := range names {
		f.calls[n]++
	}
	failWith, gate, notAfter := f.failWith, f.gate, f.notAfter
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
	if !notAfter.IsZero() {
		return f.mint(names, notAfter.Add(-24*time.Hour), notAfter)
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

func (f *fakeIssuer) setNotAfter(notAfter time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.notAfter = notAfter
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
	// issuedAt is the issue time of the latest notification.
	issuedAt time.Time
}

func (n *recordingNotifier) NotifyCertificateIssued(_ context.Context, _ types.AccountID, serviceID types.ServiceID, d string, issuedAt time.Time) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.seen = append(n.seen, notification{serviceID: serviceID, domain: d})
	n.issuedAt = issuedAt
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

func (n *recordingNotifier) lastIssuedAt() time.Time {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.issuedAt
}

func (n *recordingNotifier) has(want notification) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Contains(n.seen, want)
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
	return newIssuerTestEnvWith(t, certDir, wildcard, newFakeIssuer(t))
}

// newIssuerTestEnvWith builds a manager around issuer. Several managers may
// share certDir and issuer to act as replicas.
func newIssuerTestEnvWith(t *testing.T, certDir string, wildcard bool, issuer *fakeIssuer) *issuerTestEnv {
	t.Helper()
	env := &issuerTestEnv{
		issuer:   issuer,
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
		assert.Eventually(t, func() bool { return mgr.PendingCerts() == 0 && !issuing(mgr) }, 10*time.Second, 10*time.Millisecond)
	})
	return env
}

// issuing reports whether an issuance, renewal or replacement still runs.
func issuing(mgr *Manager) bool {
	mgr.mu.RLock()
	defer mgr.mu.RUnlock()
	for _, mc := range mgr.certs {
		if mc.issuing {
			return true
		}
	}
	return false
}

// waitIdle waits until no issuance, renewal or replacement runs.
func (e *issuerTestEnv) waitIdle(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool { return !issuing(e.mgr) }, 10*time.Second, 10*time.Millisecond,
		"background issuance must finish")
}

type issuerRecordOnDisk struct {
	Authority   string `json:"authority"`
	Fingerprint string `json:"fingerprint"`
}

// readIssuerRecord returns the issuer record stored for the certificate file
// fileName, and false when there is no record.
func readIssuerRecord(t *testing.T, certDir, fileName string) (issuerRecordOnDisk, bool) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(certDir, fileName+"+authority"))
	if errors.Is(err, os.ErrNotExist) {
		return issuerRecordOnDisk{}, false
	}
	require.NoError(t, err)
	var rec issuerRecordOnDisk
	require.NoError(t, json.Unmarshal(data, &rec), "the issuer record must be JSON")
	return rec, true
}

// recordedAuthorityOnDisk returns the authority in the issuer record stored
// for the certificate file fileName, and false when there is no record.
func recordedAuthorityOnDisk(t *testing.T, certDir, fileName string) (string, bool) {
	t.Helper()
	rec, ok := readIssuerRecord(t, certDir, fileName)
	return rec.Authority, ok
}

func sha256Hex(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// writeIssuedCert stores a certificate for name in certDir as a replica
// configured with authority would, record included, and returns its leaf.
func writeIssuedCert(t *testing.T, certDir, name, authority string, validFor time.Duration) *x509.Certificate {
	t.Helper()
	leaf := writeCertFile(t, certDir, name, authority, validFor)
	writeIssuerRecord(t, certDir, name, issuerRecordOnDisk{Authority: authority, Fingerprint: sha256Hex(leaf.Raw)})
	return leaf
}

// writeCertFile stores a certificate for name minted by a CA for authority,
// without an issuer record, and returns its leaf.
func writeCertFile(t *testing.T, certDir, name, authority string, validFor time.Duration) *x509.Certificate {
	t.Helper()
	ca := newFakeIssuerFor(t, authority)
	keyPEM, chainPEM, err := ca.mint([]string{name}, time.Now().Add(-time.Hour), time.Now().Add(validFor))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(certDir, name), slices.Concat(keyPEM, chainPEM), 0o600))

	cert, err := parseKeyPair(keyPEM, chainPEM)
	require.NoError(t, err)
	return cert.Leaf
}

func writeIssuerRecord(t *testing.T, certDir, name string, rec issuerRecordOnDisk) {
	t.Helper()
	data, err := json.Marshal(rec)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(certDir, name+"+authority"), data, 0o600))
}

// add registers d while its certificate is not usable from memory, so the
// manager reports it once the certificate is.
func (e *issuerTestEnv) add(t *testing.T, d string) {
	t.Helper()
	ready := e.mgr.AddDomain(domain.Domain(d), types.AccountID("acc"), types.ServiceID("svc-"+d))
	require.False(t, ready, "a domain without a usable certificate in memory must not be ready on registration")
}

// addReady registers d while its certificate is in memory, which leaves
// reporting it to the caller.
func (e *issuerTestEnv) addReady(t *testing.T, d string) {
	t.Helper()
	ready := e.mgr.AddDomain(domain.Domain(d), types.AccountID("acc"), types.ServiceID("svc-"+d))
	require.True(t, ready, "a domain whose certificate is in memory must be ready on registration")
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

// waitNotified waits until the notifications received, sorted by domain,
// are exactly domains. Readiness is set before the notifier is called, so a
// notification can land after waitReady returns.
func (e *issuerTestEnv) waitNotified(t *testing.T, domains ...string) {
	t.Helper()
	slices.Sort(domains)
	require.Eventually(t, func() bool {
		return slices.Equal(domains, e.notifier.domains())
	}, 10*time.Second, 10*time.Millisecond, "the notifications should be exactly %v", domains)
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
	env.waitNotified(t, "app.example.com")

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

	rec, recorded := readIssuerRecord(t, env.certDir, "app.example.com")
	assert.True(t, recorded, "an issued certificate must get an issuer record")
	assert.Equal(t, authorityA, rec.Authority, "the record must name the issuer's authority")
	assert.Equal(t, sha256Hex(cert.Leaf.Raw), rec.Fingerprint, "the record must name the stored certificate")
}

func TestIssuer_UnknownAuthorityIsNotRecorded(t *testing.T) {
	certDir := t.TempDir()
	// A stale record without a certificate must not be credited to the new one.
	require.NoError(t, os.WriteFile(filepath.Join(certDir, "anon.example.com+authority"), []byte(`{"authority":"`+authorityA+`"}`), 0o600))

	env := newIssuerTestEnvWith(t, certDir, false, newFakeIssuerFor(t, ""))
	env.add(t, "anon.example.com")
	env.waitReady(t, "anon.example.com")

	assert.Equal(t, 1, env.issuer.totalCalls(), "the certificate must be ordered")
	_, recorded := recordedAuthorityOnDisk(t, certDir, "anon.example.com")
	assert.False(t, recorded, "an issuer without an authority must leave the certificate untracked")
}

func TestIssuer_RestartWithSameAuthorityReusesCertificate(t *testing.T) {
	certDir := t.TempDir()
	first := newIssuerTestEnvWith(t, certDir, false, newFakeIssuerFor(t, authorityA))
	first.add(t, "same.example.com")
	first.waitReady(t, "same.example.com")
	issued := first.served(t, "same.example.com")

	second := newIssuerTestEnvWith(t, certDir, false, newFakeIssuerFor(t, authorityA))
	second.add(t, "same.example.com")
	second.waitReady(t, "same.example.com")

	assert.Equal(t, issued.SerialNumber, second.served(t, "same.example.com").SerialNumber, "the stored certificate must be served")
	assert.Zero(t, second.issuer.totalCalls(), "a certificate from the configured CA must not be ordered again")
}

func TestIssuer_ForeignCertificateServedUntilReplaced(t *testing.T) {
	certDir := t.TempDir()
	first := newIssuerTestEnvWith(t, certDir, false, newFakeIssuerFor(t, authorityA))
	first.add(t, "switch.example.com")
	first.waitReady(t, "switch.example.com")
	old := first.served(t, "switch.example.com")

	// Restart with another CA configured; its order blocks until released.
	issuer := newFakeIssuerFor(t, authorityB)
	gate := make(chan struct{})
	issuer.setGate(gate)
	second := newIssuerTestEnvWith(t, certDir, false, issuer)
	second.add(t, "switch.example.com")
	second.waitReady(t, "switch.example.com")
	assert.Equal(t, old.SerialNumber, second.served(t, "switch.example.com").SerialNumber,
		"the certificate from the previous CA must be served right away")

	select {
	case <-issuer.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no replacement was ordered")
	}
	assert.Equal(t, old.SerialNumber, second.served(t, "switch.example.com").SerialNumber,
		"the old certificate must be served while the replacement is in flight")
	close(gate)

	// The condition runs off the test goroutine, so it must not call require.
	require.Eventually(t, func() bool {
		cert, err := second.mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "switch.example.com"})
		if err != nil || cert.Leaf == nil {
			return false
		}
		return cert.Leaf.SerialNumber.Cmp(old.SerialNumber) != 0
	}, 10*time.Second, 10*time.Millisecond, "the replacement must be served")
	second.waitIdle(t)
	assert.NotEqual(t, old.SerialNumber, second.served(t, "switch.example.com").SerialNumber,
		"the replacement must stay served once issuance is idle")
	assert.Equal(t, 1, issuer.totalCalls(), "exactly one replacement order")
	authority, recorded := recordedAuthorityOnDisk(t, certDir, "switch.example.com")
	assert.True(t, recorded, "the replacement must be recorded")
	assert.Equal(t, authorityB, authority, "the record must name the new CA")
	assert.Contains(t, second.logs.String(), "ordering a replacement", "finding the foreign certificate must be logged")
	assert.Contains(t, second.logs.String(), "replaced certificate", "the replacement must be logged")
}

func TestIssuer_UntrackedCertificateReusedUnderAnyAuthority(t *testing.T) {
	for _, authority := range []string{authorityA, authorityB, ""} {
		t.Run("authority "+authority, func(t *testing.T) {
			certDir := t.TempDir()
			// Certificates from autocert or older builds have no record.
			writeCachedCert(t, certDir, "untracked.example.com", 30*24*time.Hour)

			env := newIssuerTestEnvWith(t, certDir, false, newFakeIssuerFor(t, authority))
			env.add(t, "untracked.example.com")
			env.waitReady(t, "untracked.example.com")

			assert.Zero(t, env.issuer.totalCalls(), "an untracked certificate must be reused")
			assert.Equal(t, int64(2), env.served(t, "untracked.example.com").SerialNumber.Int64(), "the cached certificate must be served")
		})
	}
}

func TestIssuer_RecordForAnotherCertificateIsIgnored(t *testing.T) {
	tests := []struct {
		name        string
		fingerprint func(t *testing.T) string
	}{
		{
			// The record of an earlier certificate survived because writing
			// the record of the current one failed.
			name: "fingerprint of another certificate",
			fingerprint: func(t *testing.T) string {
				other := writeCertFile(t, t.TempDir(), "stale.example.com", authorityB, 30*24*time.Hour)
				return sha256Hex(other.Raw)
			},
		},
		{
			name:        "no fingerprint",
			fingerprint: func(*testing.T) string { return "" },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			certDir := t.TempDir()
			stored := writeCertFile(t, certDir, "stale.example.com", authorityA, 60*24*time.Hour)
			writeIssuerRecord(t, certDir, "stale.example.com", issuerRecordOnDisk{
				Authority:   authorityB,
				Fingerprint: tc.fingerprint(t),
			})

			env := newIssuerTestEnvWith(t, certDir, false, newFakeIssuerFor(t, authorityA))
			env.add(t, "stale.example.com")
			env.waitReady(t, "stale.example.com")

			assert.Equal(t, stored.SerialNumber, env.served(t, "stale.example.com").SerialNumber,
				"the certificate on disk must be served")
			assert.Never(t, func() bool { return env.issuer.totalCalls() > 0 }, 500*time.Millisecond, 20*time.Millisecond,
				"a record written for another certificate must not make this one foreign")
			assert.NotContains(t, env.logs.String(), "ordering a replacement", "the certificate must not be replaced")
		})
	}
}

func TestIssuer_FailedReplacementKeepsForeignCertificate(t *testing.T) {
	certDir := t.TempDir()
	old := writeIssuedCert(t, certDir, "fail.example.com", authorityA, 60*24*time.Hour)

	env := newIssuerTestEnvWith(t, certDir, false, newFakeIssuerFor(t, authorityB))
	env.issuer.setFail(errors.New("fake CA: account does not exist"))
	env.add(t, "fail.example.com")
	env.waitReady(t, "fail.example.com")
	require.Eventually(t, func() bool { return env.issuer.totalCalls() == 1 }, 10*time.Second, 10*time.Millisecond,
		"a replacement must be ordered")
	env.waitIdle(t)

	assert.Equal(t, old.SerialNumber, env.served(t, "fail.example.com").SerialNumber, "a failed replacement must keep the old certificate")
	assert.Contains(t, env.mgr.ReadyDomains(), "fail.example.com", "the domain stays ready on the old certificate")
	authority, _ := recordedAuthorityOnDisk(t, certDir, "fail.example.com")
	assert.Equal(t, authorityA, authority, "a failed replacement must not touch the record")

	env.issuer.setFail(nil)
	env.mgr.checkExpiry(context.Background(), time.Now())

	assert.Equal(t, 2, env.issuer.totalCalls(), "the periodic check must retry the replacement")
	assert.NotEqual(t, old.SerialNumber, env.served(t, "fail.example.com").SerialNumber, "the replacement must be served")
	authority, _ = recordedAuthorityOnDisk(t, certDir, "fail.example.com")
	assert.Equal(t, authorityB, authority, "the record must name the new CA")

	env.mgr.checkExpiry(context.Background(), time.Now())
	assert.Equal(t, 2, env.issuer.totalCalls(), "a replaced certificate must not be ordered again")
}

func TestIssuer_PeriodicCheckIgnoresForeignCertificateOnDisk(t *testing.T) {
	env := newIssuerTestEnvWith(t, t.TempDir(), false, newFakeIssuerFor(t, authorityB))
	env.add(t, "mixed.example.com")
	env.waitReady(t, "mixed.example.com")
	own := env.served(t, "mixed.example.com")

	// A replica configured with another CA stored a certificate that expires
	// later than the one served.
	writeIssuedCert(t, env.certDir, "mixed.example.com", authorityA, 120*24*time.Hour)
	env.mgr.checkExpiry(context.Background(), time.Now())

	assert.Equal(t, own.SerialNumber, env.served(t, "mixed.example.com").SerialNumber, "a foreign certificate on disk must not be adopted")
	assert.Equal(t, 1, env.issuer.totalCalls(), "a foreign certificate on disk must not trigger an order")
}

func TestIssuer_ReplicasReplaceForeignCertificateOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the flock locker does not lock on this platform")
	}
	certDir := t.TempDir()
	old := writeIssuedCert(t, certDir, "shared.example.com", authorityA, 60*24*time.Hour)

	// Both replicas load the foreign certificate; their first replacement
	// fails, so both still serve it.
	issuer := newFakeIssuerFor(t, authorityB)
	issuer.setFail(errors.New("fake CA unavailable"))
	first := newIssuerTestEnvWith(t, certDir, false, issuer)
	second := newIssuerTestEnvWith(t, certDir, false, issuer)
	first.add(t, "shared.example.com")
	second.add(t, "shared.example.com")
	first.waitReady(t, "shared.example.com")
	second.waitReady(t, "shared.example.com")
	require.Eventually(t, func() bool { return issuer.totalCalls() == 2 }, 10*time.Second, 10*time.Millisecond,
		"each replica must try one replacement")
	first.waitIdle(t)
	second.waitIdle(t)
	for len(issuer.entered) > 0 {
		<-issuer.entered
	}

	issuer.setFail(nil)
	gate := make(chan struct{})
	issuer.setGate(gate)
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		first.mgr.checkExpiry(context.Background(), time.Now())
	}()
	select {
	case <-issuer.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no replacement was ordered")
	}
	// The second replica waits for the lock the first holds while ordering.
	secondDone := make(chan struct{})
	go func() {
		defer close(secondDone)
		second.mgr.checkExpiry(context.Background(), time.Now())
	}()
	close(gate)
	<-firstDone
	<-secondDone

	replaced := first.served(t, "shared.example.com")
	assert.NotEqual(t, old.SerialNumber, replaced.SerialNumber, "the first replica must serve the replacement")
	assert.Equal(t, replaced.SerialNumber, second.served(t, "shared.example.com").SerialNumber,
		"the second replica must adopt the replacement from disk")
	assert.Equal(t, 3, issuer.totalCalls(), "the replicas must share one successful order")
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
	env.waitNotified(t, siblings...)

	for _, d := range siblings {
		assert.Equal(t, []string{"*.proxy.example.com"}, env.served(t, d).DNSNames, "%s must be served the wildcard", d)
	}
	assert.FileExists(t, filepath.Join(env.certDir, "proxy.example.com+wildcard"))
	_, err := env.mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "unregistered.proxy.example.com"})
	assert.Error(t, err, "an unregistered sibling must not be served the wildcard")

	// A sibling added after issuance is ready without another order.
	env.addReady(t, "d.proxy.example.com")
	assert.Contains(t, env.mgr.ReadyDomains(), "d.proxy.example.com", "a later sibling must be ready at once")
	assert.Equal(t, 1, env.issuer.totalCalls(), "a later sibling must reuse the certificate")
}

func TestIssuer_SiblingOfIssuedWildcardIsReportedByCaller(t *testing.T) {
	env := newIssuerTestEnv(t, true)
	env.add(t, "a.example.com")
	env.waitReady(t, "a.example.com")
	env.waitNotified(t, "a.example.com")

	ready := env.mgr.AddDomain("b.example.com", types.AccountID("acc"), types.ServiceID("svc-b"))

	assert.True(t, ready, "the caller must be told that the certificate is already issued")
	assert.Contains(t, env.mgr.ReadyDomains(), "b.example.com", "the sibling must be ready when AddDomain returns")
	assert.Equal(t, []string{"*.example.com"}, env.served(t, "b.example.com").DNSNames, "the sibling must be served the wildcard")
	// The caller may still fail to commit the mapping, so an early report
	// could overwrite the error it sends.
	assert.Never(t, func() bool { return slices.Contains(env.notifier.domains(), "b.example.com") },
		500*time.Millisecond, 20*time.Millisecond, "the manager must leave the notification to the caller")
}

func TestIssuer_CertificateLeaf(t *testing.T) {
	env := newIssuerTestEnv(t, true)
	gate := make(chan struct{})
	env.issuer.setGate(gate)
	env.add(t, "a.example.com")
	assert.Nil(t, env.mgr.CertificateLeaf("a.example.com"), "a domain waiting for its certificate has no leaf")
	close(gate)
	env.waitReady(t, "a.example.com")
	env.addReady(t, "b.example.com")

	issued := env.served(t, "a.example.com")
	for _, d := range []domain.Domain{"a.example.com", "b.example.com"} {
		leaf := env.mgr.CertificateLeaf(d)
		require.NotNil(t, leaf, "%s must have the issued leaf", d)
		assert.Equal(t, issued.SerialNumber, leaf.SerialNumber, "%s must have the leaf it is served", d)
	}
	assert.Nil(t, env.mgr.CertificateLeaf("unregistered.example.com"), "an unregistered sibling must have no leaf")
	assert.Nil(t, env.mgr.CertificateLeaf("other.net"), "an unknown domain must have no leaf")
}

func TestIssuer_OwnCertificateServedUntilWildcardIssued(t *testing.T) {
	certDir := t.TempDir()
	const d = "app.example.com"
	own := writeCertFile(t, certDir, d, authorityB, 30*24*time.Hour)

	env := newIssuerTestEnvInDir(t, certDir, true)
	gate := make(chan struct{})
	env.issuer.setGate(gate)
	env.add(t, d)
	env.add(t, "sibling.example.com")
	select {
	case name := <-env.issuer.entered:
		assert.Equal(t, "*.example.com", name, "the wildcard must be ordered despite the certificate on disk")
	case <-time.After(5 * time.Second):
		t.Fatal("no order was placed")
	}

	assert.Equal(t, own.SerialNumber, env.served(t, d).SerialNumber, "the domain's own certificate must be served meanwhile")
	assert.Contains(t, env.mgr.PendingDomains(), d, "the domain must stay pending until the wildcard is issued")
	assert.Empty(t, env.notifier.domains(), "the stand-in must not be reported as issued")
	assert.Nil(t, env.mgr.CertificateLeaf(d), "the stand-in must not count as the issued certificate")
	_, err := env.mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "sibling.example.com"})
	assert.Error(t, err, "a sibling without a file must not be served another domain's certificate")

	// Management resends every mapping after a stream reconnect.
	env.add(t, d)
	assert.Equal(t, own.SerialNumber, env.served(t, d).SerialNumber, "a repeated registration must keep serving it")

	close(gate)
	env.waitReady(t, d, "sibling.example.com")
	assert.Equal(t, []string{"*.example.com"}, env.served(t, d).DNSNames, "the wildcard must take over once issued")
	env.waitNotified(t, d, "sibling.example.com")
	assert.Equal(t, 1, env.issuer.totalCalls(), "exactly one order")

	env.mgr.mu.RLock()
	defer env.mgr.mu.RUnlock()
	assert.Nil(t, env.mgr.domains[d].standIn, "the stand-in must be released once the wildcard serves the domain")
}

func TestIssuer_OwnCertificateServedWhileWildcardFails(t *testing.T) {
	certDir := t.TempDir()
	const d = "app.example.com"
	own := writeCertFile(t, certDir, d, authorityB, 30*24*time.Hour)

	env := newIssuerTestEnvInDir(t, certDir, true)
	env.mgr.retryDelay = func(int) time.Duration { return time.Hour }
	t.Cleanup(func() { env.mgr.RemoveDomain(d) })
	env.issuer.setFail(errors.New("fake DNS provider: zone not found"))
	env.add(t, d)
	require.Eventually(t, func() bool {
		_, failed := env.mgr.FailedDomains()[d]
		return failed
	}, 10*time.Second, 10*time.Millisecond, "the failed order must fail the domain")

	assert.Contains(t, env.mgr.FailedDomains()[d], "zone not found", "the failure must carry the order's error")
	assert.Equal(t, own.SerialNumber, env.served(t, d).SerialNumber, "the domain's own certificate must stay served")
	assert.Empty(t, env.notifier.domains(), "the stand-in must not be reported as issued")
}

func TestIssuer_UnusableOwnCertificateIsNotServed(t *testing.T) {
	const d = "app.example.com"
	tests := []struct {
		name  string
		write func(t *testing.T, certDir string)
	}{
		{
			name: "expired",
			write: func(t *testing.T, certDir string) {
				writeCertFile(t, certDir, d, authorityB, -time.Minute)
			},
		},
		{
			name: "issued for another name",
			write: func(t *testing.T, certDir string) {
				writeCertFile(t, certDir, "other.example.com", authorityB, 30*24*time.Hour)
				require.NoError(t, os.Rename(filepath.Join(certDir, "other.example.com"), filepath.Join(certDir, d)))
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			certDir := t.TempDir()
			tc.write(t, certDir)

			env := newIssuerTestEnvInDir(t, certDir, true)
			gate := make(chan struct{})
			env.issuer.setGate(gate)
			env.add(t, d)

			_, err := env.mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: d})
			assert.Error(t, err, "the certificate on disk must not be served")
			close(gate)
			env.waitReady(t, d)
			assert.Equal(t, []string{"*.example.com"}, env.served(t, d).DNSNames, "the wildcard must be served once issued")
		})
	}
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
	env.waitNotified(t, "retry.example.com")

	delaysMu.Lock()
	defer delaysMu.Unlock()
	require.GreaterOrEqual(t, len(delays), 2)
	assert.Equal(t, 1, delays[0], "the first retry uses the first backoff step")
	assert.Equal(t, 2, delays[1], "consecutive failures advance the backoff")
}

func TestIssuer_ExpiredCertificateIsRefused(t *testing.T) {
	env := newIssuerTestEnv(t, false)
	env.issuer.setNotAfter(time.Now().Add(-time.Hour))

	env.add(t, "expired.example.com")
	// A second order shows the expired certificate failed the issuance and a
	// retry was scheduled.
	require.Eventually(t, func() bool {
		return env.issuer.callsFor("expired.example.com") >= 2
	}, 10*time.Second, 10*time.Millisecond, "an issuance with an expired certificate must be retried")
	require.Eventually(t, func() bool {
		_, failed := env.mgr.FailedDomains()["expired.example.com"]
		return failed
	}, 10*time.Second, 10*time.Millisecond, "the domain must be marked failed")

	assert.Contains(t, env.mgr.FailedDomains()["expired.example.com"], "expired at",
		"the failure must say the certificate expired")
	assert.NotContains(t, env.mgr.ReadyDomains(), "expired.example.com",
		"an expired certificate must not make the domain ready")
	_, err := env.mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "expired.example.com"})
	assert.Error(t, err, "an expired certificate must not be served")
	assert.NoFileExists(t, filepath.Join(env.certDir, "expired.example.com"),
		"an expired certificate must not be stored")
	_, recorded := recordedAuthorityOnDisk(t, env.certDir, "expired.example.com")
	assert.False(t, recorded, "an expired certificate must not get an issuer record")

	// A valid certificate on a later retry recovers the domain.
	env.issuer.setNotAfter(time.Time{})
	env.waitReady(t, "expired.example.com")
	assert.True(t, env.served(t, "expired.example.com").NotAfter.After(time.Now()),
		"the valid certificate must be served")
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
	// Both must register before the shared certificate is in memory.
	gate := make(chan struct{})
	env.issuer.setGate(gate)
	env.add(t, "a.example.com")
	env.add(t, "b.example.com")
	close(gate)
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

func TestIssuer_ReRegistrationKeepsServedCertificate(t *testing.T) {
	env := newIssuerTestEnv(t, false)
	const d = "again.example.com"
	env.add(t, d)
	env.waitReady(t, d)
	env.waitNotified(t, d)
	issued := env.served(t, d)

	// Neither a new order nor a reload from disk could restore the
	// certificate if the registration dropped it.
	env.issuer.setFail(errors.New("fake CA unavailable"))
	require.NoError(t, os.Remove(filepath.Join(env.certDir, d)))

	// Management resends every mapping after a stream reconnect.
	ready := env.mgr.AddDomain(domain.Domain(d), types.AccountID("acc"), types.ServiceID("svc-new"))
	require.True(t, ready, "the caller must report the new registration of an issued certificate")
	assert.Contains(t, env.mgr.ReadyDomains(), d, "the domain must be ready again at once")

	cert, err := env.mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: d})
	require.NoError(t, err, "the certificate must be served without interruption")
	assert.Equal(t, issued.SerialNumber, cert.Leaf.SerialNumber, "the issued certificate must stay served")
	assert.Never(t, func() bool { return env.issuer.totalCalls() > 1 }, 500*time.Millisecond, 20*time.Millisecond,
		"a registered certificate must not be ordered again")
	assert.False(t, env.notifier.has(notification{serviceID: "svc-new", domain: d}),
		"the manager must leave reporting the new registration to the caller")
}

func TestIssuer_ReRegistrationKeepsRetryBackoff(t *testing.T) {
	env := newIssuerTestEnv(t, false)
	env.mgr.retryDelay = func(int) time.Duration { return time.Hour }
	env.issuer.setFail(errors.New("fake DNS provider: zone not found"))
	const d = "backoff.example.com"
	t.Cleanup(func() { env.mgr.RemoveDomain(d) })

	env.add(t, d)
	require.Eventually(t, func() bool {
		_, failed := env.mgr.FailedDomains()[d]
		return failed
	}, 10*time.Second, 10*time.Millisecond, "the first order must fail")
	require.Equal(t, 1, env.issuer.totalCalls(), "one order before the retry delay")

	env.add(t, d)
	assert.Contains(t, env.mgr.FailedDomains()[d], "zone not found", "the domain must keep the failed state and error")
	assert.Never(t, func() bool { return env.issuer.totalCalls() > 1 }, 500*time.Millisecond, 20*time.Millisecond,
		"re-registration must wait for the scheduled retry")
	assert.Contains(t, env.mgr.FailedDomains()[d], "zone not found", "the domain must stay failed until the retry")
}

// blockingNotifier holds the notification for one domain until released and
// records whether each call's context carries a deadline.
type blockingNotifier struct {
	recordingNotifier
	block    string
	release  chan struct{}
	entered  chan struct{}
	deadline atomic.Bool
}

func (n *blockingNotifier) NotifyCertificateIssued(ctx context.Context, accountID types.AccountID, serviceID types.ServiceID, d string, issuedAt time.Time) error {
	if _, ok := ctx.Deadline(); ok {
		n.deadline.Store(true)
	}
	if d == n.block {
		close(n.entered)
		select {
		case <-n.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return n.recordingNotifier.NotifyCertificateIssued(ctx, accountID, serviceID, d, issuedAt)
}

func TestIssuer_StuckNotificationDoesNotHoldBackSiblings(t *testing.T) {
	env := newIssuerTestEnv(t, true)
	notifier := &blockingNotifier{
		block:   "a.proxy.example.com",
		release: make(chan struct{}),
		entered: make(chan struct{}),
	}
	env.mgr.certNotifier = notifier
	t.Cleanup(func() { close(notifier.release) })
	gate := make(chan struct{})
	env.issuer.setGate(gate)

	siblings := []string{"a.proxy.example.com", "b.proxy.example.com", "c.proxy.example.com"}
	for _, d := range siblings {
		env.add(t, d)
	}
	select {
	case <-env.issuer.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no order was placed")
	}
	close(gate)

	select {
	case <-notifier.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the blocked domain was not notified")
	}
	env.waitReady(t, siblings...)
	assert.Eventually(t, func() bool {
		return slices.Equal([]string{"b.proxy.example.com", "c.proxy.example.com"}, notifier.domains())
	}, 10*time.Second, 10*time.Millisecond, "the other siblings must be notified while one notification is stuck")
	assert.True(t, notifier.deadline.Load(), "notifications must run with a deadline")
}

func TestIssuer_ExpiredSharedCertificateNotReportedToNewSibling(t *testing.T) {
	env := newIssuerTestEnv(t, true)
	env.add(t, "a.example.com")
	env.waitReady(t, "a.example.com")
	env.waitNotified(t, "a.example.com")

	// Renewals failed until the shared certificate expired.
	keyPEM, chainPEM, err := env.issuer.mint([]string{"*.example.com"}, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	require.NoError(t, err)
	expired, err := parseKeyPair(keyPEM, chainPEM)
	require.NoError(t, err)
	env.mgr.mu.Lock()
	mc := env.mgr.certs["*.example.com"]
	if mc != nil {
		mc.cert = expired
	}
	env.mgr.mu.Unlock()
	require.NotNil(t, mc, "the wildcard certificate must be managed")

	env.add(t, "b.example.com")
	assert.Equal(t, expiredCertMessage(expired.Leaf.NotAfter), env.mgr.FailedDomains()["b.example.com"],
		"the new sibling must be failed with the expiry message")
	assert.Never(t, func() bool { return slices.Contains(env.notifier.domains(), "b.example.com") },
		500*time.Millisecond, 20*time.Millisecond, "an expired certificate must not be reported as issued")
	assert.NotContains(t, env.mgr.ReadyDomains(), "b.example.com", "the new sibling must not be ready")

	// Another replica renewed the wildcard; the periodic check adopts it.
	// The first domain was never failed, so only the sibling is reported.
	keyPEM, chainPEM, err = env.issuer.mint([]string{"*.example.com"}, time.Now(), time.Now().Add(120*24*time.Hour))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(env.certDir, "example.com+wildcard"), slices.Concat(keyPEM, chainPEM), 0o600))
	env.mgr.checkExpiry(context.Background(), time.Now())

	assert.Contains(t, env.mgr.ReadyDomains(), "b.example.com", "the sibling must recover with the certificate")
	env.waitNotified(t, "a.example.com", "b.example.com")
	assert.Never(t, func() bool { return len(env.notifier.domains()) > 2 }, 500*time.Millisecond, 20*time.Millisecond,
		"a domain that stayed ready must not be notified again")
}

func TestIssuer_NotifyReadyWithoutIssuedCertificateDoesNothing(t *testing.T) {
	env := newIssuerTestEnv(t, false)
	t.Run("registration still issuing", func(t *testing.T) {
		// The domain was removed and registered again, and the new
		// registration's first issuance is in flight when a notification
		// queued for the earlier registration runs.
		gate := make(chan struct{})
		env.issuer.setGate(gate)
		env.add(t, "late.example.com")
		select {
		case <-env.issuer.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("no order was placed")
		}

		env.mgr.notifyReady("late.example.com", 0)

		assert.Contains(t, env.mgr.PendingDomains(), "late.example.com", "the domain must stay pending")
		assert.NotContains(t, env.mgr.ReadyDomains(), "late.example.com", "the domain must not be ready without a certificate")
		assert.Empty(t, env.notifier.domains(), "no notification may be sent before the certificate exists")

		close(gate)
		env.waitReady(t, "late.example.com")
		env.waitNotified(t, "late.example.com")
	})

	t.Run("removed domain", func(t *testing.T) {
		env.mgr.RemoveDomain("late.example.com")
		env.mgr.notifyReady("late.example.com", 0)

		assert.NotContains(t, env.mgr.ReadyDomains(), "late.example.com", "a removed domain must not come back")
		assert.Zero(t, env.mgr.TotalDomains(), "a removed domain must not be registered again")
		assert.Equal(t, []string{"late.example.com"}, env.notifier.domains(), "a removed domain must not be notified")
	})
}

func TestIssuer_NotifyReadyWithExpiredCertificateDoesNothing(t *testing.T) {
	env := newIssuerTestEnv(t, false)
	const d = "expired.example.com"
	env.add(t, d)
	env.waitReady(t, d)
	env.waitNotified(t, d)
	env.waitIdle(t)

	// The certificate expired and the domain was failed for it, when a
	// notification queued while it was still valid runs.
	keyPEM, chainPEM, err := env.issuer.mint([]string{d}, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	require.NoError(t, err)
	expired, err := parseKeyPair(keyPEM, chainPEM)
	require.NoError(t, err)
	msg := expiredCertMessage(expired.Leaf.NotAfter)
	env.mgr.mu.Lock()
	mc := env.mgr.certs[d]
	if mc != nil {
		mc.cert = expired
		env.mgr.domains[d].state = domainFailed
		env.mgr.domains[d].err = msg
	}
	env.mgr.mu.Unlock()
	require.NotNil(t, mc, "the certificate must be managed")

	env.mgr.notifyReady(d, 0)

	assert.NotContains(t, env.mgr.ReadyDomains(), d, "a domain on an expired certificate must not be ready")
	assert.Equal(t, msg, env.mgr.FailedDomains()[d], "the domain must keep its failed state and error")
	assert.Equal(t, []string{d}, env.notifier.domains(), "an expired certificate must not be reported as issued")
}

func TestIssuer_NotifyReadyWithExpiredCertificateFailsPendingDomain(t *testing.T) {
	env := newIssuerTestEnv(t, false)
	const d = "expired.example.com"
	env.add(t, d)
	env.waitReady(t, d)
	env.waitNotified(t, d)
	env.waitIdle(t)

	// The domain was registered while the certificate was still valid, and
	// the certificate expired before the queued notification ran.
	keyPEM, chainPEM, err := env.issuer.mint([]string{d}, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	require.NoError(t, err)
	expired, err := parseKeyPair(keyPEM, chainPEM)
	require.NoError(t, err)
	env.mgr.mu.Lock()
	mc := env.mgr.certs[d]
	if mc != nil {
		mc.cert = expired
		env.mgr.domains[d].state = domainPending
		env.mgr.domains[d].err = ""
	}
	env.mgr.mu.Unlock()
	require.NotNil(t, mc, "the certificate must be managed")

	env.mgr.notifyReady(d, 0)

	assert.NotContains(t, env.mgr.PendingDomains(), d, "the domain must not stay pending on an expired certificate")
	assert.Equal(t, expiredCertMessage(expired.Leaf.NotAfter), env.mgr.FailedDomains()[d],
		"the domain must be failed with the expiry message")
	assert.NotContains(t, env.mgr.ReadyDomains(), d, "a domain on an expired certificate must not be ready")
	assert.Equal(t, []string{d}, env.notifier.domains(), "an expired certificate must not be reported as issued")

	// Another replica renewed the certificate; the periodic check adopts it.
	keyPEM, chainPEM, err = env.issuer.mint([]string{d}, time.Now(), time.Now().Add(120*24*time.Hour))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(env.certDir, d), slices.Concat(keyPEM, chainPEM), 0o600))
	env.mgr.checkExpiry(context.Background(), time.Now())

	assert.Contains(t, env.mgr.ReadyDomains(), d, "the domain must recover with the certificate")
	assert.NotContains(t, env.mgr.FailedDomains(), d, "the recovered domain must not stay failed")
	env.waitNotified(t, d, d)
}

func TestIssuer_NotifyReadyReportsCertificateInMemory(t *testing.T) {
	env := newIssuerTestEnv(t, false)
	const d = "swapped.example.com"
	env.add(t, d)
	env.waitReady(t, d)
	env.waitNotified(t, d)
	env.waitIdle(t)

	// A renewed certificate was swapped in after the notification was
	// queued for the previous one and before it ran.
	keyPEM, chainPEM, err := env.issuer.mint([]string{d}, time.Now().Add(-2*time.Hour), time.Now().Add(120*24*time.Hour))
	require.NoError(t, err)
	renewed, err := parseKeyPair(keyPEM, chainPEM)
	require.NoError(t, err)
	env.mgr.mu.Lock()
	mc := env.mgr.certs[d]
	var queued *tls.Certificate
	if mc != nil {
		queued = mc.cert
		mc.cert = renewed
		env.mgr.domains[d].state = domainPending
	}
	env.mgr.mu.Unlock()
	require.NotNil(t, queued, "the certificate must be managed and issued")
	require.NotEqual(t, queued.Leaf.NotBefore, renewed.Leaf.NotBefore, "the issue times must differ")

	env.mgr.notifyReady(d, 0)

	assert.Contains(t, env.mgr.ReadyDomains(), d, "the domain must be ready on the renewed certificate")
	assert.Equal(t, []string{d, d}, env.notifier.domains(), "the renewed certificate must be reported")
	assert.Equal(t, renewed.Leaf.NotBefore, env.notifier.lastIssuedAt(),
		"the issue time must be that of the certificate in memory")
}

func TestIssuer_CertificateExpiringDuringRenewalKeepsNewSiblingFailed(t *testing.T) {
	env := newIssuerTestEnv(t, true)
	env.add(t, "a.example.com")
	env.waitReady(t, "a.example.com")
	env.waitNotified(t, "a.example.com")
	env.waitIdle(t)

	// The shared certificate is expired on disk as well as in memory, so the
	// check does not adopt the earlier valid copy and does order a renewal.
	keyPEM, chainPEM, err := env.issuer.mint([]string{"*.example.com"}, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	require.NoError(t, err)
	expired, err := parseKeyPair(keyPEM, chainPEM)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(env.certDir, "example.com+wildcard"), slices.Concat(keyPEM, chainPEM), 0o600))
	env.mgr.mu.Lock()
	mc := env.mgr.certs["*.example.com"]
	if mc != nil {
		mc.cert = expired
	}
	env.mgr.mu.Unlock()
	require.NotNil(t, mc, "the wildcard certificate must be managed")

	// Obtain reads the failure before it waits on the gate.
	env.issuer.setFail(errors.New("fake CA unavailable"))
	gate := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(gate) }) }
	t.Cleanup(release)
	env.issuer.setGate(gate)
	for len(env.issuer.entered) > 0 {
		<-env.issuer.entered
	}

	// The check reads its clock just before the certificate's expiry, so the
	// renewal is due, and real time passes the expiry while the order runs.
	stale := expired.Leaf.NotAfter.Add(-50 * time.Millisecond)
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.mgr.checkExpiry(context.Background(), stale)
	}()
	select {
	case <-env.issuer.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no renewal was ordered")
	}

	env.add(t, "b.example.com")
	msg := expiredCertMessage(expired.Leaf.NotAfter)
	require.Equal(t, msg, env.mgr.FailedDomains()["b.example.com"],
		"the new sibling must be failed with the expiry message")

	time.Sleep(100 * time.Millisecond)
	release()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the expiry check did not finish")
	}
	env.mgr.mu.RLock()
	served := mc.cert
	env.mgr.mu.RUnlock()
	require.Same(t, expired, served, "the failed renewal must leave the expired certificate in place")

	assert.Equal(t, msg, env.mgr.FailedDomains()["b.example.com"],
		"the sibling must stay failed after the renewal failed")
	assert.NotContains(t, env.mgr.ReadyDomains(), "b.example.com", "the sibling must not be ready")
	assert.Never(t, func() bool { return slices.Contains(env.notifier.domains(), "b.example.com") },
		500*time.Millisecond, 20*time.Millisecond, "an expired certificate must not be reported as issued")
	assert.Equal(t, msg, env.mgr.FailedDomains()["a.example.com"],
		"the first domain must be failed on the expired certificate")
}

// renewingLocker stores a renewed certificate on its first Lock, as another
// replica would just before releasing the lock this one waits for.
type renewingLocker struct {
	certLocker
	once  sync.Once
	write func()
}

func (l *renewingLocker) Lock(ctx context.Context, key string) (func(), error) {
	l.once.Do(l.write)
	return l.certLocker.Lock(ctx, key)
}

func TestIssuer_FailedRenewalReportsAdoptedCertificate(t *testing.T) {
	env := newIssuerTestEnv(t, false)
	const d = "adopt.example.com"
	env.add(t, d)
	env.waitReady(t, d)
	env.waitIdle(t)

	// The adopted certificate is valid at the check but itself due, so this
	// replica still orders, and the order fails.
	check := time.Now().Add(92 * 24 * time.Hour)
	keyPEM, chainPEM, err := env.issuer.mint([]string{d}, time.Now(), time.Now().Add(100*24*time.Hour))
	require.NoError(t, err)
	var writeErr error
	env.mgr.locker = &renewingLocker{
		certLocker: env.mgr.locker,
		write: func() {
			writeErr = os.WriteFile(filepath.Join(env.certDir, d), slices.Concat(keyPEM, chainPEM), 0o600)
		},
	}
	env.issuer.setFail(errors.New("fake CA unavailable"))

	env.mgr.checkExpiry(context.Background(), check)
	require.NoError(t, writeErr)

	assert.Equal(t, 2, env.issuer.totalCalls(), "the due adopted certificate must still be renewed")
	assert.True(t, env.served(t, d).NotAfter.After(check), "the adopted certificate must be served")
	assert.Contains(t, env.mgr.ReadyDomains(), d, "the domain must be judged on the adopted certificate")
	assert.NotContains(t, env.mgr.FailedDomains(), d, "the replaced expired certificate must not fail the domain")
}

func parseKeyPair(keyPEM, chainPEM []byte) (*tls.Certificate, error) {
	cert, err := tls.X509KeyPair(chainPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	return &cert, nil
}
