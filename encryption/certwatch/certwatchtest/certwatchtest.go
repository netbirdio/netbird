// Package certwatchtest issues test certificates and lays them out on disk the
// way deployments rotate them, for tests of certificate hot reload.
package certwatchtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	// CertFile and KeyFile are the names Kubernetes TLS secrets use.
	CertFile = "tls.crt"
	KeyFile  = "tls.key"

	dataLink = "..data"
)

// CA is a self-signed certificate authority that issues localhost certificates.
type CA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

// Pair is a PEM-encoded certificate and its private key.
type Pair struct {
	Cert []byte
	Key  []byte
}

// NewCA creates a CA valid for the length of the test.
func NewCA(t testing.TB) *CA {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "certwatch test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &CA{cert: cert, key: key, pool: pool}
}

// Issue returns a server certificate for localhost and 127.0.0.1 with the given
// serial number. notAfter distinguishes renewals in assertions on expiry.
func (ca *CA) Issue(t testing.TB, serial int64, notAfter time.Time) Pair {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter.Truncate(time.Second),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	require.NoError(t, err)

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	return Pair{
		Cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		Key:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}
}

// ClientConfig returns a client TLS config that trusts the CA and verifies localhost.
func (ca *CA) ClientConfig() *tls.Config {
	return &tls.Config{RootCAs: ca.pool, ServerName: "localhost", NextProtos: []string{"h2"}}
}

// Armer is the part of certwatch.Watcher that WaitArmed needs; taking it keeps
// this package importable from certwatch's own tests.
type Armer interface {
	Armed() <-chan struct{}
}

// WaitArmed fails the test unless w observes its files within a few seconds, so a
// change made after it cannot slip in before the watch exists.
func WaitArmed(t testing.TB, w Armer) {
	t.Helper()
	select {
	case <-w.Armed():
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the certificate watcher should start observing its files")
	}
}

// ServedSerial makes a new TLS handshake with addr and returns the serial number
// of the certificate the server presented.
func (ca *CA) ServedSerial(addr string) (int64, error) {
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, ca.ClientConfig())
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()
	return conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64(), nil
}

// WriteFiles writes the pair to dir/tls.crt and dir/tls.key in place, the
// certificate first, the way a copy or a non-atomic renewal hook does.
func WriteFiles(t testing.TB, dir string, pair Pair) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, CertFile), pair.Cert, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, KeyFile), pair.Key, 0o600))
}

// SecretVolume lays out a directory like a Kubernetes secret volume: tls.crt and
// tls.key are symlinks through ..data, which points at a timestamped directory.
// Update repoints ..data the way the kubelet does, with an atomic rename or, on
// Windows, a remove and a new symlink, so the visible files never change themselves.
type SecretVolume struct {
	Dir string
	gen int
}

// NewSecretVolume creates the volume holding pair. On Windows it skips the test
// when the account may not create symlinks; elsewhere a failure fails the test.
func NewSecretVolume(t testing.TB, pair Pair) *SecretVolume {
	t.Helper()

	v := &SecretVolume{Dir: t.TempDir()}
	target := v.writeGeneration(t, pair)
	err := os.Symlink(target, filepath.Join(v.Dir, dataLink))
	if err != nil && runtime.GOOS == "windows" {
		t.Skipf("symlinks unavailable: %v", err)
	}
	require.NoError(t, err)
	for _, name := range []string{CertFile, KeyFile} {
		require.NoError(t, os.Symlink(filepath.Join(dataLink, name), filepath.Join(v.Dir, name)))
	}
	return v
}

// CertPath returns the path a server is configured with for the certificate.
func (v *SecretVolume) CertPath() string {
	return filepath.Join(v.Dir, CertFile)
}

// KeyPath returns the path a server is configured with for the private key.
func (v *SecretVolume) KeyPath() string {
	return filepath.Join(v.Dir, KeyFile)
}

// Update publishes pair by pointing ..data at a new directory, as kubelet does,
// then removes the previous directory.
func (v *SecretVolume) Update(t testing.TB, pair Pair) {
	t.Helper()

	link := filepath.Join(v.Dir, dataLink)
	previous, err := os.Readlink(link)
	require.NoError(t, err)

	target := v.writeGeneration(t, pair)
	swapDataLink(t, link, target)
	require.NoError(t, os.RemoveAll(filepath.Join(v.Dir, previous)))
}

// swapDataLink points link at target the way kubelet's atomic writer does: a rename
// over the old link, or on Windows, which refuses to rename a directory symlink over
// another, a remove followed by a new symlink.
func swapDataLink(t testing.TB, link, target string) {
	t.Helper()

	if runtime.GOOS == "windows" {
		require.NoError(t, os.Remove(link))
		require.NoError(t, os.Symlink(target, link))
		return
	}

	tmpLink := link + "_tmp"
	require.NoError(t, os.Symlink(target, tmpLink))
	require.NoError(t, os.Rename(tmpLink, link))
}

// writeGeneration writes pair into a new hidden timestamped directory and
// returns its name relative to the volume.
func (v *SecretVolume) writeGeneration(t testing.TB, pair Pair) string {
	t.Helper()

	v.gen++
	name := fmt.Sprintf("..2026_01_01_00_00_%02d.%09d", v.gen, v.gen)
	dir := filepath.Join(v.Dir, name)
	require.NoError(t, os.Mkdir(dir, 0o755))
	WriteFiles(t, dir, pair)
	return name
}
