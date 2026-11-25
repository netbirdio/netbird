//go:build linux

package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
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
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/iface"
	"github.com/netbirdio/netbird/relay/server"
	"github.com/netbirdio/netbird/shared/peerauth"
	"github.com/netbirdio/netbird/shared/relay/auth/allow"
	"github.com/netbirdio/netbird/shared/relay/auth/hmac"
)

const (
	// benchWindow is how many packets one pair may have in flight at once. A single pair stays
	// below the 32 packet queue quic-go keeps for packets outside QUIC, several pairs together
	// go over it on purpose.
	benchWindow     = 16
	benchMaxPairs   = 16
	benchStallCheck = 100 * time.Millisecond
	benchSetupWait  = 10 * time.Second
)

type benchTransport struct {
	name      string
	transport TransportMode
	rawPath   bool
}

type benchPeer struct {
	client *Client
	id     string
}

func newBenchPeer(b *testing.B, mgmtKey ed25519.PrivateKey, relayURL string, tr benchTransport) benchPeer {
	b.Helper()

	wgKey, err := wgtypes.GenerateKey()
	if err != nil {
		b.Fatalf("generate peer key: %s", err)
	}
	authPub, authKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatalf("generate auth key: %s", err)
	}
	token, err := peerauth.IssueEd25519Token(mgmtKey, peerauth.Token{
		Expiry:  time.Now().Add(time.Hour),
		WGPub:   wgKey.PublicKey(),
		AuthPub: authPub,
	})
	if err != nil {
		b.Fatalf("issue token: %s", err)
	}
	store := &hmac.TokenStore{}
	if err := store.UpdateAuthToken(token); err != nil {
		b.Fatalf("store token: %s", err)
	}

	id := wgKey.PublicKey().String()
	c := NewClient(relayURL, store, id, iface.DefaultMTU)
	c.authKey = authKey
	if err := c.Connect(context.Background()); err != nil {
		b.Fatalf("connect over %s (a certificate error means the benchmark did not run alone): %s", tr.name, err)
	}

	s := c.CurrentSession()
	if s == nil {
		b.Fatalf("no session after connect over %s", tr.name)
	}
	if s.transport != string(tr.transport) {
		b.Fatalf("connected over %q instead of %q", s.transport, tr.transport)
	}
	if !tr.rawPath {
		if s.raw != nil {
			b.Fatalf("raw path enabled for %s", tr.name)
		}
		return benchPeer{client: c, id: id}
	}

	if s.raw == nil {
		b.Fatalf("the relay did not grant the raw path")
	}
	deadline := time.Now().Add(benchSetupWait)
	for !s.raw.up.Load() {
		if time.Now().After(deadline) {
			b.Fatalf("the raw path did not come up within %s", benchSetupWait)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return benchPeer{client: c, id: id}
}

type benchRelay struct {
	srv     *server.Server
	url     string
	mgmtKey ed25519.PrivateKey
}

func newBenchRelay(b *testing.B, tlsCfg *tls.Config) *benchRelay {
	b.Helper()

	addr := benchFreeAddr(b)
	mgmtPub, mgmtKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatalf("generate management key: %s", err)
	}
	keys, err := peerauth.NewEd25519Keys([]ed25519.PublicKey{mgmtPub})
	if err != nil {
		b.Fatalf("verifier keys: %s", err)
	}

	srvCfg := server.Config{
		Meter:          otel.Meter(""),
		ExposedAddress: "rels://" + addr,
		TLSSupport:     true,
		AuthValidator:  &allow.Auth{},
		PeerAuth:       server.PeerAuthConfig{Keys: keys},
	}
	srv, err := server.NewServer(srvCfg)
	if err != nil {
		b.Fatalf("create relay: %s", err)
	}
	listenErr := make(chan error, 1)
	go func() {
		listenErr <- srv.Listen(server.ListenerConfig{Address: addr, TLSConfig: tlsCfg})
	}()
	benchWaitForRelay(b, addr, listenErr)

	return &benchRelay{
		srv:     srv,
		url:     srvCfg.ExposedAddress,
		mgmtKey: mgmtKey,
	}
}

func (r *benchRelay) close(b *testing.B) {
	b.Helper()
	if err := r.srv.Shutdown(context.Background()); err != nil {
		b.Logf("relay shutdown: %s", err)
	}
}

type benchPair struct {
	alice     benchPeer
	bob       benchPeer
	toBob     *Conn
	fromAlice *Conn
	cancel    context.CancelFunc

	tokens   chan struct{}
	total    *atomic.Int64
	received atomic.Int64
	lost     atomic.Int64
}

func newBenchPair(b *testing.B, relay *benchRelay, tr benchTransport, total *atomic.Int64) *benchPair {
	b.Helper()
	ctx := context.Background()

	p := &benchPair{
		tokens: make(chan struct{}, benchWindow),
		total:  total,
	}
	p.alice = newBenchPeer(b, relay.mgmtKey, relay.url, tr)
	p.bob = newBenchPeer(b, relay.mgmtKey, relay.url, tr)

	var err error
	p.toBob, err = p.alice.client.OpenConn(ctx, p.bob.id)
	if err != nil {
		b.Fatalf("open conn to bob: %s", err)
	}
	p.fromAlice, err = p.bob.client.OpenConn(ctx, p.alice.id)
	if err != nil {
		b.Fatalf("open conn to alice: %s", err)
	}

	watchCtx, cancel := context.WithCancel(ctx)
	p.cancel = cancel
	go p.receive()
	go p.reclaimLost(watchCtx)
	return p
}

func (p *benchPair) send(payload []byte, target int64) error {
	for p.total.Load() < target {
		p.tokens <- struct{}{}
		if _, err := p.toBob.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func (p *benchPair) close(b *testing.B) {
	b.Helper()
	p.cancel()
	if err := p.alice.client.Close(); err != nil {
		b.Logf("close alice: %s", err)
	}
	if err := p.bob.client.Close(); err != nil {
		b.Logf("close bob: %s", err)
	}
}

func (p *benchPair) receive() {
	buf := make([]byte, bufferSize)
	for {
		if _, err := p.fromAlice.Read(buf); err != nil {
			return
		}
		select {
		case <-p.tokens:
		default:
		}
		p.received.Add(1)
		p.total.Add(1)
	}
}

func (p *benchPair) reclaimLost(ctx context.Context) {
	ticker := time.NewTicker(benchStallCheck)
	defer ticker.Stop()

	last := p.received.Load()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		// Nothing received for a whole interval on loopback means everything in flight is
		// lost, so its window slots are freed for the sender.
		current := p.received.Load()
		if current != last {
			last = current
			continue
		}
		for range len(p.tokens) {
			select {
			case <-p.tokens:
				p.lost.Add(1)
			default:
			}
		}
	}
}

func (p *benchPair) rawReceived() int64 {
	s := p.bob.client.CurrentSession()
	if s == nil || s.raw == nil {
		return 0
	}
	return int64(s.raw.rxPackets.Load())
}

type benchGroup struct {
	transport benchTransport
	relay     *benchRelay
	pairs     []*benchPair
	received  atomic.Int64
}

func newBenchGroup(b *testing.B, tlsCfg *tls.Config, tr benchTransport, pairs int) *benchGroup {
	b.Helper()

	g := &benchGroup{
		transport: tr,
		relay:     newBenchRelay(b, tlsCfg),
	}
	for range pairs {
		g.pairs = append(g.pairs, newBenchPair(b, g.relay, tr, &g.received))
	}
	return g
}

func (g *benchGroup) run(b *testing.B, pairs int, size int) {
	active := g.pairs[:pairs]
	payload := make([]byte, size)
	if _, err := rand.Read(payload); err != nil {
		b.Fatalf("payload: %s", err)
	}

	b.SetBytes(int64(size))
	receivedBefore := make([]int64, pairs)
	var lostBefore, rawBefore int64
	for i, p := range active {
		receivedBefore[i] = p.received.Load()
		lostBefore += p.lost.Load()
		rawBefore += p.rawReceived()
	}
	target := g.received.Load() + int64(b.N)
	cpuBefore := benchProcessCPU(b)

	var wg sync.WaitGroup
	sendErrs := make(chan error, pairs)
	b.ResetTimer()
	for _, p := range active {
		wg.Add(1)
		go func(p *benchPair) {
			defer wg.Done()
			if err := p.send(payload, target); err != nil {
				sendErrs <- err
			}
		}(p)
	}
	wg.Wait()
	b.StopTimer()

	select {
	case err := <-sendErrs:
		b.Fatalf("write: %s", err)
	default:
	}

	cpu := benchProcessCPU(b) - cpuBefore
	var delivered, lost, overRaw int64
	slowest, fastest := int64(-1), int64(0)
	for i, p := range active {
		got := p.received.Load() - receivedBefore[i]
		delivered += got
		lost += p.lost.Load()
		overRaw += p.rawReceived()
		if slowest < 0 || got < slowest {
			slowest = got
		}
		fastest = max(fastest, got)
	}
	lost -= lostBefore
	overRaw -= rawBefore

	b.ReportMetric(float64(cpu.Nanoseconds())/float64(b.N), "cpu-ns/op")
	b.ReportMetric(float64(lost)/float64(b.N), "lost/op")
	if pairs > 1 && delivered > 0 {
		// 100 means the pair got exactly its even share of the delivered packets.
		b.ReportMetric(100*float64(slowest)*float64(pairs)/float64(delivered), "slowest-pair-%")
		b.ReportMetric(100*float64(fastest)*float64(pairs)/float64(delivered), "fastest-pair-%")
	}
	if g.transport.rawPath && delivered > 0 {
		b.ReportMetric(100*float64(overRaw)/float64(delivered), "raw-%")
	}
}

func (g *benchGroup) close(b *testing.B) {
	b.Helper()
	for _, p := range g.pairs {
		p.close(b)
	}
	g.relay.close(b)
}

func BenchmarkRelayTransports(b *testing.B) {
	level := log.GetLevel()
	log.SetLevel(log.ErrorLevel)
	b.Cleanup(func() { log.SetLevel(level) })

	// Run this benchmark alone: the certificate has to be trusted before anything in the
	// process dials.
	//
	//	go test -run '^$' -bench BenchmarkRelayTransports -benchtime 3s ./shared/relay/client/
	tlsCfg := benchTLSConfig(b)

	transports := []benchTransport{
		{name: "wss", transport: TransportModeWS},
		{name: "quic", transport: TransportModeQUIC},
		{name: "quic-raw", transport: TransportModeQUIC, rawPath: true},
	}
	loads := []struct {
		pairs int
		size  int
	}{
		{pairs: 1, size: 100},
		{pairs: 1, size: 1100},
		{pairs: 4, size: 1100},
		{pairs: benchMaxPairs, size: 1100},
	}
	for _, tr := range transports {
		b.Setenv(EnvRelayTransport, string(tr.transport))
		b.Setenv(EnvRelayRawPath, strconv.FormatBool(tr.rawPath))

		group := newBenchGroup(b, tlsCfg, tr, benchMaxPairs)
		for _, load := range loads {
			b.Run(fmt.Sprintf("%s/pairs=%d/%d", tr.name, load.pairs, load.size), func(b *testing.B) {
				group.run(b, load.pairs, load.size)
			})
		}
		group.close(b)
	}
}

func benchTLSConfig(b *testing.B) *tls.Config {
	b.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("generate certificate key: %s", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "relay benchmark"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		b.Fatalf("create certificate: %s", err)
	}

	certFile := filepath.Join(b.TempDir(), "relay-bench.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		b.Fatalf("write certificate: %s", err)
	}
	// The WebSocket dialer verifies against the system roots only, which Go loads once per
	// process and reads from this file.
	b.Setenv("SSL_CERT_FILE", certFile)

	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
}

func benchFreeAddr(b *testing.B) string {
	b.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("find a free port: %s", err)
	}
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		b.Fatalf("release the port: %s", err)
	}
	return addr
}

func benchWaitForRelay(b *testing.B, addr string, listenErr <-chan error) {
	b.Helper()

	deadline := time.Now().Add(benchSetupWait)
	for {
		select {
		case err := <-listenErr:
			b.Fatalf("relay listen: %v", err)
		default:
		}

		conn, err := net.Dial("tcp", addr)
		if err == nil {
			_ = conn.Close()
			return
		}
		if time.Now().After(deadline) {
			b.Fatalf("relay did not start listening on %s", addr)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func benchProcessCPU(b *testing.B) time.Duration {
	b.Helper()

	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		b.Fatalf("read process CPU time: %s", err)
	}
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}
