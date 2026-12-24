package acme

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"time"

	"github.com/netbirdio/netbird/proxy/internal/types"
	"github.com/netbirdio/netbird/shared/management/domain"
)

const (
	// issueTimeout bounds one issuance, including the DNS propagation wait.
	issueTimeout = 10 * time.Minute
	// issueRetryBase and issueRetryMax bound the backoff between failed
	// issuances, keeping retries inside the CA's failed-validation limits.
	issueRetryBase = 5 * time.Minute
	issueRetryMax  = time.Hour
	// notifyTimeout bounds one readiness notification, so a management call
	// that hangs cannot hold a goroutine and the domain's status for good.
	notifyTimeout = 30 * time.Second
	// standInReadTimeout bounds reading a domain's own certificate, which
	// holds up its registration.
	standInReadTimeout = 5 * time.Second
)

var errIssuerManaged = errors.New("certificates are managed by the configured issuer")

// managedCert is one certificate obtained through the Issuer. All fields are
// guarded by Manager.mu.
type managedCert struct {
	name certName
	// cert is nil until the first issuance succeeds.
	cert *tls.Certificate
	// refs are the registered domains served by this certificate.
	refs map[domain.Domain]struct{}
	// issuing is set while one goroutine obtains or renews the certificate,
	// so only one order per name runs in this process.
	issuing bool
	// foreign is set while cert was loaded from disk with a record naming
	// another CA than the configured issuer's. It is cleared whenever a
	// certificate the configured issuer may serve is installed.
	foreign  bool
	failures int
	lastErr  string
	retry    *time.Timer
}

// certOrigin tells where loadOrObtain got a certificate from.
type certOrigin int

const (
	originIssued certOrigin = iota
	originDisk
	// originForeignDisk is a certificate on disk recorded as issued by
	// another CA than the configured issuer's.
	originForeignDisk
)

func denyAllHosts(context.Context, string) error {
	return errIssuerManaged
}

// issueRetryDelay doubles from issueRetryBase per consecutive failure, capped
// at issueRetryMax.
func issueRetryDelay(failures int) time.Duration {
	delay := issueRetryBase
	for i := 1; i < failures && delay < issueRetryMax; i++ {
		delay *= 2
	}
	return min(delay, issueRetryMax)
}

// ServerTLSConfig returns the TLS configuration for the proxy listener. With
// an Issuer it advertises only h2 and http/1.1: the acme-tls/1 protocol is
// left out because autocert does not issue in that mode.
func (mgr *Manager) ServerTLSConfig() *tls.Config {
	if mgr.issuer != nil {
		return &tls.Config{
			NextProtos:     []string{"h2", "http/1.1"},
			GetCertificate: mgr.GetCertificate,
		}
	}
	cfg := mgr.Manager.TLSConfig()
	// autocert.Manager.TLSConfig() wires its own GetCertificate, which
	// bypasses our override that checks wildcards first.
	cfg.GetCertificate = mgr.GetCertificate
	return cfg
}

// addIssuedDomain registers d for a certificate from the Issuer and starts
// issuance when no other domain already waits for the same certificate. It
// returns true when that certificate is in memory and valid, which leaves
// reporting d to the caller.
func (mgr *Manager) addIssuedDomain(d domain.Domain, accountID types.AccountID, serviceID types.ServiceID) (ready bool) {
	name := d.PunycodeString()
	cn, nameErr := certNameFor(name, mgr.issuerWildcard)
	standIn := mgr.loadStandIn(name, cn)

	mgr.mu.Lock()
	if nameErr != nil || !mgr.attachedLocked(d, cn) {
		mgr.detachDomainLocked(d)
	}
	info := &domainInfo{
		accountID: accountID,
		serviceID: serviceID,
		state:     domainPending,
	}
	mgr.domains[d] = info
	if nameErr != nil {
		info.state = domainFailed
		info.err = nameErr.Error()
		mgr.mu.Unlock()
		mgr.logger.Warnf("domain %q: %v", name, nameErr)
		return false
	}

	info.cert = cn
	mc := mgr.certs[cn]
	if mc == nil {
		mc = &managedCert{name: cn, refs: make(map[domain.Domain]struct{})}
		mgr.certs[cn] = mc
	}
	mc.refs[d] = struct{}{}
	startIssue := mc.admitLocked(info)
	ready = info.state == domainReady
	if mc.cert != nil {
		// Issued while the file was read.
		standIn = nil
	}
	info.standIn = standIn
	mgr.mu.Unlock()

	if standIn != nil {
		mgr.logger.Infof("certificate %q is not issued yet: serving domain %q its own certificate from disk, valid until %s",
			cn, name, standIn.Leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	if ready {
		mgr.logger.Debugf("domain %q matches issued certificate %q, already in memory", name, cn)
	}
	if startIssue {
		go mgr.issueCert(cn)
	}
	return ready
}

// loadStandIn returns the valid certificate stored under the domain's own
// name when the wildcard cn that is to serve it is not in memory, or nil.
func (mgr *Manager) loadStandIn(name string, cn certName) *tls.Certificate {
	if !cn.isWildcard() || mgr.issuedInMemory(cn) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), standInReadTimeout)
	defer cancel()
	cert, err := mgr.readCertFromDisk(ctx, name)
	if err != nil {
		mgr.logger.Debugf("no certificate of its own to serve domain %q until %q is issued: %v", name, cn, err)
		return nil
	}
	if err := cert.Leaf.VerifyHostname(name); err != nil {
		mgr.logger.Debugf("not serving the certificate stored for domain %q: %v", name, err)
		return nil
	}
	return cert
}

func (mgr *Manager) issuedInMemory(cn certName) bool {
	mgr.mu.RLock()
	defer mgr.mu.RUnlock()
	mc := mgr.certs[cn]
	return mc != nil && mc.cert != nil
}

// admitLocked sets the state of a newly registered domain from the state of
// its certificate. It returns true when the caller must start the first
// issuance, which it has then claimed by setting issuing.
func (mc *managedCert) admitLocked(info *domainInfo) (startIssue bool) {
	switch {
	case mc.cert != nil && certExpired(mc.cert, time.Now()):
		info.state = domainFailed
		info.err = expiredCertMessage(mc.cert.Leaf.NotAfter)
	case mc.cert != nil:
		info.state = domainReady
	case mc.issuing:
		// finishIssue updates every domain waiting for this certificate.
	case mc.retry != nil:
		info.state = domainFailed
		info.err = mc.lastErr
	default:
		mc.issuing = true
		return true
	}
	return false
}

// attachedLocked reports whether d is registered for the certificate cn. A
// repeated registration then keeps the entry, so the certificate in memory,
// a pending retry and its backoff survive a mapping resync.
func (mgr *Manager) attachedLocked(d domain.Domain, cn certName) bool {
	prev := mgr.domains[d]
	return prev != nil && prev.cert == cn
}

func certExpired(cert *tls.Certificate, now time.Time) bool {
	return cert.Leaf != nil && now.After(cert.Leaf.NotAfter)
}

func expiredCertMessage(notAfter time.Time) string {
	return fmt.Sprintf("certificate expired at %s and was not renewed", notAfter.UTC().Format(time.RFC3339))
}

// notifyReady marks d ready and tells management, bounded by notifyTimeout.
// It runs detached from the issuance that queued it, so it reports the
// certificate d has by then, unless that one expired. It does nothing once d
// is no longer served by an issued certificate: d may have been removed and
// registered again, and that registration reports itself.
func (mgr *Manager) notifyReady(d domain.Domain, elapsed time.Duration) {
	accountID, serviceID, cert, ok := mgr.markIssuedReady(d)
	if !ok {
		return
	}
	name := d.PunycodeString()
	mgr.logCertReady(name, cert, elapsed)
	ctx, cancel := context.WithTimeout(context.Background(), notifyTimeout)
	defer cancel()
	mgr.notifyIssued(ctx, accountID, serviceID, name, cert)
}

// markIssuedReady marks d ready when its certificate is issued and not
// expired, and returns that certificate with the IDs of the registration it
// changed. Without an issued certificate it leaves d's state to the issuance
// in flight. On an expired one it marks d failed, because the expiry check
// skips pending domains and would never recover d.
func (mgr *Manager) markIssuedReady(d domain.Domain) (types.AccountID, types.ServiceID, *tls.Certificate, bool) {
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	info := mgr.domains[d]
	if info == nil || info.cert == "" {
		return "", "", nil, false
	}
	mc := mgr.certs[info.cert]
	if mc == nil || mc.cert == nil {
		return "", "", nil, false
	}
	if certExpired(mc.cert, time.Now()) {
		info.state = domainFailed
		info.err = expiredCertMessage(mc.cert.Leaf.NotAfter)
		return "", "", nil, false
	}
	info.state = domainReady
	info.err = ""
	info.standIn = nil
	return info.accountID, info.serviceID, mc.cert, true
}

// detachDomainLocked drops d from the certificate serving it and forgets a
// certificate no domain references any more. The file on disk is kept.
func (mgr *Manager) detachDomainLocked(d domain.Domain) {
	info := mgr.domains[d]
	if info == nil || info.cert == "" {
		return
	}
	mc := mgr.certs[info.cert]
	if mc == nil {
		return
	}
	delete(mc.refs, d)
	if len(mc.refs) > 0 {
		return
	}
	if mc.retry != nil {
		mc.retry.Stop()
		mc.retry = nil
	}
	// An in-flight issuance removes the entry itself when it completes.
	if !mc.issuing {
		delete(mgr.certs, info.cert)
	}
}

// issueCert runs the first issuance of cn. The caller has set issuing.
func (mgr *Manager) issueCert(cn certName) {
	time.Sleep(time.Duration(rand.IntN(200)) * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), issueTimeout)
	defer cancel()

	start := time.Now()
	cert, origin, err := mgr.loadOrObtain(ctx, cn)
	elapsed := time.Since(start)
	if origin != originIssued {
		elapsed = 0
	}
	foreign := origin == originForeignDisk
	mgr.finishIssue(cn, cert, foreign, elapsed, err)
	if err == nil && foreign {
		mgr.replaceForeign(context.Background(), cn, cert)
	}
}

// loadOrObtain takes the certificate from disk when another replica already
// issued it, and orders it otherwise. A certificate on disk from another CA
// is still returned, so it serves until its replacement is issued.
func (mgr *Manager) loadOrObtain(ctx context.Context, cn certName) (*tls.Certificate, certOrigin, error) {
	unlock := mgr.lockCert(ctx, cn)
	defer unlock()

	if cert, err := mgr.readCertFromDisk(ctx, cn.fileName()); err == nil && certCovers(cert.Leaf, cn) {
		if recorded, foreign := mgr.foreignAuthority(ctx, cn, cert.Leaf); foreign {
			mgr.logger.Infof("certificate %q on disk was issued by %q, configured issuer is %q: serving it and ordering a replacement",
				cn, recorded, mgr.issuerAuthority)
			return cert, originForeignDisk, nil
		}
		mgr.logger.Infof("certificate %q already on disk, skipping issuance", cn)
		return cert, originDisk, nil
	}
	cert, err := mgr.obtainAndStore(ctx, cn)
	return cert, originIssued, err
}

// lockCert takes the cross-replica lock for cn. Without the lock the worst
// case is a duplicate order, so a failure only logs.
func (mgr *Manager) lockCert(ctx context.Context, cn certName) func() {
	start := time.Now()
	unlock, err := mgr.locker.Lock(ctx, cn.lockKey())
	if err != nil {
		mgr.logger.Warnf("acquire cert lock for certificate %q, proceeding without lock: %v", cn, err)
		return func() { /* no lock held */ }
	}
	mgr.logger.Debugf("acquired cert lock for certificate %q in %s", cn, time.Since(start))
	return unlock
}

// obtainAndStore orders cn from the Issuer and writes it to the certificate
// directory in autocert's DirCache format, so replicas sharing the directory
// and the expiry checks read it like any cached certificate. The issuer
// record is written after the certificate and names the leaf it describes,
// so a record left by a failed or interrupted write is ignored rather than
// applied to the new certificate.
func (mgr *Manager) obtainAndStore(ctx context.Context, cn certName) (*tls.Certificate, error) {
	mgr.logger.Infof("requesting certificate %q from the issuer", cn)
	keyPEM, chainPEM, err := mgr.issuer.Obtain(ctx, []string{string(cn)})
	if err != nil {
		return nil, fmt.Errorf("obtain certificate %q: %w", cn, err)
	}
	cert, err := parseIssuedCert(keyPEM, chainPEM, cn)
	if err != nil {
		return nil, err
	}
	if err := mgr.Cache.Put(ctx, cn.fileName(), slices.Concat(keyPEM, chainPEM)); err != nil {
		// The certificate is valid and served from memory, but other
		// replicas and the next start will not find it.
		mgr.logger.Warnf("store certificate %q in %s: %v", cn, mgr.certDir, err)
		return cert, nil
	}
	mgr.recordAuthority(ctx, cn, cert.Leaf)
	return cert, nil
}

func parseIssuedCert(keyPEM, chainPEM []byte, cn certName) (*tls.Certificate, error) {
	cert, err := tls.X509KeyPair(chainPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse issued certificate %q: %w", cn, err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse issued leaf %q: %w", cn, err)
	}
	if !certCovers(leaf, cn) {
		return nil, fmt.Errorf("issued certificate for %q lists %v", cn, leaf.DNSNames)
	}
	// NotBefore is not checked: a CA that does not backdate, plus clock skew,
	// would fail a good certificate and cost another order.
	if time.Now().After(leaf.NotAfter) {
		return nil, fmt.Errorf("issued certificate for %q expired at %s", cn, leaf.NotAfter)
	}
	cert.Leaf = leaf
	return &cert, nil
}

// certCovers reports whether leaf lists cn among its DNS names.
func certCovers(leaf *x509.Certificate, cn certName) bool {
	return slices.ContainsFunc(leaf.DNSNames, func(n string) bool {
		return strings.EqualFold(n, string(cn))
	})
}

// finishIssue publishes the outcome of a first issuance to every domain
// waiting for cn and schedules a retry on failure.
func (mgr *Manager) finishIssue(cn certName, cert *tls.Certificate, foreign bool, elapsed time.Duration, issueErr error) {
	mgr.mu.Lock()
	mc := mgr.certs[cn]
	if mc == nil {
		mgr.mu.Unlock()
		return
	}
	mc.issuing = false
	if len(mc.refs) == 0 {
		delete(mgr.certs, cn)
		mgr.mu.Unlock()
		return
	}
	waiting := make([]domain.Domain, 0, len(mc.refs))
	for d := range mc.refs {
		waiting = append(waiting, d)
	}

	if issueErr != nil {
		mc.failures++
		mc.lastErr = issueErr.Error()
		delay := mgr.retryDelay(mc.failures)
		mc.retry = time.AfterFunc(delay, func() { mgr.retryIssue(mc) })
		mgr.setDomainsStateLocked(waiting, domainFailed, mc.lastErr)
		failures := mc.failures
		mgr.mu.Unlock()
		mgr.logger.Warnf("issue certificate %q (attempt %d), retrying in %s: %v", cn, failures, delay, issueErr)
		return
	}

	mc.cert = cert
	mc.foreign = foreign
	mc.failures = 0
	mc.lastErr = ""
	mgr.mu.Unlock()

	if elapsed > 0 && mgr.metrics != nil {
		mgr.metrics.RecordCertificateIssuance(elapsed)
	}
	// One goroutine per domain, so a stuck notification does not hold back
	// the others.
	for _, d := range waiting {
		go mgr.notifyReady(d, elapsed)
	}
}

// retryIssue restarts issuance of mc after a failure, unless the
// certificate is no longer needed or another issuance already runs.
func (mgr *Manager) retryIssue(mc *managedCert) {
	mgr.mu.Lock()
	// A forgotten entry may have been replaced by a new one for the same
	// name, which runs on its own schedule.
	if mgr.certs[mc.name] != mc || mc.issuing || mc.cert != nil || len(mc.refs) == 0 {
		mgr.mu.Unlock()
		return
	}
	mc.retry = nil
	mc.issuing = true
	for d := range mc.refs {
		if info := mgr.domains[d]; info != nil {
			info.state = domainPending
			info.err = ""
		}
	}
	mgr.mu.Unlock()

	mgr.issueCert(mc.name)
}

func (mgr *Manager) setDomainsStateLocked(domains []domain.Domain, state domainState, errMsg string) {
	for _, d := range domains {
		if info := mgr.domains[d]; info != nil {
			info.state = state
			info.err = errMsg
		}
	}
}

// managedCertificate serves the issued certificate of a registered domain,
// whether that is an exact or a wildcard certificate, or the domain's
// stand-in until there is one. It never orders one, so unknown SNI cannot
// trigger issuance and is refused.
func (mgr *Manager) managedCertificate(serverName string) (*tls.Certificate, error) {
	host := normalizeHost(serverName)
	if host == "" {
		return nil, errors.New("missing server name")
	}

	mgr.mu.RLock()
	cn, cert := mgr.lookupManagedLocked(host)
	standIn := mgr.standInLocked(host)
	mgr.mu.RUnlock()
	if cert == nil && standIn != nil {
		return standIn, nil
	}
	if cert == nil {
		return nil, fmt.Errorf("no certificate for %q", host)
	}
	if cert.Leaf == nil || time.Now().Before(cert.Leaf.NotAfter) {
		return cert, nil
	}
	// Expired in memory: another replica may already have renewed it.
	if fresh, ok := mgr.adoptableFromDisk(context.Background(), cn); ok {
		mgr.swapIfNewer(cn, fresh)
		return fresh, nil
	}
	return cert, nil
}

// adoptableFromDisk returns the unexpired certificate file of cn unless it
// is recorded as issued by another CA.
func (mgr *Manager) adoptableFromDisk(ctx context.Context, cn certName) (*tls.Certificate, bool) {
	cert, err := mgr.readCertFromDisk(ctx, cn.fileName())
	if err != nil || !certCovers(cert.Leaf, cn) {
		return nil, false
	}
	if _, foreign := mgr.foreignAuthority(ctx, cn, cert.Leaf); foreign {
		return nil, false
	}
	return cert, true
}

func (mgr *Manager) lookupManagedLocked(host string) (certName, *tls.Certificate) {
	info := mgr.domains[domain.Domain(host)]
	if info == nil || info.cert == "" {
		return "", nil
	}
	mc := mgr.certs[info.cert]
	if mc == nil || mc.cert == nil {
		return "", nil
	}
	return mc.name, mc.cert
}

func (mgr *Manager) standInLocked(host string) *tls.Certificate {
	info := mgr.domains[domain.Domain(host)]
	if info == nil {
		return nil
	}
	return info.standIn
}

// swapIfNewer installs cert for cn unless the one in memory expires later.
func (mgr *Manager) swapIfNewer(cn certName, cert *tls.Certificate) bool {
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	mc := mgr.certs[cn]
	if mc == nil {
		return false
	}
	if mc.cert != nil && !cert.Leaf.NotAfter.After(mc.cert.Leaf.NotAfter) {
		return false
	}
	mc.cert = cert
	mc.foreign = false
	return true
}

// installCert serves cert, which is not foreign, for cn from now on.
func (mgr *Manager) installCert(cn certName, cert *tls.Certificate) {
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	if mc := mgr.certs[cn]; mc != nil {
		mc.cert = cert
		mc.foreign = false
	}
}

// checkManagedCerts is the Issuer counterpart of the autocert expiry check:
// it replaces certificates from another CA, adopts certificates other
// replicas renewed, renews due ones, and reports overdue and expired
// certificates.
func (mgr *Manager) checkManagedCerts(ctx context.Context, now time.Time) {
	type candidate struct {
		name    certName
		cert    *tls.Certificate
		foreign bool
	}
	started := time.Now()
	mgr.mu.RLock()
	candidates := make([]candidate, 0, len(mgr.certs))
	for cn, mc := range mgr.certs {
		if mc.cert != nil && !mc.issuing && len(mc.refs) > 0 {
			candidates = append(candidates, candidate{name: cn, cert: mc.cert, foreign: mc.foreign})
		}
	}
	mgr.mu.RUnlock()

	for _, c := range candidates {
		var cur *tls.Certificate
		if c.foreign {
			cur = mgr.replaceForeign(ctx, c.name, c.cert)
		} else {
			cur = mgr.refreshManaged(ctx, c.name, c.cert, now)
		}
		// An order can run for minutes, so the time read before it may
		// predate the certificate's expiry.
		mgr.reportManagedExpiry(c.name, cur, now.Add(time.Since(started)))
	}
}

// refreshManaged adopts a certificate another replica renewed and renews cn
// when due. It returns the certificate now served.
func (mgr *Manager) refreshManaged(ctx context.Context, cn certName, cur *tls.Certificate, now time.Time) *tls.Certificate {
	cur = mgr.adoptNewerFromDisk(ctx, cn, cur)
	if now.After(renewalDue(cur.Leaf)) {
		cur = mgr.renewManaged(ctx, cn, cur, now)
	}
	return cur
}

// adoptNewerFromDisk swaps in the on-disk copy of cn when it expires later
// than cur, which happens when another replica renewed it. A copy from
// another CA is ignored, so replicas configured with different CAs never
// take over each other's certificates.
func (mgr *Manager) adoptNewerFromDisk(ctx context.Context, cn certName, cur *tls.Certificate) *tls.Certificate {
	disk, err := mgr.loadCachedCert(ctx, cn.fileName())
	if err != nil {
		mgr.logger.Debugf("expiry check for certificate %q: %v", cn, err)
		return cur
	}
	if !certCovers(disk.Leaf, cn) || !disk.Leaf.NotAfter.After(cur.Leaf.NotAfter) {
		return cur
	}
	if recorded, foreign := mgr.foreignAuthority(ctx, cn, disk.Leaf); foreign {
		mgr.logger.Debugf("not adopting certificate %q on disk issued by %q, configured issuer is %q",
			cn, recorded, mgr.issuerAuthority)
		return cur
	}
	if mgr.swapIfNewer(cn, disk) {
		mgr.logger.Infof("loaded renewed certificate %q from disk, valid until %s", cn, disk.Leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return disk
}

// renewManaged renews cn and returns the certificate now served. On failure
// the current certificate stays in place and the next check retries.
func (mgr *Manager) renewManaged(ctx context.Context, cn certName, cur *tls.Certificate, now time.Time) *tls.Certificate {
	if !mgr.beginRenewal(cn) {
		return cur
	}
	defer mgr.endRenewal(cn)

	ctx, cancel := context.WithTimeout(ctx, issueTimeout)
	defer cancel()
	unlock := mgr.lockCert(ctx, cn)
	defer unlock()

	// Another replica may have renewed while this one waited for the lock.
	cur = mgr.adoptNewerFromDisk(ctx, cn, cur)
	if !now.After(renewalDue(cur.Leaf)) {
		return cur
	}

	start := time.Now()
	cert, err := mgr.obtainAndStore(ctx, cn)
	if err != nil {
		mgr.logger.Warnf("renew certificate %q, keeping the current one valid until %s: %v",
			cn, cur.Leaf.NotAfter.UTC().Format(time.RFC3339), err)
		return cur
	}
	if mgr.metrics != nil {
		mgr.metrics.RecordCertificateIssuance(time.Since(start))
	}
	mgr.installCert(cn, cert)
	mgr.logger.Infof("renewed certificate %q, valid until %s", cn, cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
	return cert
}

// replaceForeign orders a certificate from the configured issuer in place of
// cur, which another CA issued, and returns the certificate now served. It
// does not compare expiry dates: the replacement may expire earlier when the
// CAs issue different lifetimes. On failure cur stays in place and the next
// check retries.
func (mgr *Manager) replaceForeign(ctx context.Context, cn certName, cur *tls.Certificate) *tls.Certificate {
	if !mgr.beginRenewal(cn) {
		return cur
	}
	defer mgr.endRenewal(cn)

	ctx, cancel := context.WithTimeout(ctx, issueTimeout)
	defer cancel()
	unlock := mgr.lockCert(ctx, cn)
	defer unlock()

	// A replica with the same issuer may have replaced it while this one
	// waited for the lock.
	if disk, ok := mgr.ownCertFromDisk(ctx, cn); ok {
		mgr.installCert(cn, disk)
		mgr.logger.Infof("replaced certificate %q with the one on disk from %q, valid until %s",
			cn, mgr.issuerAuthority, disk.Leaf.NotAfter.UTC().Format(time.RFC3339))
		return disk
	}

	start := time.Now()
	cert, err := mgr.obtainAndStore(ctx, cn)
	if err != nil {
		mgr.logger.Warnf("replace certificate %q from another CA, keeping it until the next check: %v", cn, err)
		return cur
	}
	if mgr.metrics != nil {
		mgr.metrics.RecordCertificateIssuance(time.Since(start))
	}
	mgr.installCert(cn, cert)
	mgr.logger.Infof("replaced certificate %q with one from %q, valid until %s",
		cn, mgr.issuerAuthority, cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
	return cert
}

func (mgr *Manager) beginRenewal(cn certName) bool {
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	mc := mgr.certs[cn]
	if mc == nil || mc.issuing {
		return false
	}
	mc.issuing = true
	return true
}

func (mgr *Manager) endRenewal(cn certName) {
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	mc := mgr.certs[cn]
	if mc == nil {
		return
	}
	mc.issuing = false
	if len(mc.refs) == 0 {
		delete(mgr.certs, cn)
	}
}

// reportManagedExpiry logs overdue renewals and sets the state of every
// domain served by cn, as checkExpiry does for autocert certificates.
func (mgr *Manager) reportManagedExpiry(cn certName, cur *tls.Certificate, now time.Time) {
	leaf := cur.Leaf
	state, msg := domainReady, ""
	switch {
	case now.After(leaf.NotAfter):
		state = domainFailed
		msg = expiredCertMessage(leaf.NotAfter)
		mgr.logger.Errorf("certificate %q: %s", cn, msg)
	case now.After(renewalDue(leaf).Add(renewalGrace)):
		mgr.logger.Warnf("certificate %q expires at %s; renewal due since %s has not succeeded",
			cn, leaf.NotAfter.UTC().Format(time.RFC3339), renewalDue(leaf).UTC().Format(time.RFC3339))
	}

	mgr.mu.Lock()
	var recovered []domain.Domain
	if mc := mgr.certs[cn]; mc != nil {
		for d := range mc.refs {
			info := mgr.domains[d]
			if info == nil || info.state == domainPending {
				continue
			}
			if info.state == domainFailed && state == domainReady {
				recovered = append(recovered, d)
			}
			info.state = state
			info.err = msg
		}
	}
	mgr.mu.Unlock()

	// A domain failed on this certificate, such as one registered while it
	// was expired, has not been reported active.
	for _, d := range recovered {
		go mgr.notifyReady(d, 0)
	}
}
