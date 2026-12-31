package acme

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"

	"golang.org/x/crypto/acme/autocert"
)

// authorityRecord is stored next to an issued certificate and names the CA
// it came from. Fingerprint binds it to that certificate: the record is
// written after the certificate file and read without the cross-replica
// lock, so it can belong to an older or newer file than the one read.
type authorityRecord struct {
	Authority   string `json:"authority"`
	Fingerprint string `json:"fingerprint"`
}

// certFingerprint is the hex SHA-256 of the leaf's DER encoding.
func certFingerprint(leaf *x509.Certificate) string {
	sum := sha256.Sum256(leaf.Raw)
	return hex.EncodeToString(sum[:])
}

// recordedAuthority returns the authority recorded for leaf, the certificate
// file of cn. It reports false when the certificate is untracked: the record
// is missing, cannot be read, or was written for another certificate.
func (mgr *Manager) recordedAuthority(ctx context.Context, cn certName, leaf *x509.Certificate) (string, bool) {
	data, err := mgr.Cache.Get(ctx, cn.authorityKey())
	if err != nil {
		if !errors.Is(err, autocert.ErrCacheMiss) {
			mgr.logger.Debugf("read issuer record of certificate %q: %v", cn, err)
		}
		return "", false
	}
	var rec authorityRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		mgr.logger.Debugf("parse issuer record of certificate %q: %v", cn, err)
		return "", false
	}
	if rec.Authority == "" {
		return "", false
	}
	if rec.Fingerprint != certFingerprint(leaf) {
		mgr.logger.Debugf("issuer record of certificate %q was written for another certificate, ignoring it", cn)
		return "", false
	}
	return rec.Authority, true
}

// foreignAuthority returns the authority recorded for leaf, the certificate
// file of cn, when it differs from the configured one. Untracked
// certificates, and any certificate while the configured authority is
// unknown, are not foreign.
func (mgr *Manager) foreignAuthority(ctx context.Context, cn certName, leaf *x509.Certificate) (string, bool) {
	if mgr.issuerAuthority == "" {
		return "", false
	}
	recorded, ok := mgr.recordedAuthority(ctx, cn, leaf)
	if !ok || recorded == mgr.issuerAuthority {
		return "", false
	}
	return recorded, true
}

// ownCertFromDisk returns the unexpired certificate file of cn when it is
// recorded with the configured authority.
func (mgr *Manager) ownCertFromDisk(ctx context.Context, cn certName) (*tls.Certificate, bool) {
	if mgr.issuerAuthority == "" {
		return nil, false
	}
	cert, err := mgr.readCertFromDisk(ctx, cn.fileName())
	if err != nil || !certCovers(cert.Leaf, cn) {
		return nil, false
	}
	recorded, ok := mgr.recordedAuthority(ctx, cn, cert.Leaf)
	if !ok || recorded != mgr.issuerAuthority {
		return nil, false
	}
	return cert, true
}

// recordAuthority records the configured authority for leaf, the certificate
// just stored for cn. With an unknown authority any older record is removed,
// since it describes an older certificate. A failure only logs: the new
// certificate is then untracked and reused like one without a record.
func (mgr *Manager) recordAuthority(ctx context.Context, cn certName, leaf *x509.Certificate) {
	if mgr.issuerAuthority == "" {
		if err := mgr.Cache.Delete(ctx, cn.authorityKey()); err != nil {
			mgr.logger.Warnf("remove issuer record of certificate %q: %v", cn, err)
		}
		return
	}
	data, err := json.Marshal(authorityRecord{Authority: mgr.issuerAuthority, Fingerprint: certFingerprint(leaf)})
	if err != nil {
		mgr.logger.Warnf("encode issuer record of certificate %q: %v", cn, err)
		return
	}
	if err := mgr.Cache.Put(ctx, cn.authorityKey(), data); err != nil {
		mgr.logger.Warnf("record issuer of certificate %q: %v", cn, err)
	}
}
