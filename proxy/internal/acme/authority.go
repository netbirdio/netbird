package acme

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"

	"golang.org/x/crypto/acme/autocert"
)

// authorityRecord is stored next to an issued certificate and names the CA
// it came from.
type authorityRecord struct {
	Authority string `json:"authority"`
}

// recordedAuthority returns the authority recorded for the certificate file
// of cn. It reports false when the certificate is untracked: the record is
// missing or cannot be read.
func (mgr *Manager) recordedAuthority(ctx context.Context, cn certName) (string, bool) {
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
	return rec.Authority, true
}

// foreignAuthority returns the authority recorded for the certificate file of
// cn when it differs from the configured one. Untracked certificates, and any
// certificate while the configured authority is unknown, are not foreign.
func (mgr *Manager) foreignAuthority(ctx context.Context, cn certName) (string, bool) {
	if mgr.issuerAuthority == "" {
		return "", false
	}
	recorded, ok := mgr.recordedAuthority(ctx, cn)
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
	recorded, ok := mgr.recordedAuthority(ctx, cn)
	if !ok || recorded != mgr.issuerAuthority {
		return nil, false
	}
	return cert, true
}

// recordAuthority records the configured authority for the certificate just
// stored for cn. With an unknown authority any older record is removed, so
// the new certificate is untracked rather than credited to another CA. A
// failure only logs: the worst outcome is one extra order after a restart.
func (mgr *Manager) recordAuthority(ctx context.Context, cn certName) {
	if mgr.issuerAuthority == "" {
		if err := mgr.Cache.Delete(ctx, cn.authorityKey()); err != nil {
			mgr.logger.Warnf("remove issuer record of certificate %q: %v", cn, err)
		}
		return
	}
	data, err := json.Marshal(authorityRecord{Authority: mgr.issuerAuthority})
	if err != nil {
		mgr.logger.Warnf("encode issuer record of certificate %q: %v", cn, err)
		return
	}
	if err := mgr.Cache.Put(ctx, cn.authorityKey(), data); err != nil {
		mgr.logger.Warnf("record issuer of certificate %q: %v", cn, err)
	}
}
