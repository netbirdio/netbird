package acme

import (
	"context"
	"fmt"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/netbirdio/netbird/shared/management/domain"
)

// Issuer obtains certificates from a CA outside autocert, for example through
// the DNS-01 challenge.
type Issuer interface {
	// Obtain orders one certificate covering names and returns its private key
	// and full certificate chain, both PEM encoded.
	Obtain(ctx context.Context, names []string) (keyPEM, chainPEM []byte, err error)
	// Authority identifies the CA the issuer orders from, such as an ACME
	// directory URL. It is recorded next to each issued certificate so a
	// change of CA is detected. Empty means unknown: nothing is recorded or
	// compared.
	Authority() string
}

// certName is the name a managed certificate is ordered for: either a service
// domain or a single-label wildcard such as "*.example.com".
type certName string

const (
	wildcardPrefix = "*."
	// wildcardFileSuffix cannot occur in a host name, so a wildcard certificate
	// file never collides with a per-domain one. autocert's own cache keys use
	// the same "+" convention.
	wildcardFileSuffix = "+wildcard"
	// authorityFileSuffix names the record of the CA that issued a
	// certificate file, kept next to it.
	authorityFileSuffix = "+authority"
	// wildcardLockPrefix keeps wildcard lock names valid host names, which the
	// flock locker requires.
	wildcardLockPrefix = "_wildcard."
)

func (c certName) isWildcard() bool {
	return strings.HasPrefix(string(c), wildcardPrefix)
}

// base returns the name without the wildcard label.
func (c certName) base() string {
	return strings.TrimPrefix(string(c), wildcardPrefix)
}

// fileName is the certificate's key in the certificate directory.
func (c certName) fileName() string {
	if c.isWildcard() {
		return c.base() + wildcardFileSuffix
	}
	return string(c)
}

// authorityKey is the key of the record naming the CA that issued the
// certificate stored under fileName.
func (c certName) authorityKey() string {
	return c.fileName() + authorityFileSuffix
}

// lockKey is the name the cross-replica lock is taken for.
func (c certName) lockKey() string {
	if c.isWildcard() {
		return wildcardLockPrefix + c.base()
	}
	return string(c)
}

// normalizeHost lowercases host and drops a trailing root dot.
func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// certNameFor returns the certificate that serves host. In wildcard mode a
// host is covered by a wildcard for its parent unless that parent is a public
// suffix or has no parent at all; those hosts get a certificate of their own.
func certNameFor(host string, wildcard bool) (certName, error) {
	host = normalizeHost(host)
	if !domain.IsValidDomainNoWildcard(host) {
		return "", fmt.Errorf("invalid domain %q for a managed certificate", host)
	}
	if !wildcard {
		return certName(host), nil
	}
	parent, ok := wildcardParent(host)
	if !ok {
		return certName(host), nil
	}
	return certName(wildcardPrefix + parent), nil
}

// wildcardParent returns the base a wildcard covering host would have, and
// false when such a wildcard must not be ordered.
func wildcardParent(host string) (string, bool) {
	_, parent, found := strings.Cut(host, ".")
	if !found || parent == "" {
		return "", false
	}
	// EffectiveTLDPlusOne fails when parent is itself a public suffix (or a
	// bare TLD), so the wildcard base is always at or below a registrable
	// domain.
	if _, err := publicsuffix.EffectiveTLDPlusOne(parent); err != nil {
		return "", false
	}
	return parent, true
}
