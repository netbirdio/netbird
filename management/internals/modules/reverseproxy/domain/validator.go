package domain

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	log "github.com/sirupsen/logrus"
)

type resolver interface {
	LookupCNAME(context.Context, string) (string, error)
}

// cnameRecordResolver is implemented by resolvers that can return the target of
// the single CNAME record at a name, instead of the end of its chain.
type cnameRecordResolver interface {
	// LookupCNAMERecord returns the target of the CNAME record at name, or ""
	// when name has no CNAME record. It returns errRecordLookupUnavailable when
	// it cannot query records, and the validator then uses LookupCNAME.
	LookupCNAMERecord(ctx context.Context, name string) (string, error)
}

type Validator struct {
	Resolver resolver
}

// ValidationReason classifies why a custom domain failed validation.
type ValidationReason string

const (
	ValidationReasonCNAMENotFound   ValidationReason = "cname_not_found"
	ValidationReasonCNAMEMismatch   ValidationReason = "cname_mismatch"
	ValidationReasonLookupFailed    ValidationReason = "lookup_failed"
	ValidationReasonExpired         ValidationReason = "validation_expired"
	ValidationReasonNoTargetCluster ValidationReason = "no_target_cluster"
)

// ValidationError is a validation failure whose message is safe to show to the user.
type ValidationError struct {
	Reason  ValidationReason
	Message string
}

// Error returns the user-facing message.
func (e *ValidationError) Error() string {
	return e.Message
}

// NewValidationError returns a ValidationError with a formatted message.
func NewValidationError(reason ValidationReason, format string, args ...any) *ValidationError {
	return &ValidationError{Reason: reason, Message: fmt.Sprintf(format, args...)}
}

// NewValidator initializes a validator with a specific DNS Resolver.
// If a Validator is used without specifying a Resolver, then it will
// use the net.DefaultResolver.
func NewValidator(resolver resolver) *Validator {
	return &Validator{
		Resolver: resolver,
	}
}

// IsValid looks up the CNAME record for the passed domain with a prefix
// and compares it against the acceptable domains.
// If the returned CNAME matches any accepted domain, it will return true,
// otherwise, including in the event of a DNS error, it will return false.
// The comparison is very simple, so wildcards will not match if included
// in the acceptable domain list.
func (v *Validator) IsValid(ctx context.Context, domain string, accept []string) bool {
	_, valid := v.ValidateWithCluster(ctx, domain, accept)
	return valid
}

// ValidateWithCluster validates a custom domain and returns the matched cluster address.
// Returns the cluster address and true if valid, or empty string and false if invalid.
func (v *Validator) ValidateWithCluster(ctx context.Context, domain string, accept []string) (string, bool) {
	cluster, err := v.Validate(ctx, domain, accept)
	return cluster, err == nil
}

// Validate validates a custom domain and returns the matched cluster address.
// On failure it returns a *ValidationError whose message is safe to show to the user.
func (v *Validator) Validate(ctx context.Context, domain string, accept []string) (string, error) {
	if v.Resolver == nil {
		v.Resolver = net.DefaultResolver
	}

	lookupDomain := "validation." + domain
	log.WithFields(log.Fields{
		"domain":       domain,
		"lookupDomain": lookupDomain,
		"acceptList":   accept,
	}).Debug("looking up CNAME for domain validation")

	cname, err := v.nextHop(ctx, lookupDomain)
	if err != nil {
		log.WithFields(log.Fields{
			"domain":       domain,
			"lookupDomain": lookupDomain,
		}).WithError(err).Warn("CNAME lookup failed for domain validation")
		// Never forward the resolver error: its text includes the resolver address.
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return "", cnameNotFound(lookupDomain, accept)
		}
		return "", NewValidationError(ValidationReasonLookupFailed, "DNS lookup for %s failed; retry the validation", lookupDomain)
	}

	firstHop := strings.TrimSuffix(cname, ".")
	// A name without a CNAME record resolves to itself.
	if strings.EqualFold(firstHop, lookupDomain) {
		return "", cnameNotFound(lookupDomain, accept)
	}

	// Follow the chain and accept a match at any hop. With net.Resolver a lookup
	// can return any name in the chain: Go sends the A and CNAME queries
	// concurrently and keeps whichever answer arrives first, so a chain such as
	// validation.example.com -> token.proxy.example.com -> proxy.example.com can
	// come back as either hop. A cnameRecordResolver returns each hop in order.
	hop := firstHop
	seen := map[string]struct{}{strings.ToLower(lookupDomain): {}}
	for i := 0; i < maxCNAMEHops; i++ {
		log.WithFields(log.Fields{
			"domain":     domain,
			"cname":      hop,
			"hop":        i + 1,
			"acceptList": accept,
		}).Debug("CNAME lookup result for domain validation")

		if cluster, ok := matchAccepted(hop, accept); ok {
			log.WithFields(log.Fields{
				"domain":  domain,
				"cname":   hop,
				"cluster": cluster,
			}).Info("domain CNAME matched cluster")
			return cluster, nil
		}

		key := strings.ToLower(hop)
		if _, loop := seen[key]; loop || i == maxCNAMEHops-1 {
			break
		}
		seen[key] = struct{}{}

		next, err := v.nextHop(ctx, hop)
		if err != nil {
			log.WithFields(log.Fields{
				"domain": domain,
				"cname":  hop,
			}).WithError(err).Warn("CNAME chain lookup failed for domain validation")
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				break
			}
			return "", NewValidationError(ValidationReasonLookupFailed, "DNS lookup for %s failed; retry the validation", lookupDomain)
		}
		next = strings.TrimSuffix(next, ".")
		if strings.EqualFold(next, hop) {
			break
		}
		hop = next
	}

	log.WithFields(log.Fields{
		"domain":     domain,
		"cname":      firstHop,
		"lastHop":    hop,
		"acceptList": accept,
	}).Warn("domain CNAME does not match any accepted cluster")
	return "", NewValidationError(ValidationReasonCNAMEMismatch, "CNAME record %s points to %s; point it to %s",
		lookupDomain, firstHop, strings.Join(accept, ", "))
}

// nextHop returns the next name in the CNAME chain at name, or name itself
// when there is no CNAME record.
// The name is always looked up as an absolute name, so the resolver's search
// list never applies.
func (v *Validator) nextHop(ctx context.Context, name string) (string, error) {
	fqdn := name + "."
	if r, ok := v.Resolver.(cnameRecordResolver); ok {
		target, err := r.LookupCNAMERecord(ctx, fqdn)
		switch {
		case errors.Is(err, errRecordLookupUnavailable):
		case err != nil:
			return "", err
		case target == "":
			return name, nil
		default:
			return target, nil
		}
	}
	return v.Resolver.LookupCNAME(ctx, fqdn)
}

// maxCNAMEHops bounds how far Validate follows a CNAME chain.
const maxCNAMEHops = 8

func matchAccepted(name string, accept []string) (string, bool) {
	for _, acceptDomain := range accept {
		if strings.EqualFold(name, strings.TrimSuffix(acceptDomain, ".")) {
			return acceptDomain, true
		}
	}
	return "", false
}

func cnameNotFound(lookupDomain string, accept []string) *ValidationError {
	return NewValidationError(ValidationReasonCNAMENotFound, "no CNAME record found for %s; point it to %s",
		lookupDomain, strings.Join(accept, ", "))
}
