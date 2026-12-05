package proxy

import (
	"fmt"
	"time"

	"github.com/netbirdio/netbird/proxy/internal/auth"
)

// CredentialRateLimits bounds credential guessing against a single service.
// PIN and password checks share one per-service budget, header checks have
// their own, and both apply the same per-source failure rule. A zero field
// keeps the built-in default for that field.
type CredentialRateLimits struct {
	// FailureLimit is how many rejected credentials one source may submit to
	// a service within FailureWindow before it is blocked.
	FailureLimit int
	// FailureWindow is the rolling window failures are counted in.
	FailureWindow time.Duration
	// BlockDuration is how long a source stays blocked.
	BlockDuration time.Duration
	// FormCheckInterval is how often the per-service PIN and password budget
	// gains one check.
	FormCheckInterval time.Duration
	// FormCheckBurst is the per-service PIN and password budget size.
	FormCheckBurst int
	// HeaderCheckInterval is how often the per-service header budget gains
	// one check.
	HeaderCheckInterval time.Duration
	// HeaderCheckBurst is the per-service header budget size.
	HeaderCheckBurst int
}

// formLimits returns the PIN and password limits with defaults filled in.
func (c CredentialRateLimits) formLimits() (auth.CredentialLimits, error) {
	limits := c.applyShared(auth.DefaultCredentialLimits())
	limits.CheckInterval = durationOr(c.FormCheckInterval, limits.CheckInterval)
	limits.CheckBurst = intOr(c.FormCheckBurst, limits.CheckBurst)
	if err := limits.Validate(); err != nil {
		return auth.CredentialLimits{}, fmt.Errorf("form credential limits: %w", err)
	}
	return limits, nil
}

// headerLimits returns the header credential limits with defaults filled in.
func (c CredentialRateLimits) headerLimits() (auth.CredentialLimits, error) {
	limits := c.applyShared(auth.DefaultHeaderLimits())
	limits.CheckInterval = durationOr(c.HeaderCheckInterval, limits.CheckInterval)
	limits.CheckBurst = intOr(c.HeaderCheckBurst, limits.CheckBurst)
	if err := limits.Validate(); err != nil {
		return auth.CredentialLimits{}, fmt.Errorf("header credential limits: %w", err)
	}
	return limits, nil
}

func (c CredentialRateLimits) applyShared(limits auth.CredentialLimits) auth.CredentialLimits {
	limits.FailureLimit = intOr(c.FailureLimit, limits.FailureLimit)
	limits.FailureWindow = durationOr(c.FailureWindow, limits.FailureWindow)
	limits.BlockDuration = durationOr(c.BlockDuration, limits.BlockDuration)
	return limits
}

// authOptions converts the limits into auth middleware options.
func (c CredentialRateLimits) authOptions() ([]auth.MiddlewareOption, error) {
	form, err := c.formLimits()
	if err != nil {
		return nil, err
	}
	header, err := c.headerLimits()
	if err != nil {
		return nil, err
	}
	return []auth.MiddlewareOption{auth.WithCredentialLimits(form), auth.WithHeaderLimits(header)}, nil
}

func durationOr(v, def time.Duration) time.Duration {
	if v == 0 {
		return def
	}
	return v
}

func intOr(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}
