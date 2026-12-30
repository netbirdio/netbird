package proxy

import (
	"fmt"
	"net/http"
	"net/netip"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/proxy/internal/auth"
	"github.com/netbirdio/netbird/proxy/internal/proxy"
	"github.com/netbirdio/netbird/proxy/internal/ratelimit"
	nbtcp "github.com/netbirdio/netbird/proxy/internal/tcp"
	"github.com/netbirdio/netbird/proxy/internal/types"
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

// SourceRateLimits bounds what one client source may do across every service
// on the instance: new connections, concurrent connections, requests, and
// probing misses such as unknown hosts and refused access checks. Start from
// DefaultSourceRateLimits; the zero value is off.
type SourceRateLimits = ratelimit.Config

// DefaultSourceRateLimits returns the instance limits with the limiter off.
func DefaultSourceRateLimits() SourceRateLimits {
	return ratelimit.DefaultConfig()
}

// initRateLimiter builds the instance limiter. Trusted proxies are exempt
// because they front many clients, whose own addresses the request layer sees
// through the forwarding headers.
func (s *Server) initRateLimiter() error {
	if !s.SourceRateLimits.Enabled() {
		return s.SourceRateLimits.Validate()
	}
	limiter, err := ratelimit.New(s.SourceRateLimits,
		ratelimit.WithExempt(s.TrustedProxies.Contains),
		ratelimit.WithDenyHook(s.recordRateLimitDecision),
		ratelimit.WithBlockHook(s.recordRateLimitBlock),
	)
	if err != nil {
		return fmt.Errorf("source rate limits: %w", err)
	}
	s.limiter = limiter
	s.Logger.Infof("source rate limiting enabled in %s mode", limiter.Mode())
	return nil
}

func (s *Server) recordRateLimitDecision(e ratelimit.Event) {
	if s.meter != nil {
		s.meter.RecordRateLimitDecision(string(e.Layer), string(e.Reason), e.Observed)
	}
}

func (s *Server) recordRateLimitBlock(e ratelimit.BlockEvent) {
	if s.meter != nil {
		s.meter.RecordRateLimitBlock(string(e.Cause), e.Observed)
	}
	s.Logger.WithFields(log.Fields{
		"source":   e.Source.String(),
		"cause":    string(e.Cause),
		"until":    e.Until.Format(time.RFC3339),
		"observed": e.Observed,
	}).Debug("source rate limit block started")
}

// applyConnLimiter gates a public router's connections through the limiter.
func (s *Server) applyConnLimiter(router *nbtcp.Router) {
	if s.limiter != nil {
		router.SetConnLimiter(s.limiter)
	}
}

// rateLimitMiddleware applies the request layer just inside the access log, so
// the client address is already resolved and refusals are still logged.
func (s *Server) rateLimitMiddleware(next http.Handler) http.Handler {
	return s.limiter.Middleware(next, ratelimit.HTTPOptions{
		ClientIP:   s.requestClientIP,
		Exempt:     isOverlayRequest,
		OnDecision: annotateRateLimit,
	})
}

// requestClientIP returns the address the access log resolved, or resolves it
// the same way for requests the access log skips, such as proxy assets.
func (s *Server) requestClientIP(r *http.Request) netip.Addr {
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		if ip := cd.GetClientIP(); ip.IsValid() {
			return ip.Unmap()
		}
	}
	return s.TrustedProxies.ResolveClientIP(r.RemoteAddr, r.Header.Get("X-Forwarded-For")).Unmap()
}

// isOverlayRequest reports traffic that arrived over the NetBird overlay. Its
// source is a peer address inside the account's network, not an internet
// client, and peer access is already governed by policy.
func isOverlayRequest(r *http.Request) bool {
	return types.IsOverlayOrigin(r.Context())
}

func annotateRateLimit(r *http.Request, d ratelimit.Decision) {
	cd := proxy.CapturedDataFromContext(r.Context())
	if cd == nil {
		return
	}
	cd.SetMetadata("rate_limit", string(d.Reason))
	if d.Observed {
		cd.SetMetadata("rate_limit_mode", "observe")
		return
	}
	cd.SetOrigin(proxy.OriginAuth)
}
