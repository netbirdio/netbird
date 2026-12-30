package auth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"

	"github.com/netbirdio/netbird/proxy/auth"
	"github.com/netbirdio/netbird/proxy/internal/appsec"
	"github.com/netbirdio/netbird/proxy/internal/proxy"
	"github.com/netbirdio/netbird/proxy/internal/ratelimit"
	"github.com/netbirdio/netbird/proxy/internal/restrict"
	"github.com/netbirdio/netbird/proxy/internal/types"
	"github.com/netbirdio/netbird/proxy/web"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// sessionCookieNames is the cookie set AppSec redacts before mirroring: the
// proxy's session cookie is a bearer credential for the service, and the
// reverse proxy already strips it before forwarding upstream.
var sessionCookieNames = []string{auth.SessionCookieName}

// errValidationUnavailable indicates that session validation failed due to
// an infrastructure error (e.g. gRPC unavailable), not an invalid token.
var errValidationUnavailable = errors.New("session validation unavailable")

type authenticator interface {
	Authenticate(ctx context.Context, in *proto.AuthenticateRequest, opts ...grpc.CallOption) (*proto.AuthenticateResponse, error)
}

// SessionValidator validates session tokens and checks user access permissions.
type SessionValidator interface {
	ValidateSession(ctx context.Context, in *proto.ValidateSessionRequest, opts ...grpc.CallOption) (*proto.ValidateSessionResponse, error)
	ValidateTunnelPeer(ctx context.Context, in *proto.ValidateTunnelPeerRequest, opts ...grpc.CallOption) (*proto.ValidateTunnelPeerResponse, error)
}

// Scheme defines an authentication mechanism for a domain.
type Scheme interface {
	Type() auth.Method
	// Authenticate checks the request and determines whether it represents
	// an authenticated user. An empty token indicates an unauthenticated
	// request; optionally, promptData may be returned for the login UI.
	// An error indicates an infrastructure failure (e.g. gRPC unavailable).
	Authenticate(*http.Request) (token, promptData string, err error)
}

// DomainConfig holds the authentication and restriction settings for a protected domain.
type DomainConfig struct {
	Schemes           []Scheme
	SessionPublicKey  ed25519.PublicKey
	SessionExpiration time.Duration
	AccountID         types.AccountID
	ServiceID         types.ServiceID
	IPRestrictions    *restrict.Filter
	// Private routes the domain through ValidateTunnelPeer; a refusal is
	// 404, 403 or 401 as privateDenyStatus decides.
	Private bool
	// AppSecMode enables CrowdSec AppSec request inspection for this domain.
	AppSecMode restrict.AppSecMode
	// redact* name the credentials this domain's schemes accept, resolved once
	// at registration. AppSec replaces their values before mirroring a request,
	// matching what the reverse proxy strips before forwarding upstream.
	redactBodyFields  []string
	redactHeaders     []string
	redactQueryParams []string
	// AllowedGroups holds the group ids that may reach the service through an
	// OIDC identity. When non-empty, a session cookie is honoured only if its
	// groups claim intersects this set. Empty means group membership does not
	// restrict access.
	AllowedGroups map[string]struct{}
	// TargetResolver pins the target and access action used by this auth snapshot.
	TargetResolver *proxy.TargetResolver
}

// DomainOption configures a domain authentication snapshot.
type DomainOption func(*DomainConfig) error

// WithTargetResolver attaches an immutable target-routing snapshot to a domain.
func WithTargetResolver(resolver *proxy.TargetResolver) DomainOption {
	return func(config *DomainConfig) error {
		if resolver == nil {
			return errors.New("target resolver is nil")
		}
		config.TargetResolver = resolver
		return nil
	}
}

// WithAppSecMode enables CrowdSec AppSec request inspection for a domain.
func WithAppSecMode(mode restrict.AppSecMode) DomainOption {
	return func(config *DomainConfig) error {
		config.AppSecMode = mode
		return nil
	}
}

type validationResult struct {
	UserID       string
	UserEmail    string
	Valid        bool
	DeniedReason string
	Groups       []string
	// GroupNames carries the human-readable display names for Groups,
	// ordered identically (positional pairing). May be shorter than
	// Groups for tokens minted before names were embedded; the consumer
	// falls back to ids for missing positions.
	GroupNames []string
	// MintedToken is the session token issued when a one-time code is redeemed.
	MintedToken string
}

// Middleware applies per-domain authentication and IP restriction checks.
type Middleware struct {
	domainsMux       sync.RWMutex
	domains          map[string]DomainConfig
	logger           *log.Logger
	sessionValidator SessionValidator
	geo              restrict.GeoResolver
	tunnelCache      *tunnelValidationCache
	credentials      *credentialLimiter
	// appsec is the shared CrowdSec AppSec client, nil when the proxy has no
	// AppSec endpoint configured. Set once during startup, before serving.
	appsec  *appsec.Client
	headers *credentialLimiter
}

// MiddlewareOption customizes a Middleware built by NewMiddleware.
type MiddlewareOption func(*middlewareOptions)

type middlewareOptions struct {
	credentialLimits CredentialLimits
	headerLimits     CredentialLimits
}

// WithCredentialLimits replaces the limits applied to PIN and password checks.
func WithCredentialLimits(limits CredentialLimits) MiddlewareOption {
	return func(o *middlewareOptions) { o.credentialLimits = limits }
}

// WithHeaderLimits replaces the limits applied to header credential checks.
func WithHeaderLimits(limits CredentialLimits) MiddlewareOption {
	return func(o *middlewareOptions) { o.headerLimits = limits }
}

// NewMiddleware creates a new authentication middleware. The sessionValidator is
// optional; if nil, OIDC session tokens are validated locally without group access checks.
func NewMiddleware(logger *log.Logger, sessionValidator SessionValidator, geo restrict.GeoResolver, opts ...MiddlewareOption) *Middleware {
	if logger == nil {
		logger = log.StandardLogger()
	}
	options := middlewareOptions{
		credentialLimits: DefaultCredentialLimits(),
		headerLimits:     DefaultHeaderLimits(),
	}
	for _, opt := range opts {
		opt(&options)
	}
	return &Middleware{
		domains:          make(map[string]DomainConfig),
		logger:           logger,
		sessionValidator: sessionValidator,
		geo:              geo,
		tunnelCache:      newTunnelValidationCache(),
		credentials:      newCredentialLimiter(options.credentialLimits),
		headers:          newCredentialLimiter(options.headerLimits),
	}
}

// SetAppSec installs the shared CrowdSec AppSec client. Must be called during
// startup, before the middleware serves any request.
func (mw *Middleware) SetAppSec(client *appsec.Client) {
	mw.appsec = client
}

// Protect wraps next with per-domain authentication and IP restriction checks.
// Requests whose Host is not registered pass through unchanged.
func (mw *Middleware) Protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}

		config, exists := mw.getDomainConfig(host)
		mw.logger.Debugf("checking authentication for host: %s, exists: %t", host, exists)
		if !exists {
			next.ServeHTTP(w, r)
			return
		}

		// enforce account id for requests routed through the embedded client
		capturedData := proxy.CapturedDataFromContext(r.Context())
		if capturedData != nil && capturedData.GetAccountID() != "" && capturedData.GetAccountID() != config.AccountID {
			if config.Private {
				// Another account's peer: outside this service's network.
				denyPrivate(w, r, http.StatusNotFound)
				return
			}
			mw.denyForbidden(w, r, config)
			return
		}
		// Set account and service IDs in captured data for access logging.
		setCapturedIDs(r, config)

		if !mw.checkIPRestrictions(w, r, config) {
			return
		}

		// Deferred, not released here: the inspected body stays alive as r.Body
		// until the backend has read it, which happens inside next.ServeHTTP.
		// Inspection runs before target resolution so a target that skips
		// authentication is still inspected.
		appSecAllowed, releaseAppSec := mw.checkAppSec(w, r, config)
		defer releaseAppSec()
		if !appSecAllowed {
			return
		}

		resolvedRequest, handled := mw.handleTargetAccess(w, r, config, next)
		if handled {
			return
		}
		r = resolvedRequest

		// Private services bypass operator schemes and gate on tunnel peer.
		if config.Private {
			forwarded, status := mw.tryTunnelPeer(w, r, host, config, next)
			if !forwarded {
				denyPrivate(w, r, status)
			}
			return
		}

		// Domains with no authentication schemes pass through after IP checks.
		if len(config.Schemes) == 0 {
			next.ServeHTTP(w, r)
			return
		}

		if mw.handleOAuthCallbackError(w, r) {
			return
		}

		if mw.forwardWithSessionCookie(w, r, host, config, next) {
			return
		}

		if mw.forwardWithHeaderAuth(w, r, config, next) {
			return
		}

		if mw.forwardWithTunnelPeer(w, r, host, config, next) {
			return
		}

		if mw.blockOIDCOnPlainHTTP(w, r, config) {
			return
		}

		mw.authenticateWithSchemes(w, r, host, config)
	})
}

func (mw *Middleware) handleTargetAccess(w http.ResponseWriter, r *http.Request, config DomainConfig, next http.Handler) (*http.Request, bool) {
	if config.TargetResolver == nil {
		return r, false
	}
	resolvedRequest, action, err := config.TargetResolver.ResolveRequest(r)
	if err != nil {
		mw.rejectUnsafePath(w, r, err)
		return r, true
	}
	r = resolvedRequest
	switch action {
	case proxy.AccessActionInherit:
		return r, false
	case proxy.AccessActionBypass:
		if config.Private {
			mw.logger.Error("private domain reached a bypass target; denying")
			denyPrivate(w, r, mw.privatePreAuthStatus(r))
			return r, true
		}
		markAccessAction(r, action)
		next.ServeHTTP(w, r)
	case proxy.AccessActionBlock:
		markAccessAction(r, action)
		w.Header().Set("Cache-Control", "no-store")
		mw.denyForbidden(w, r, config)
	default:
		mw.logger.Errorf("resolved unknown access action %q; denying", action)
		markAccessAction(r, action)
		w.Header().Set("Cache-Control", "no-store")
		mw.denyForbidden(w, r, config)
	}
	return r, true
}

func (mw *Middleware) rejectUnsafePath(w http.ResponseWriter, r *http.Request, err error) {
	mw.logger.WithFields(log.Fields{
		"host": r.Host,
		"path": r.URL.EscapedPath(),
	}).Debugf("rejecting request path: %v", err)
	ratelimit.MarkMiss(r.Context(), ratelimit.MissInvalidPath)
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetOrigin(proxy.OriginAuth)
		cd.SetMetadata("access_action", "invalid_path")
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "Bad Request", http.StatusBadRequest)
}

func markAccessAction(r *http.Request, action proxy.AccessAction) {
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetMetadata("access_action", string(action))
		switch action {
		case proxy.AccessActionBypass:
			cd.SetAuthMethod("path_bypass")
		case proxy.AccessActionBlock:
			cd.SetAuthMethod("path_block")
			cd.SetOrigin(proxy.OriginAuth)
		}
	}
}

// requestIsPlainHTTP reports whether the request arrived without TLS.
// Used to gate cookie-on-plain warnings and the OIDC plain-HTTP block.
func requestIsPlainHTTP(r *http.Request) bool {
	return r.TLS == nil
}

// hasOIDCScheme reports whether any of the configured schemes requires
// TLS to round-trip safely with an external IdP.
func hasOIDCScheme(schemes []Scheme) bool {
	for _, s := range schemes {
		if s.Type() == auth.MethodOIDC {
			return true
		}
	}
	return false
}

// blockOIDCOnPlainHTTP fails fast when an OIDC-configured domain is hit
// over plain HTTP. Most IdPs reject http:// redirect URIs, so surfacing
// the misconfiguration here yields a clearer error than the IdP's
// "invalid redirect_uri" round-trip.
func (mw *Middleware) blockOIDCOnPlainHTTP(w http.ResponseWriter, r *http.Request, config DomainConfig) bool {
	if !requestIsPlainHTTP(r) {
		return false
	}
	if !hasOIDCScheme(config.Schemes) {
		return false
	}
	mw.logger.WithFields(log.Fields{
		"host":   r.Host,
		"remote": r.RemoteAddr,
	}).Warn("OIDC scheme reached on plain HTTP path; rejecting with 400 — use port 443")
	http.Error(w, "OIDC requires TLS — use port 443", http.StatusBadRequest)
	return true
}

func (mw *Middleware) getDomainConfig(host string) (DomainConfig, bool) {
	mw.domainsMux.RLock()
	defer mw.domainsMux.RUnlock()
	config, exists := mw.domains[host]
	return config, exists
}

func setCapturedIDs(r *http.Request, config DomainConfig) {
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetAccountID(config.AccountID)
		cd.SetServiceID(config.ServiceID)
	}
}

// checkIPRestrictions validates the client IP against the domain's IP restrictions.
// Uses the resolved client IP from CapturedData (which accounts for trusted proxies)
// rather than r.RemoteAddr directly.
func (mw *Middleware) checkIPRestrictions(w http.ResponseWriter, r *http.Request, config DomainConfig) bool {
	if config.IPRestrictions == nil {
		return true
	}

	clientIP := mw.resolveClientIP(r)
	if !clientIP.IsValid() {
		mw.logger.Debugf("IP restriction: cannot resolve client address for %q, denying", r.RemoteAddr)
		mw.denyForbidden(w, r, config)
		return false
	}

	var verdict restrict.Verdict
	if types.IsOverlayOrigin(r.Context()) {
		// Geo/CrowdSec checks don't apply over the WireGuard overlay:
		// the source address is always inside the NetBird CGNAT range,
		// which is never in a GeoIP database or a CrowdSec decision
		// list. Enforcing them here would either no-op (best case) or
		// fail-closed when the geo database is missing.
		verdict = config.IPRestrictions.CheckCIDR(clientIP)
	} else {
		verdict = config.IPRestrictions.Check(clientIP, mw.geo)
	}
	if verdict == restrict.Allow {
		return true
	}

	if verdict.IsCrowdSec() {
		if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
			cd.SetMetadata("crowdsec_verdict", verdict.String())
			if config.IPRestrictions.IsObserveOnly(verdict) {
				cd.SetMetadata("crowdsec_mode", "observe")
			}
		}
	}

	if config.IPRestrictions.IsObserveOnly(verdict) {
		mw.logger.Debugf("CrowdSec observe: would block %s for %s (%s)", clientIP, r.Host, verdict)
		return true
	}

	reason := verdict.String()
	mw.blockIPRestriction(r, reason)
	mw.denyForbidden(w, r, config)
	return false
}

// checkAppSec mirrors the request to the CrowdSec AppSec engine when the domain
// enables inspection. Returns false when the request was blocked and a response
// has been written.
//
// The returned release frees the body-buffering budget the inspection reserved
// and is never nil. It must run only after the request has been served, since
// the buffered body stays alive as r.Body for the backend to read.
//
// Every non-allow remediation blocks with 403, captcha included: the proxy has
// no challenge flow to serve. The distinct verdict is still recorded so the
// access log shows which remediation the engine actually chose.
//
// Unlike the geo and IP-reputation checks, this runs for overlay traffic too:
// AppSec inspects request content, which is just as meaningful when the caller
// reached the proxy through the WireGuard tunnel.
func (mw *Middleware) checkAppSec(w http.ResponseWriter, r *http.Request, config DomainConfig) (bool, func()) {
	if !config.AppSecMode.Enabled() {
		return true, func() {}
	}

	verdict, release := mw.inspectAppSec(r, config)
	if verdict == restrict.Allow {
		return true, release
	}

	observe := config.AppSecMode == restrict.AppSecObserve
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetMetadata("appsec_verdict", verdict.String())
		if observe {
			cd.SetMetadata("appsec_mode", "observe")
		}
	}

	if observe {
		mw.logger.Debugf("AppSec observe: would block %s for %s (%s)", r.RemoteAddr, r.Host, verdict)
		return true, release
	}

	mw.markDenied(r, verdict.String())
	mw.logger.Debugf("AppSec: %s for %s %s", verdict, r.Host, r.RemoteAddr)
	if verdict == restrict.DenyAppSecUnavailable {
		mw.denyUninspected(w, r, config)
		return false, release
	}
	mw.denyForbidden(w, r, config)
	return false, release
}

// denyUninspected refuses a request that could not be inspected, like
// denyForbidden but without counting a miss: the failure is not the source's.
func (mw *Middleware) denyUninspected(w http.ResponseWriter, r *http.Request, config DomainConfig) {
	attributeAuthRejection(r)
	if config.Private {
		writePrivateDenial(w, r, mw.privatePreAuthStatus(r))
		return
	}
	http.Error(w, "Forbidden", http.StatusForbidden)
}

// inspectAppSec runs the AppSec call and returns its verdict. Failures come
// back as DenyAppSecUnavailable regardless of mode so observe mode still
// records that inspection did not happen; the caller decides what blocks. The
// returned release is never nil.
func (mw *Middleware) inspectAppSec(r *http.Request, config DomainConfig) (restrict.Verdict, func()) {
	// Mode requested but the proxy has no AppSec endpoint configured. Management
	// gates this on the cluster capability; a stale mapping can still arrive.
	if mw.appsec == nil {
		mw.logger.Debugf("AppSec mode %q requested for %s but no AppSec endpoint is configured", config.AppSecMode, r.Host)
		return restrict.DenyAppSecUnavailable, func() {}
	}

	clientIP := mw.resolveClientIP(r)
	if !clientIP.IsValid() {
		// The engine requires a client address, and a request whose source we
		// cannot establish is exactly the kind we must not wave through.
		mw.logger.Debugf("AppSec: cannot resolve client address for %q", r.RemoteAddr)
		return restrict.DenyAppSecUnavailable, func() {}
	}

	req := appsec.Request{
		HTTP:              r,
		ClientIP:          clientIP,
		RedactBodyFields:  config.redactBodyFields,
		RedactHeaders:     config.redactHeaders,
		RedactCookies:     sessionCookieNames,
		RedactQueryParams: config.redactQueryParams,
	}
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		req.TransactionID = cd.GetRequestID()
	}

	result, err := mw.appsec.Inspect(r.Context(), req)
	if err != nil {
		mw.logger.Debugf("AppSec inspection failed for %s: %v", r.Host, err)
	}
	// Record when the body went uninspected: headers and URI were still
	// checked, but an operator reading the log should not read a clean verdict
	// as "the payload was examined". Oversize is reachable by padding, so its
	// absence from the log would hide a deliberate opt-out.
	if result.BodyBypass != "" {
		if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
			cd.SetMetadata("appsec_body_bypass", result.BodyBypass)
		}
	}
	return result.Verdict, result.Release
}

// credentialFormFields lists the login form fields whose values are redacted
// from the mirrored body, so a password or PIN submitted to the proxy's own
// login form never reaches the Security Engine.
func credentialFormFields(schemes []Scheme) []string {
	var fields []string
	for _, s := range schemes {
		switch s.Type() {
		case auth.MethodPassword:
			fields = append(fields, passwordFormId)
		case auth.MethodPIN:
			fields = append(fields, pinFormId)
		}
	}
	return fields
}

// credentialHeaders lists the request headers whose values are redacted from
// the mirrored request. A header-auth scheme carries a session token the proxy
// validates and never forwards upstream, so the engine must not see it either.
func credentialHeaders(schemes []Scheme) []string {
	var names []string
	for _, s := range schemes {
		// Structural, not a concrete Header assertion: if the scheme is ever
		// registered as a pointer, a type assertion would quietly stop matching
		// and the header would start reaching the engine again.
		named, ok := s.(interface{ HeaderName() string })
		if !ok {
			continue
		}
		if name := named.HeaderName(); name != "" {
			names = append(names, name)
		}
	}
	return names
}

// denyForbidden writes a 403. A private domain refuses through denyPrivate
// instead, with the status privatePreAuthStatus picks.
func (mw *Middleware) denyForbidden(w http.ResponseWriter, r *http.Request, config DomainConfig) {
	if config.Private {
		denyPrivate(w, r, mw.privatePreAuthStatus(r))
		return
	}
	markAuthRejected(r)
	http.Error(w, "Forbidden", http.StatusForbidden)
}

// denyPrivate writes status and closes the connection, so a client refused
// before joining the overlay cannot keep retrying on the same warm socket.
// Go's HTTP/2 server turns the exact lowercase "close" token into a GOAWAY.
// A 404 renders the unknown-host error page, so the body does not reveal
// that the service exists.
func denyPrivate(w http.ResponseWriter, r *http.Request, status int) {
	markAuthRejected(r)
	writePrivateDenial(w, r, status)
}

// writePrivateDenial writes the response of denyPrivate.
func writePrivateDenial(w http.ResponseWriter, r *http.Request, status int) {
	h := w.Header()
	h.Set("Connection", "close")
	h.Set("Cache-Control", "no-store")
	if status != http.StatusNotFound {
		http.Error(w, http.StatusText(status), status)
		return
	}
	var requestID string
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		requestID = cd.GetRequestID()
	}
	web.ServeErrorPage(w, r, status, proxy.ServiceNotFoundTitle, proxy.ServiceNotFoundMessage, requestID,
		web.ErrorStatus{Proxy: true, Destination: false})
}

// privatePreAuthStatus is the status of a private-domain refusal made before
// ValidateTunnelPeer runs (IP restriction, blocked path): 403 for a peer in
// the account's roster, 404 for anyone outside the account's network.
func (mw *Middleware) privatePreAuthStatus(r *http.Request) int {
	lookup := TunnelLookupFromContext(r.Context())
	if lookup == nil {
		return http.StatusNotFound
	}
	clientIP := mw.resolveClientIP(r)
	if !isTunnelSourceIP(clientIP) {
		return http.StatusNotFound
	}
	if _, ok := lookup(clientIP); !ok {
		return http.StatusNotFound
	}
	return http.StatusForbidden
}

// privateDenyStatus maps a ValidateTunnelPeer denial to the refusal status:
// a peer outside the agent network's policies gets 401, a peer that reaches
// another private service 403, and any other peer 404, so a private service
// stays invisible to callers that cannot reach one.
func privateDenyStatus(r *http.Request, resp *proto.ValidateTunnelPeerResponse) int {
	if resp.GetDeniedReason() != "not_in_group" {
		return http.StatusNotFound
	}
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil && cd.GetAgentNetwork() {
		return http.StatusUnauthorized
	}
	if resp.GetHasPrivateAccess() {
		return http.StatusForbidden
	}
	return http.StatusNotFound
}

// markAuthRejected counts a rate-limit miss against the source and attributes
// the response with attributeAuthRejection.
func markAuthRejected(r *http.Request) {
	ratelimit.MarkMiss(r.Context(), ratelimit.MissForbidden)
	attributeAuthRejection(r)
}

// attributeAuthRejection attributes the response to the proxy's access checks, so
// the access log does not report the rejection as the backend's. The caller
// was refused before it was identified or its request parsed, so it is not
// agent-network traffic of any user: the entry goes to the service's regular
// reverse-proxy log instead of an agent-network row with no user or provider,
// and the account's agent-network log collection setting does not apply.
func attributeAuthRejection(r *http.Request) {
	cd := proxy.CapturedDataFromContext(r.Context())
	if cd == nil {
		return
	}
	cd.SetOrigin(proxy.OriginAuth)
	if cd.GetAgentNetwork() {
		cd.SetAgentNetwork(false)
		cd.SetSuppressAccessLog(false)
	}
}

// resolveClientIP extracts the real client IP from CapturedData, falling back to r.RemoteAddr.
func (mw *Middleware) resolveClientIP(r *http.Request) netip.Addr {
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		if ip := cd.GetClientIP(); ip.IsValid() {
			return ip
		}
	}

	clientIPStr, _, _ := net.SplitHostPort(r.RemoteAddr)
	if clientIPStr == "" {
		clientIPStr = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(clientIPStr)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}

// markDenied records the deny reason on the captured data so the access log
// attributes the response to the proxy rather than the backend.
func (mw *Middleware) markDenied(r *http.Request, reason string) {
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetOrigin(proxy.OriginAuth)
		cd.SetAuthMethod(reason)
	}
}

// blockIPRestriction sets captured data fields for an IP-restriction block event.
func (mw *Middleware) blockIPRestriction(r *http.Request, reason string) {
	mw.markDenied(r, reason)
	mw.logger.Debugf("IP restriction: %s for %s", reason, r.RemoteAddr)
}

// handleOAuthCallbackError checks for error query parameters from an OAuth
// callback and renders the access denied page if present.
func (mw *Middleware) handleOAuthCallbackError(w http.ResponseWriter, r *http.Request) bool {
	errCode := r.URL.Query().Get("error")
	if errCode == "" {
		return false
	}

	var requestID string
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetOrigin(proxy.OriginAuth)
		cd.SetAuthMethod(auth.MethodOIDC.String())
		requestID = cd.GetRequestID()
	}
	errDesc := r.URL.Query().Get("error_description")
	if errDesc == "" {
		errDesc = "An error occurred during authentication"
	} else {
		errDesc = html.EscapeString(errDesc)
	}
	web.ServeAccessDeniedPage(w, r, http.StatusForbidden, "Access Denied", errDesc, requestID)
	return true
}

// forwardWithSessionCookie checks for a valid session cookie and, if found,
// sets the user identity on the request context and forwards to the next handler.
// A signature-valid cookie is not on its own a grant: an OIDC session must also
// carry a group the service allows, so a token cannot be replayed past the
// group check that gated the login it came from.
func (mw *Middleware) forwardWithSessionCookie(w http.ResponseWriter, r *http.Request, host string, config DomainConfig, next http.Handler) bool {
	cookie, err := r.Cookie(auth.SessionCookieName)
	if err != nil {
		return false
	}
	userID, email, method, groups, groupNames, err := auth.ValidateSessionJWT(cookie.Value, host, config.SessionPublicKey)
	if err != nil {
		return false
	}

	// Header auth is checked per request against the mapping's hashes and mints
	// no session, so a header-method token can only predate that. Honouring it
	// would keep a rotated credential working until the token expired.
	if method == auth.MethodHeader.String() {
		mw.logger.WithField("host", host).
			Debug("ignoring header-auth session cookie; the header is required on every request")
		return false
	}

	if !sessionGroupsAllowed(config.AllowedGroups, auth.Method(method), groups) {
		mw.logger.WithFields(log.Fields{
			"host":    host,
			"user_id": userID,
		}).Debug("session cookie rejected: groups claim does not intersect the service's allowed groups")
		return false
	}

	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetUserID(userID)
		cd.SetUserEmail(email)
		cd.SetUserGroups(groups)
		cd.SetUserGroupNames(groupNames)
		cd.SetAuthMethod(method)
	}
	next.ServeHTTP(w, r)
	return true
}

// forwardWithTunnelPeer is the OIDC fast-path for requests originating on the
// netbird mesh. When the source IP belongs to a private/CGNAT range the proxy
// asks management to resolve it to a peer/user and to gate by the service's
// distribution_groups. On success the proxy installs the freshly minted JWT
// as a session cookie, sets UserID + Method=oidc on the captured data, and
// forwards directly — operators see the same access-log shape as if the user
// had completed an OIDC redirect. Any failure (private-range mismatch,
// management unreachable, peer unknown, user not in group) returns false so
// the caller falls back to the existing OIDC scheme dispatch.
//
// The fast-path is gated on TunnelLookupFromContext(r.Context()) being
// present — that context value is attached only by the per-account
// inbound (overlay) listener. The host listener never sets it, so a
// public client whose source IP happens to fall inside an RFC1918 / ULA
// / CGNAT range can't impersonate a mesh peer by colliding with a
// tunnel-IP. Once we know the request arrived over WireGuard the
// per-account peerstore lookup is consulted: a miss denies fast (no
// management round-trip), a hit gates the cached ValidateTunnelPeer RPC
// that mints the session JWT.
func (mw *Middleware) forwardWithTunnelPeer(w http.ResponseWriter, r *http.Request, host string, config DomainConfig, next http.Handler) bool {
	forwarded, _ := mw.tryTunnelPeer(w, r, host, config, next)
	return forwarded
}

// tryTunnelPeer is forwardWithTunnelPeer that also returns, when it does not
// forward, the status a private domain refuses the request with.
func (mw *Middleware) tryTunnelPeer(w http.ResponseWriter, r *http.Request, host string, config DomainConfig, next http.Handler) (bool, int) {
	if mw.sessionValidator == nil {
		return false, http.StatusNotFound
	}
	clientIP := mw.resolveClientIP(r)
	if !clientIP.IsValid() {
		return false, http.StatusNotFound
	}

	// Anti-spoof: only honour the tunnel-peer fast-path on requests that
	// were stamped by an overlay listener. Without that marker an
	// attacker could send a request from a colliding RFC1918 / CGNAT
	// source on the public listener and bypass operator auth.
	lookup := TunnelLookupFromContext(r.Context())
	if lookup == nil {
		return false, http.StatusNotFound
	}
	if !isTunnelSourceIP(clientIP) {
		return false, http.StatusNotFound
	}
	if _, ok := lookup(clientIP); !ok {
		mw.logger.WithFields(log.Fields{
			"host":   host,
			"remote": clientIP,
		}).Debug("local peerstore: tunnel IP not in account roster; denying without RPC")
		return false, http.StatusNotFound
	}

	resp, _, err := mw.tunnelCache.fetch(r.Context(), tunnelCacheKey{
		accountID: config.AccountID,
		tunnelIP:  clientIP,
		domain:    host,
	}, mw.validateTunnelPeer)
	if err != nil {
		mw.logger.WithError(err).Debug("ValidateTunnelPeer failed; falling back to OIDC")
		return false, http.StatusServiceUnavailable
	}
	if !resp.GetValid() || resp.GetSessionToken() == "" {
		return false, privateDenyStatus(r, resp)
	}

	setSessionCookie(w, resp.GetSessionToken(), config.SessionExpiration)
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetOrigin(proxy.OriginAuth)
		cd.SetUserID(resp.GetUserId())
		cd.SetUserEmail(resp.GetUserEmail())
		cd.SetUserGroups(resp.GetPeerGroupIds())
		cd.SetUserGroupNames(resp.GetPeerGroupNames())
		cd.SetAuthMethod(auth.MethodOIDC.String())
	}
	next.ServeHTTP(w, r)
	return true, 0
}

// validateTunnelPeer adapts the SessionValidator interface to the cache's
// validateTunnelPeerFn signature.
func (mw *Middleware) validateTunnelPeer(ctx context.Context, req *proto.ValidateTunnelPeerRequest) (*proto.ValidateTunnelPeerResponse, error) {
	return mw.sessionValidator.ValidateTunnelPeer(ctx, req)
}

// cgnatPrefix covers RFC 6598 100.64.0.0/10, the CGNAT block NetBird
// allocates tunnel addresses from by default. IsPrivate() doesn't include
// it, so we check it explicitly.
var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// isTunnelSourceIP reports whether ip falls within an address range typical
// of NetBird tunnels: RFC1918 private space, IPv6 ULA, or CGNAT 100.64/10
// (NetBird's default range). Loopback and link-local are excluded — the
// fast-path is meant for peer-to-peer mesh traffic, not localhost.
func isTunnelSourceIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	if ip.IsPrivate() {
		return true
	}
	return cgnatPrefix.Contains(ip)
}

// forwardWithHeaderAuth authenticates a request carrying one of the service's
// configured credential headers. A value that already verified is accepted
// without touching the limiter, so a client with a working credential is never
// throttled; unseen values pass through the header limiter before the
// argon2id work, which bounds both guessing and the CPU and memory it costs.
func (mw *Middleware) forwardWithHeaderAuth(w http.ResponseWriter, r *http.Request, config DomainConfig, next http.Handler) bool {
	presented := presentedHeaders(r, config)
	if len(presented) == 0 {
		return false
	}
	for {
		wait, verified := claimHeaders(presented)
		if verified {
			mw.forwardHeaderAuthenticated(w, r, next)
			return true
		}
		if wait == nil {
			break
		}
		select {
		case <-wait:
		case <-r.Context().Done():
			setHeaderCapturedData(r.Context(), "", "", nil, nil)
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return true
		}
	}

	status, retry, bySource := mw.verifyClaimedHeaders(r, config, presented)
	switch {
	case retry > 0:
		setHeaderCapturedData(r.Context(), "", "", nil, nil)
		if bySource {
			ratelimit.MarkMiss(r.Context(), ratelimit.MissAuthThrottled)
		}
		writeTooManyAttempts(w, retry)
	case status == http.StatusOK:
		mw.forwardHeaderAuthenticated(w, r, next)
	case status == http.StatusUnauthorized:
		ratelimit.MarkMiss(r.Context(), ratelimit.MissAuthFailed)
		mw.rejectHeaderAuth(w, r, presented, status)
	default:
		mw.rejectHeaderAuth(w, r, presented, status)
	}
	return true
}

type presentedHeader struct {
	scheme Header
	value  string
	digest [32]byte
}

func presentedHeaders(r *http.Request, config DomainConfig) []presentedHeader {
	var presented []presentedHeader
	for _, scheme := range config.Schemes {
		hdr, ok := scheme.(Header)
		if !ok {
			continue
		}
		value := hdr.value(r)
		if value == "" || hasHeaderScheme(presented, hdr) {
			continue
		}
		presented = append(presented, presentedHeader{scheme: hdr, value: value, digest: headerDigest(value)})
	}
	return presented
}

// hasHeaderScheme reports whether hdr's cache is already among presented, so
// a scheme listed twice is claimed once instead of waiting on its own claim.
func hasHeaderScheme(presented []presentedHeader, hdr Header) bool {
	for _, p := range presented {
		if p.scheme.verified == hdr.verified {
			return true
		}
	}
	return false
}

// claimHeaders claims every presented value for verification, or reports that
// one is already verified. When another request is verifying one of them, it
// drops its own claims and returns that request's channel, so claims never
// wait on each other. A cached value later in the list still wins over a wait.
func claimHeaders(presented []presentedHeader) (wait <-chan struct{}, verified bool) {
	for i, p := range presented {
		wait, claimed, verified := p.scheme.verified.claim(p.digest)
		if claimed {
			continue
		}
		settleHeaders(presented[:i])
		if verified || anyHeaderVerified(presented[i+1:]) {
			return nil, true
		}
		return wait, false
	}
	return nil, false
}

func anyHeaderVerified(presented []presentedHeader) bool {
	for _, p := range presented {
		if p.scheme.verified.has(p.digest) {
			return true
		}
	}
	return false
}

func settleHeaders(presented []presentedHeader) {
	for _, p := range presented {
		p.scheme.verified.settle(p.digest)
	}
}

// verifyClaimedHeaders runs the limited verification for claimed values and
// settles the claims before the request is forwarded, so waiters are not held
// for the upstream round trip. A refusal also reports whether the source
// itself caused it.
func (mw *Middleware) verifyClaimedHeaders(r *http.Request, config DomainConfig, presented []presentedHeader) (int, time.Duration, bool) {
	defer settleHeaders(presented)
	key, ok := mw.credentialKey(r, config)
	if !ok {
		return http.StatusBadRequest, 0, false
	}
	// Every presented value is uncached here and may be tested, so each one
	// spends a check and counts as a failure if the request is rejected.
	source, retry, bySource := mw.headers.beginChecks(key, len(presented))
	if retry > 0 {
		return 0, retry, bySource
	}
	matched := mw.verifyPresentedHeaders(r, presented)
	outcome := credentialRejected
	if matched {
		outcome = credentialAccepted
	}
	mw.headers.finishChecks(source, outcome, len(presented))
	if matched {
		return http.StatusOK, 0, false
	}
	return http.StatusUnauthorized, 0, false
}

// verifyPresentedHeaders reports whether any presented value matches its
// scheme's hashes, logging hashes that can never match.
func (mw *Middleware) verifyPresentedHeaders(r *http.Request, presented []presentedHeader) bool {
	for _, p := range presented {
		matched, unusable := p.scheme.verify(p.value)
		if matched {
			return true
		}
		if unusable != nil {
			mw.logger.WithFields(log.Fields{
				"host":   r.Host,
				"header": p.scheme.headerName,
			}).WithError(unusable).Error("header auth: a configured hash cannot be decoded, so this header can never authenticate; re-save the service")
		}
	}
	return false
}

func (mw *Middleware) forwardHeaderAuthenticated(w http.ResponseWriter, r *http.Request, next http.Handler) {
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetUserID(auth.HeaderUserID)
		cd.SetAuthMethod(auth.MethodHeader.String())
	}
	next.ServeHTTP(w, r)
}

func (mw *Middleware) rejectHeaderAuth(w http.ResponseWriter, r *http.Request, presented []presentedHeader, status int) {
	names := make([]string, 0, len(presented))
	for _, p := range presented {
		names = append(names, p.scheme.headerName)
	}
	mw.logger.WithFields(log.Fields{
		"host":    r.Host,
		"headers": names,
	}).Debug("header auth rejected: no presented header matched a configured hash")
	setHeaderCapturedData(r.Context(), "", "", nil, nil)
	http.Error(w, http.StatusText(status), status)
}

func setHeaderCapturedData(ctx context.Context, userID, userEmail string, groups, groupNames []string) {
	cd := proxy.CapturedDataFromContext(ctx)
	if cd == nil {
		return
	}
	cd.SetOrigin(proxy.OriginAuth)
	cd.SetAuthMethod(auth.MethodHeader.String())
	cd.SetUserID(userID)
	cd.SetUserEmail(userEmail)
	cd.SetUserGroups(groups)
	cd.SetUserGroupNames(groupNames)
}

// authenticateWithSchemes tries each configured auth scheme in order.
// On success it sets a session cookie and redirects; on failure it renders the login page.
func (mw *Middleware) authenticateWithSchemes(w http.ResponseWriter, r *http.Request, host string, config DomainConfig) {
	methods := make(map[string]string)
	var attemptedMethod string

	for _, scheme := range config.Schemes {
		token, promptData, err := mw.authenticateScheme(r, config, scheme)
		if err != nil {
			mw.writeAuthenticationError(w, r, scheme.Type(), err)
			return
		}

		// Track if credentials were submitted but auth failed
		if token == "" && wasCredentialSubmitted(r, scheme.Type()) {
			attemptedMethod = scheme.Type().String()
		}

		if token != "" {
			mw.handleAuthenticatedToken(w, r, host, token, config, scheme)
			return
		}
		methods[scheme.Type().String()] = promptData
	}

	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetOrigin(proxy.OriginAuth)
		if attemptedMethod != "" {
			cd.SetAuthMethod(attemptedMethod)
		}
	}
	if attemptedMethod != "" {
		ratelimit.MarkMiss(r.Context(), ratelimit.MissAuthFailed)
	}

	if oidcURL, ok := methods[auth.MethodOIDC.String()]; ok && len(methods) == 1 && oidcURL != "" {
		http.Redirect(w, r, oidcURL, http.StatusFound)
		return
	}

	web.ServeHTTP(w, r, map[string]any{"methods": methods}, http.StatusUnauthorized)
}

// handleAuthenticatedToken validates the token, handles denied access, and on
// success sets a session cookie and redirects to the original URL.
func (mw *Middleware) handleAuthenticatedToken(w http.ResponseWriter, r *http.Request, host, token string, config DomainConfig, scheme Scheme) {
	isCode := scheme.Type() == auth.MethodOIDC && r.URL.Query().Get(auth.SessionCodeQueryParam) != ""
	result, err := mw.validateSessionToken(r.Context(), host, token, isCode, config.SessionPublicKey, scheme.Type())
	if err != nil {
		if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
			cd.SetOrigin(proxy.OriginAuth)
			cd.SetAuthMethod(scheme.Type().String())
		}
		status := http.StatusBadRequest
		msg := "invalid session token"
		if errors.Is(err, errValidationUnavailable) {
			status = http.StatusBadGateway
			msg = "authentication service unavailable"
		}
		http.Error(w, msg, status)
		return
	}

	if !result.Valid {
		var requestID string
		if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
			cd.SetOrigin(proxy.OriginAuth)
			cd.SetUserID(result.UserID)
			cd.SetUserEmail(result.UserEmail)
			cd.SetUserGroups(result.Groups)
			cd.SetUserGroupNames(result.GroupNames)
			cd.SetAuthMethod(scheme.Type().String())
			requestID = cd.GetRequestID()
		}
		web.ServeAccessDeniedPage(w, r, http.StatusForbidden, "Access Denied", "You are not authorized to access this service", requestID)
		return
	}

	// When a code was redeemed, the cookie must hold the durable token the
	// server returned, not the single-use code.
	cookieValue := token
	if result.MintedToken != "" {
		cookieValue = result.MintedToken
	}
	setSessionCookie(w, cookieValue, config.SessionExpiration)

	// Redirect instead of forwarding the auth POST to the backend.
	// The browser will follow with a GET carrying the new session cookie.
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetOrigin(proxy.OriginAuth)
		cd.SetUserID(result.UserID)
		cd.SetUserEmail(result.UserEmail)
		cd.SetUserGroups(result.Groups)
		cd.SetUserGroupNames(result.GroupNames)
		cd.SetAuthMethod(scheme.Type().String())
	}
	redirectURL := stripSessionTokenParam(r.URL)
	http.Redirect(w, r, redirectURL, http.StatusSeeOther)
}

// setSessionCookie writes a session cookie with secure defaults.
func setSessionCookie(w http.ResponseWriter, token string, expiration time.Duration) {
	if expiration == 0 {
		expiration = auth.DefaultSessionExpiry
	}
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(expiration.Seconds()),
	})
}

// wasCredentialSubmitted checks if credentials were submitted for the given auth method.
func wasCredentialSubmitted(r *http.Request, method auth.Method) bool {
	switch method {
	case auth.MethodPIN:
		return credentialFormValue(r, pinFormId) != ""
	case auth.MethodPassword:
		return credentialFormValue(r, passwordFormId) != ""
	case auth.MethodOIDC:
		return r.URL.Query().Get(auth.SessionTokenQueryParam) != "" || r.URL.Query().Get(auth.SessionCodeQueryParam) != ""
	}
	return false
}

// NewDomainConfig validates and builds an immutable domain configuration.
func NewDomainConfig(domain string, schemes []Scheme, publicKeyB64 string, expiration time.Duration, accountID types.AccountID, serviceID types.ServiceID, ipRestrictions *restrict.Filter, private bool, allowedGroups []string, opts ...DomainOption) (DomainConfig, error) {
	config := DomainConfig{
		Schemes:           append([]Scheme(nil), schemes...),
		SessionExpiration: expiration,
		AccountID:         accountID,
		ServiceID:         serviceID,
		IPRestrictions:    ipRestrictions,
		Private:           private,
		AllowedGroups:     groupSet(allowedGroups),
	}
	if len(schemes) > 0 {
		pubKeyBytes, err := base64.StdEncoding.DecodeString(publicKeyB64)
		if err != nil {
			return DomainConfig{}, fmt.Errorf("decode session public key for domain %s: %w", domain, err)
		}
		if len(pubKeyBytes) != ed25519.PublicKeySize {
			return DomainConfig{}, fmt.Errorf("invalid session public key size for domain %s: got %d, want %d", domain, len(pubKeyBytes), ed25519.PublicKeySize)
		}
		config.SessionPublicKey = append(ed25519.PublicKey(nil), pubKeyBytes...)
	}

	credentialFields := credentialFormFields(schemes)
	config.redactBodyFields = credentialFields
	config.redactHeaders = credentialHeaders(schemes)
	// A credential can arrive in the query too: r.FormValue merges the URL
	// query into the form, so "?password=..." authenticates just as a form
	// post does and must not be mirrored in the clear either.
	config.redactQueryParams = append([]string{auth.SessionTokenQueryParam, auth.SessionCodeQueryParam}, credentialFields...)

	for _, option := range opts {
		if option == nil {
			return DomainConfig{}, fmt.Errorf("nil domain option for domain %s", domain)
		}
		if err := option(&config); err != nil {
			return DomainConfig{}, fmt.Errorf("configure domain %s: %w", domain, err)
		}
	}
	if config.Private && config.TargetResolver != nil && config.TargetResolver.HasBypass() {
		return DomainConfig{}, fmt.Errorf("authentication bypass is not allowed for private domain %s", domain)
	}
	return config, nil
}

// AddDomainConfig atomically publishes a validated domain configuration.
func (mw *Middleware) AddDomainConfig(domain string, config DomainConfig) {
	config.Schemes = append([]Scheme(nil), config.Schemes...)
	config.SessionPublicKey = append(ed25519.PublicKey(nil), config.SessionPublicKey...)
	config.AllowedGroups = cloneGroupSet(config.AllowedGroups)
	mw.domainsMux.Lock()
	defer mw.domainsMux.Unlock()
	mw.domains[domain] = config
}

// DomainSettings is the per-domain configuration AddDomain applies.
type DomainSettings struct {
	Schemes []Scheme
	// SessionPublicKey is the base64-encoded ed25519 key used to verify session
	// cookies. Required when Schemes is non-empty.
	SessionPublicKey  string
	SessionExpiration time.Duration
	AccountID         types.AccountID
	ServiceID         types.ServiceID
	IPRestrictions    *restrict.Filter
	// Private forces ValidateTunnelPeer enforcement (403 on failure) regardless
	// of the schemes list.
	Private    bool
	AppSecMode restrict.AppSecMode
	// AllowedGroups restricts OIDC sessions to the given group ids; empty means
	// unrestricted.
	AllowedGroups []string
	// Options are applied after the fields above.
	Options []DomainOption
}

// AddDomain registers authentication schemes for the given domain. With schemes
// a valid session public key is required.
func (mw *Middleware) AddDomain(domain string, settings DomainSettings) error {
	opts := append([]DomainOption{WithAppSecMode(settings.AppSecMode)}, settings.Options...)
	config, err := NewDomainConfig(domain, settings.Schemes, settings.SessionPublicKey, settings.SessionExpiration, settings.AccountID, settings.ServiceID, settings.IPRestrictions, settings.Private, settings.AllowedGroups, opts...)
	if err != nil {
		return err
	}
	mw.AddDomainConfig(domain, config)
	return nil
}

func cloneGroupSet(groups map[string]struct{}) map[string]struct{} {
	if groups == nil {
		return nil
	}
	cloned := make(map[string]struct{}, len(groups))
	for group := range groups {
		cloned[group] = struct{}{}
	}
	return cloned
}

// RemoveDomain unregisters authentication for the given domain.
func (mw *Middleware) RemoveDomain(domain string) {
	mw.domainsMux.Lock()
	defer mw.domainsMux.Unlock()
	delete(mw.domains, domain)
}

// validateSessionToken validates a session token. OIDC tokens with a configured
// validator go through gRPC for group access checks; other methods validate locally.
func (mw *Middleware) validateSessionToken(ctx context.Context, host, token string, isCode bool, publicKey ed25519.PublicKey, method auth.Method) (*validationResult, error) {
	if method == auth.MethodOIDC && mw.sessionValidator != nil {
		req := &proto.ValidateSessionRequest{Domain: host}
		if isCode {
			req.SessionCode = token
		} else {
			req.SessionToken = token //nolint:staticcheck
		}
		resp, err := mw.sessionValidator.ValidateSession(ctx, req)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errValidationUnavailable, err)
		}
		if !resp.Valid {
			mw.logger.WithFields(log.Fields{
				"domain":        host,
				"denied_reason": resp.DeniedReason,
				"user_id":       resp.UserId,
			}).Debug("Session validation denied")
			return &validationResult{
				UserID:       resp.UserId,
				UserEmail:    resp.GetUserEmail(),
				Valid:        false,
				DeniedReason: resp.DeniedReason,
			}, nil
		}
		return &validationResult{
			UserID:      resp.UserId,
			UserEmail:   resp.GetUserEmail(),
			Valid:       true,
			Groups:      resp.GetPeerGroupIds(),
			GroupNames:  resp.GetPeerGroupNames(),
			MintedToken: resp.GetSessionToken(),
		}, nil
	}

	userID, email, _, groups, groupNames, err := auth.ValidateSessionJWT(token, host, publicKey)
	if err != nil {
		return nil, err
	}
	return &validationResult{UserID: userID, UserEmail: email, Valid: true, Groups: groups, GroupNames: groupNames}, nil
}

// groupSet builds the lookup set the cookie path consults, returning nil for an
// empty list so callers can test membership restriction with len().
func groupSet(groups []string) map[string]struct{} {
	if len(groups) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(groups))
	for _, g := range groups {
		if g != "" {
			set[g] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil
	}
	return set
}

// sessionGroupsAllowed reports whether a session token's groups claim satisfies
// the service's allowed groups. Only OIDC sessions are gated: password, PIN and
// header credentials carry no group identity and are authorised by the secret
// itself, which mirrors how management validates them. A token minted before the
// groups claim existed carries none and is therefore denied on a group-restricted
// service, which sends the user back through login for a fresh decision. A method
// this build doesn't know carries no such argument, so it is denied.
func sessionGroupsAllowed(allowed map[string]struct{}, method auth.Method, groups []string) bool {
	if len(allowed) == 0 {
		return true
	}
	switch method {
	case auth.MethodPassword, auth.MethodPIN, auth.MethodHeader:
		return true
	case auth.MethodOIDC:
		for _, g := range groups {
			if _, ok := allowed[g]; ok {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// stripSessionTokenParam returns the request URI with the session hand-off
// query parameters removed so they don't linger in the browser's address bar
// or history.
func stripSessionTokenParam(u *url.URL) string {
	q := u.Query()
	if !q.Has(auth.SessionTokenQueryParam) && !q.Has(auth.SessionCodeQueryParam) {
		return u.RequestURI()
	}
	q.Del(auth.SessionTokenQueryParam)
	q.Del(auth.SessionCodeQueryParam)
	clean := *u
	clean.RawQuery = q.Encode()
	return clean.RequestURI()
}
