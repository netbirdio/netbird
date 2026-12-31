package proxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gorilla/mux"
	log "github.com/sirupsen/logrus"
	"golang.org/x/oauth2"

	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/proxy/auth"
	"github.com/netbirdio/netbird/shared/ratelimit"
)

// AuthCallbackHandler handles OAuth callbacks for proxy authentication.
type AuthCallbackHandler struct {
	proxyService   *nbgrpc.ProxyServiceServer
	rateLimiter    *ratelimit.APIRateLimiter
	trustedProxies []netip.Prefix
}

// NewAuthCallbackHandler creates a new OAuth callback handler.
func NewAuthCallbackHandler(proxyService *nbgrpc.ProxyServiceServer, trustedProxies []netip.Prefix) *AuthCallbackHandler {
	rateLimiterConfig := &ratelimit.RateLimiterConfig{
		RequestsPerMinute: 10,
		Burst:             15,
		CleanupInterval:   5 * time.Minute,
		LimiterTTL:        10 * time.Minute,
	}

	return &AuthCallbackHandler{
		proxyService:   proxyService,
		rateLimiter:    ratelimit.NewAPIRateLimiter(rateLimiterConfig),
		trustedProxies: trustedProxies,
	}
}

// RegisterEndpoints registers the OAuth callback endpoint.
func (h *AuthCallbackHandler) RegisterEndpoints(router *mux.Router) {
	router.HandleFunc(types.ProxyCallbackEndpoint, h.handleCallback).Methods(http.MethodGet)
}

func (h *AuthCallbackHandler) handleCallback(w http.ResponseWriter, r *http.Request) {
	clientIP := h.resolveClientIP(r)
	if !h.rateLimiter.Allow(clientIP) {
		log.WithField("client_ip", clientIP).Warn("OAuth callback rate limit exceeded")
		http.Error(w, "Too many requests. Please try again later.", http.StatusTooManyRequests)
		return
	}

	state := r.URL.Query().Get("state")

	codeVerifier, originalURL, useSessionCode, err := h.proxyService.ValidateState(state)
	if err != nil {
		log.WithError(err).Error("OAuth callback state validation failed")
		http.Error(w, "Invalid state parameter", http.StatusBadRequest)
		return
	}

	redirectURL, err := url.Parse(originalURL)
	if err != nil {
		log.WithError(err).Error("Failed to parse redirect URL")
		http.Error(w, "Invalid redirect URL", http.StatusBadRequest)
		return
	}

	// The state is HMAC-signed over the redirect URL, so the service its host
	// names is the one the login was started for, and its OIDC client is the
	// one the code was issued to.
	oidcClient, err := h.proxyService.OIDCClientForDomain(r.Context(), redirectURL.Hostname())
	if err != nil {
		log.WithError(err).Error("Failed to resolve OIDC client")
		redirectWithAccessDenied(w, r, redirectURL, sessionTokenErrorDescription(err))
		return
	}

	provider, err := oidc.NewProvider(r.Context(), oidcClient.Issuer)
	if err != nil {
		log.WithError(err).Error("Failed to create OIDC provider")
		http.Error(w, "Failed to create OIDC provider", http.StatusInternalServerError)
		return
	}

	token, err := (&oauth2.Config{
		ClientID:     oidcClient.ClientID,
		ClientSecret: oidcClient.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  oidcClient.CallbackURL,
	}).Exchange(r.Context(), r.URL.Query().Get("code"), oauth2.VerifierOption(codeVerifier))
	if err != nil {
		log.WithError(err).Error("Failed to exchange code for token")
		http.Error(w, "Failed to exchange code for token", http.StatusInternalServerError)
		return
	}

	userID := extractUserIDFromToken(r.Context(), provider, oidcClient, token)
	if userID == "" {
		log.Error("Failed to extract user ID from OIDC token")
		http.Error(w, "Failed to validate token", http.StatusUnauthorized)
		return
	}

	// GenerateSessionToken applies the service's group and account-status gates,
	// so a user without access never receives a token. The proxy re-checks the
	// installed cookie against the service's allowed groups, and renders the
	// denial page from the error carried back in the redirect.
	sessionToken, err := h.proxyService.GenerateSessionToken(r.Context(), redirectURL.Hostname(), userID, auth.MethodOIDC)
	if err != nil {
		log.WithError(err).Error("Failed to create session token")
		redirectWithAccessDenied(w, r, redirectURL, sessionTokenErrorDescription(err))
		return
	}

	redirectURL.Scheme = "https"

	query := redirectURL.Query()
	if useSessionCode {
		code, ok := h.proxyService.GenerateSessionCode(sessionToken)
		if !ok {
			http.Error(w, "Failed to create session", http.StatusInternalServerError)
			return
		}
		query.Set(auth.SessionCodeQueryParam, code)
	} else {
		query.Set(auth.SessionTokenQueryParam, sessionToken)
	}
	redirectURL.RawQuery = query.Encode()

	log.WithField("redirect", redirectURL.Host).Debug("OAuth callback: redirecting user to proxy")
	http.Redirect(w, r, redirectURL.String(), http.StatusFound)
}

// redirectWithAccessDenied sends the user back to the proxy with an
// access_denied error, which the proxy renders as its access denied page.
func redirectWithAccessDenied(w http.ResponseWriter, r *http.Request, redirectURL *url.URL, description string) {
	redirectURL.Scheme = "https"
	query := redirectURL.Query()
	query.Set("error", "access_denied")
	query.Set("error_description", description)
	redirectURL.RawQuery = query.Encode()
	http.Redirect(w, r, redirectURL.String(), http.StatusFound)
}

// sessionTokenErrorDescription maps a session token failure to the text the
// proxy renders on its access denied page. Account status denials get a message
// the user can act on, while everything else stays generic so a lookup or
// signing failure does not describe management internals to the browser.
func sessionTokenErrorDescription(err error) string {
	if errors.Is(err, nbgrpc.ErrUserPendingApproval) {
		return "Your account is pending approval by an administrator"
	}
	if errors.Is(err, nbgrpc.ErrUserBlocked) {
		return "Your account is blocked"
	}
	if errors.Is(err, nbgrpc.ErrUserNotInGroup) {
		return "You are not authorized to access this service"
	}
	return "Service configuration error"
}

func extractUserIDFromToken(ctx context.Context, provider *oidc.Provider, client *nbgrpc.OIDCClient, token *oauth2.Token) string {
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		log.Warn("No id_token in OIDC response")
		return ""
	}

	verifier := provider.Verifier(&oidc.Config{
		ClientID: client.ClientID,
	})

	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		log.WithError(err).Warn("Failed to verify ID token")
		return ""
	}

	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		log.WithError(err).Warn("Failed to extract claims from ID token")
		return ""
	}

	claim, _ := claims[client.UserIDClaim].(string)
	if claim == "" {
		log.WithField("claim", client.UserIDClaim).Warn("ID token has no user ID claim")
		return ""
	}

	return client.UserID(claim)
}

// resolveClientIP extracts the real client IP from the request.
// When trustedProxies is non-empty and the direct peer is trusted,
// it walks X-Forwarded-For right-to-left skipping trusted IPs.
// Otherwise it returns RemoteAddr directly.
func (h *AuthCallbackHandler) resolveClientIP(r *http.Request) string {
	remoteIP := extractHost(r.RemoteAddr)

	if len(h.trustedProxies) == 0 || !isTrustedProxy(remoteIP, h.trustedProxies) {
		return remoteIP
	}

	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return remoteIP
	}

	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ip := strings.TrimSpace(parts[i])
		if ip == "" {
			continue
		}
		if !isTrustedProxy(ip, h.trustedProxies) {
			return ip
		}
	}

	// All IPs in XFF are trusted; return the leftmost as best guess.
	if first := strings.TrimSpace(parts[0]); first != "" {
		return first
	}
	return remoteIP
}

func extractHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

func isTrustedProxy(ipStr string, trusted []netip.Prefix) bool {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	for _, prefix := range trusted {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}
