package service

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

// OIDCClientConfig is a per-service OIDC client used for the SSO login of one
// service, so the identity provider can present that service's own client
// (name, logo, access policy) instead of the shared proxy client. The issuer
// must be the management issuer or the issuer of one of the embedded IdP's
// connectors, so the login still resolves to an existing NetBird user.
type OIDCClientConfig struct {
	// Issuer is the OIDC issuer URL. Empty means the management issuer.
	Issuer   string `json:"issuer,omitempty"`
	ClientID string `json:"client_id"`
	// ClientSecret is optional (public clients use PKCE alone). Encrypted at
	// rest and never returned by the API.
	ClientSecret string   `json:"client_secret,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`
	// clientSecretProvided records that an API request carried client_secret,
	// so an explicit empty value clears the stored secret while an omitted
	// one keeps it. Never persisted.
	clientSecretProvided bool
}

// Copy returns a deep copy of the OIDC client config.
func (c *OIDCClientConfig) Copy() *OIDCClientConfig {
	if c == nil {
		return nil
	}
	cp := *c
	cp.Scopes = slices.Clone(c.Scopes)
	return &cp
}

// isClear reports whether the config is the explicit "remove the per-service
// client" request: an oidc_client object with no client ID.
func (c *OIDCClientConfig) isClear() bool {
	return c != nil && c.ClientID == ""
}

func (c *OIDCClientConfig) validate() error {
	if c == nil {
		return nil
	}
	if c.isClear() {
		if c.Issuer != "" || c.ClientSecret != "" || len(c.Scopes) > 0 {
			return errors.New("bearer_auth.oidc_client: client_id is required")
		}
		return nil
	}
	if c.Issuer != "" {
		u, err := url.Parse(c.Issuer)
		if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname()))) {
			return errors.New("bearer_auth.oidc_client: issuer must be an absolute https URL")
		}
	}
	if len(c.Scopes) > 0 {
		hasOpenID := false
		for _, scope := range c.Scopes {
			if scope == "" || strings.ContainsAny(scope, " \t\r\n") {
				return fmt.Errorf("bearer_auth.oidc_client: invalid scope %q", scope)
			}
			if scope == "openid" {
				hasOpenID = true
			}
		}
		if !hasOpenID {
			return errors.New("bearer_auth.oidc_client: scopes must include openid")
		}
	}
	return nil
}

// ApplyOIDCClientUpdate resolves the per-service OIDC client of an update
// against the stored service. An update that omits oidc_client keeps the
// stored client, so a caller that does not know the field (such as an older
// dashboard) cannot drop it; an oidc_client with an empty client_id removes
// it; an omitted client_secret keeps the stored secret while the issuer and
// client ID are unchanged, and an empty one clears it.
func (a *AuthConfig) ApplyOIDCClientUpdate(existing AuthConfig) {
	if a.BearerAuth == nil {
		return
	}
	var stored *OIDCClientConfig
	if existing.BearerAuth != nil {
		stored = existing.BearerAuth.OIDCClient
	}
	incoming := a.BearerAuth.OIDCClient
	switch {
	case incoming == nil:
		a.BearerAuth.OIDCClient = stored.Copy()
	case incoming.isClear():
		a.BearerAuth.OIDCClient = nil
	case !incoming.clientSecretProvided && incoming.ClientSecret == "" && stored != nil &&
		stored.ClientID == incoming.ClientID && stored.Issuer == incoming.Issuer:
		incoming.ClientSecret = stored.ClientSecret
	}
}

// NormalizeOIDCClient drops an explicit "remove" oidc_client on create, where
// there is nothing stored to remove.
func (a *AuthConfig) NormalizeOIDCClient() {
	if a.BearerAuth != nil && a.BearerAuth.OIDCClient.isClear() {
		a.BearerAuth.OIDCClient = nil
	}
}

// toAPI converts the config for API responses. The client secret is
// write-only and never returned.
func (c *OIDCClientConfig) toAPI() *api.ServiceOIDCClient {
	if c == nil {
		return nil
	}
	out := &api.ServiceOIDCClient{ClientId: c.ClientID}
	if c.Issuer != "" {
		issuer := c.Issuer
		out.Issuer = &issuer
	}
	if len(c.Scopes) > 0 {
		scopes := slices.Clone(c.Scopes)
		out.Scopes = &scopes
	}
	return out
}

func oidcClientFromAPI(c *api.ServiceOIDCClient) *OIDCClientConfig {
	if c == nil {
		return nil
	}
	out := &OIDCClientConfig{ClientID: c.ClientId}
	if c.Issuer != nil {
		out.Issuer = *c.Issuer
	}
	if c.ClientSecret != nil {
		out.ClientSecret = *c.ClientSecret
		out.clientSecretProvided = true
	}
	if c.Scopes != nil {
		out.Scopes = slices.Clone(*c.Scopes)
	}
	return out
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
