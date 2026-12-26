package grpc

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/netbirdio/netbird/idp/dex"
	rpservice "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service"
)

// OIDCClient is the OIDC client a service's SSO login runs against: the
// service's own client when it has one, otherwise the management-wide proxy
// client.
type OIDCClient struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	Scopes       []string
	// CallbackURL is always the management callback; the login of every
	// service returns there.
	CallbackURL string
	// UserIDClaim is the ID token claim that carries the user ID.
	UserIDClaim string
	// ConnectorID is set when Issuer is an embedded IdP connector rather than
	// the management issuer. NetBird users of that connector are keyed by the
	// Dex-encoded (user ID, connector ID) pair.
	ConnectorID string
}

// UserID maps the user ID claim of a verified ID token to the NetBird user ID.
func (c *OIDCClient) UserID(claim string) string {
	if c.ConnectorID == "" {
		return claim
	}
	return dex.EncodeDexUserID(claim, c.ConnectorID)
}

// connectorLister is implemented by the embedded IdP manager.
type connectorLister interface {
	ListConnectors(ctx context.Context) ([]*dex.ConnectorConfig, error)
}

var errOIDCIssuerNotConnector = errors.New("oidc client issuer is neither the management issuer nor an identity provider connector issuer")

// OIDCClientForDomain returns the OIDC client for the SSO login of the
// service serving domain.
func (s *ProxyServiceServer) OIDCClientForDomain(ctx context.Context, domain string) (*OIDCClient, error) {
	service, err := s.getServiceByDomain(ctx, domain)
	if err != nil {
		return nil, fmt.Errorf("service not found for domain %s: %w", domain, err)
	}
	return s.oidcClientForService(ctx, service)
}

func (s *ProxyServiceServer) oidcClientForService(ctx context.Context, service *rpservice.Service) (*OIDCClient, error) {
	client := &OIDCClient{
		Issuer:      s.oidcConfig.Issuer,
		ClientID:    s.oidcConfig.ClientID,
		Scopes:      slices.Clone(s.oidcConfig.Scopes),
		CallbackURL: s.oidcConfig.CallbackURL,
		UserIDClaim: "sub",
	}

	var custom *rpservice.OIDCClientConfig
	if service != nil && service.Auth.BearerAuth != nil {
		custom = service.Auth.BearerAuth.OIDCClient
	}
	if custom != nil && custom.ClientID != "" {
		client.ClientID = custom.ClientID
		client.ClientSecret = custom.ClientSecret
		if len(custom.Scopes) > 0 {
			client.Scopes = slices.Clone(custom.Scopes)
		}
		if custom.Issuer != "" && normalizeIssuer(custom.Issuer) != normalizeIssuer(s.oidcConfig.Issuer) {
			connector, err := s.findIssuerConnector(ctx, custom.Issuer)
			if err != nil {
				return nil, err
			}
			// Discover through the connector's own issuer, which the embedded
			// IdP already uses against this provider, rather than the
			// configured spelling, which may differ by a trailing slash.
			client.Issuer = connector.Issuer
			client.ConnectorID = connector.ID
			if connector.UserIDKey != "" {
				client.UserIDClaim = connector.UserIDKey
			}
		}
	}

	if len(client.Scopes) == 0 {
		client.Scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}
	return client, nil
}

// findIssuerConnector returns the embedded IdP connector for issuer. A
// per-service client may only point at an issuer whose users NetBird already
// knows, so its logins resolve to the same NetBird users as the shared client.
func (s *ProxyServiceServer) findIssuerConnector(ctx context.Context, issuer string) (*dex.ConnectorConfig, error) {
	lister, ok := s.idpManager.(connectorLister)
	if !ok {
		return nil, errOIDCIssuerNotConnector
	}
	connectors, err := lister.ListConnectors(ctx)
	if err != nil {
		return nil, fmt.Errorf("list identity provider connectors: %w", err)
	}
	want := normalizeIssuer(issuer)
	for _, connector := range connectors {
		if connector != nil && connector.Issuer != "" && normalizeIssuer(connector.Issuer) == want {
			return connector, nil
		}
	}
	return nil, errOIDCIssuerNotConnector
}

func normalizeIssuer(issuer string) string {
	return strings.TrimSuffix(strings.TrimSpace(issuer), "/")
}
