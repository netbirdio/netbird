package grpc

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/idp/dex"
	rpservice "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service"
	"github.com/netbirdio/netbird/management/server/idp"
)

// connectorIdP is an embedded-IdP stand-in: an idp.Manager that also lists
// connectors.
type connectorIdP struct {
	idp.Manager
	connectors []*dex.ConnectorConfig
	err        error
}

func (c *connectorIdP) ListConnectors(context.Context) ([]*dex.ConnectorConfig, error) {
	return c.connectors, c.err
}

func newOIDCClientTestServer(idpManager idp.Manager) *ProxyServiceServer {
	return &ProxyServiceServer{
		oidcConfig: ProxyOIDCConfig{
			Issuer:      "https://mgmt.example.com/oauth2",
			ClientID:    "netbird-dashboard",
			Scopes:      []string{"openid", "profile", "email"},
			CallbackURL: "https://mgmt.example.com/api/reverse-proxy/callback",
		},
		idpManager: idpManager,
	}
}

func serviceWithOIDCClient(client *rpservice.OIDCClientConfig) *rpservice.Service {
	return &rpservice.Service{
		ID:     "svc",
		Domain: "app.example.com",
		Auth: rpservice.AuthConfig{BearerAuth: &rpservice.BearerAuthConfig{
			Enabled:    true,
			OIDCClient: client,
		}},
	}
}

func TestOIDCClientForService_DefaultsToManagementClient(t *testing.T) {
	s := newOIDCClientTestServer(nil)

	for name, svc := range map[string]*rpservice.Service{
		"no bearer auth":    {ID: "svc"},
		"no oidc client":    serviceWithOIDCClient(nil),
		"empty oidc client": serviceWithOIDCClient(&rpservice.OIDCClientConfig{}),
		"synthesised (nil)": nil,
	} {
		t.Run(name, func(t *testing.T) {
			client, err := s.oidcClientForService(context.Background(), svc)
			require.NoError(t, err)
			assert.Equal(t, &OIDCClient{
				Issuer:      "https://mgmt.example.com/oauth2",
				ClientID:    "netbird-dashboard",
				Scopes:      []string{"openid", "profile", "email"},
				CallbackURL: "https://mgmt.example.com/api/reverse-proxy/callback",
				UserIDClaim: "sub",
			}, client, "a service without its own client should use the management client")
			assert.Equal(t, "user-1", client.UserID("user-1"), "management-issuer subjects are NetBird user IDs as-is")
		})
	}
}

func TestOIDCClientForService_SameIssuerClient(t *testing.T) {
	s := newOIDCClientTestServer(nil)
	client, err := s.oidcClientForService(context.Background(), serviceWithOIDCClient(&rpservice.OIDCClientConfig{
		Issuer:       "https://mgmt.example.com/oauth2/",
		ClientID:     "app-client",
		ClientSecret: "app-secret",
	}))
	require.NoError(t, err)
	assert.Equal(t, "https://mgmt.example.com/oauth2", client.Issuer, "the management issuer needs no connector")
	assert.Equal(t, "app-client", client.ClientID)
	assert.Equal(t, "app-secret", client.ClientSecret)
	assert.Equal(t, []string{"openid", "profile", "email"}, client.Scopes, "unset scopes fall back to the management scopes")
	assert.Equal(t, "https://mgmt.example.com/api/reverse-proxy/callback", client.CallbackURL, "the callback is always management's")
	assert.Empty(t, client.ConnectorID)
}

func TestOIDCClientForService_ConnectorIssuer(t *testing.T) {
	idpManager := &connectorIdP{connectors: []*dex.ConnectorConfig{
		{ID: "google", Type: "google"},
		{ID: "pocketid-abc", Type: "pocketid", Issuer: "https://id.example.com/"},
		{ID: "entra-xyz", Type: "entra", Issuer: "https://login.example.net/tenant/v2.0", UserIDKey: "oid"},
	}}
	s := newOIDCClientTestServer(idpManager)

	t.Run("pocket id connector", func(t *testing.T) {
		client, err := s.oidcClientForService(context.Background(), serviceWithOIDCClient(&rpservice.OIDCClientConfig{
			Issuer:   "https://id.example.com",
			ClientID: "app-client",
			Scopes:   []string{"openid", "email"},
		}))
		require.NoError(t, err)
		assert.Equal(t, "https://id.example.com/", client.Issuer, "discovery should use the connector's own issuer spelling")
		assert.Equal(t, "app-client", client.ClientID)
		assert.Equal(t, []string{"openid", "email"}, client.Scopes)
		assert.Equal(t, "pocketid-abc", client.ConnectorID)
		assert.Equal(t, "sub", client.UserIDClaim)
		// The NetBird user of an upstream identity is the ID the embedded IdP
		// issued for it, so a direct login must map to that same ID.
		assert.Equal(t, dex.EncodeDexUserID("upstream-user", "pocketid-abc"), client.UserID("upstream-user"))
	})

	t.Run("connector user id claim is honoured", func(t *testing.T) {
		client, err := s.oidcClientForService(context.Background(), serviceWithOIDCClient(&rpservice.OIDCClientConfig{
			Issuer:   "https://login.example.net/tenant/v2.0",
			ClientID: "app-client",
		}))
		require.NoError(t, err)
		assert.Equal(t, "entra-xyz", client.ConnectorID)
		assert.Equal(t, "oid", client.UserIDClaim)
	})

	t.Run("unknown issuer is refused", func(t *testing.T) {
		_, err := s.oidcClientForService(context.Background(), serviceWithOIDCClient(&rpservice.OIDCClientConfig{
			Issuer:   "https://attacker.example.org",
			ClientID: "app-client",
		}))
		assert.ErrorIs(t, err, errOIDCIssuerNotConnector)
	})
}

func TestOIDCClientForService_ForeignIssuerWithoutEmbeddedIdP(t *testing.T) {
	// Without an embedded IdP there are no connectors to map identities from,
	// so only the management issuer can be used.
	s := newOIDCClientTestServer(nil)
	_, err := s.oidcClientForService(context.Background(), serviceWithOIDCClient(&rpservice.OIDCClientConfig{
		Issuer:   "https://id.example.com",
		ClientID: "app-client",
	}))
	assert.ErrorIs(t, err, errOIDCIssuerNotConnector)
}

func TestOIDCClientForService_ConnectorListError(t *testing.T) {
	s := newOIDCClientTestServer(&connectorIdP{err: errors.New("storage down")})
	_, err := s.oidcClientForService(context.Background(), serviceWithOIDCClient(&rpservice.OIDCClientConfig{
		Issuer:   "https://id.example.com",
		ClientID: "app-client",
	}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "storage down")
}
