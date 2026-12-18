package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/util/crypt"
)

func strP(s string) *string { return &s }

func TestOIDCClient_FromAPIRequestAndResponse(t *testing.T) {
	scopes := []string{"openid", "email"}
	req := &api.ServiceRequest{
		Name:    "app",
		Domain:  "app.example.com",
		Enabled: true,
		Auth: &api.ServiceAuthConfig{
			BearerAuth: &api.BearerAuthConfig{
				Enabled: true,
				OidcClient: &api.ServiceOIDCClient{
					Issuer:       strP("https://idp.example.com"),
					ClientId:     "app-client",
					ClientSecret: strP("app-secret"),
					Scopes:       &scopes,
				},
			},
		},
	}

	svc := &Service{}
	require.NoError(t, svc.FromAPIRequest(req, "acc"))
	require.NotNil(t, svc.Auth.BearerAuth.OIDCClient)
	assert.Equal(t, OIDCClientConfig{
		Issuer:               "https://idp.example.com",
		ClientID:             "app-client",
		ClientSecret:         "app-secret",
		Scopes:               []string{"openid", "email"},
		clientSecretProvided: true,
	}, *svc.Auth.BearerAuth.OIDCClient, "request fields should map onto the service")

	resp := svc.ToAPIResponse()
	require.NotNil(t, resp.Auth.BearerAuth.OidcClient)
	got := resp.Auth.BearerAuth.OidcClient
	assert.Equal(t, "app-client", got.ClientId)
	assert.Equal(t, "https://idp.example.com", *got.Issuer)
	assert.Equal(t, []string{"openid", "email"}, *got.Scopes)
	assert.Nil(t, got.ClientSecret, "the client secret must never be returned")
}

func TestOIDCClient_Validate(t *testing.T) {
	tests := []struct {
		name    string
		client  *OIDCClientConfig
		wantErr string
	}{
		{name: "nil", client: nil},
		{name: "client id only", client: &OIDCClientConfig{ClientID: "c"}},
		{name: "full", client: &OIDCClientConfig{Issuer: "https://idp.example.com", ClientID: "c", ClientSecret: "s", Scopes: []string{"openid", "profile"}}},
		{name: "explicit removal", client: &OIDCClientConfig{}},
		{name: "secret without client id", client: &OIDCClientConfig{ClientSecret: "s"}, wantErr: "client_id is required"},
		{name: "relative issuer", client: &OIDCClientConfig{Issuer: "idp.example.com", ClientID: "c"}, wantErr: "issuer must be"},
		{name: "non http issuer", client: &OIDCClientConfig{Issuer: "ftp://idp.example.com", ClientID: "c"}, wantErr: "issuer must be"},
		{name: "plaintext issuer", client: &OIDCClientConfig{Issuer: "http://idp.example.com", ClientID: "c"}, wantErr: "issuer must be"},
		{name: "plaintext loopback issuer", client: &OIDCClientConfig{Issuer: "http://127.0.0.1:8080/oauth2", ClientID: "c"}},
		{name: "plaintext localhost issuer", client: &OIDCClientConfig{Issuer: "http://localhost:8080", ClientID: "c"}},
		{name: "scopes without openid", client: &OIDCClientConfig{ClientID: "c", Scopes: []string{"profile"}}, wantErr: "must include openid"},
		{name: "scope with space", client: &OIDCClientConfig{ClientID: "c", Scopes: []string{"openid", "a b"}}, wantErr: "invalid scope"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rp := validProxy()
			rp.Auth.BearerAuth = &BearerAuthConfig{Enabled: true, OIDCClient: tt.client}
			err := rp.Validate()
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestAuthConfig_ApplyOIDCClientUpdate(t *testing.T) {
	stored := AuthConfig{BearerAuth: &BearerAuthConfig{
		Enabled: true,
		OIDCClient: &OIDCClientConfig{
			Issuer:       "https://idp.example.com",
			ClientID:     "app-client",
			ClientSecret: "stored-secret",
			Scopes:       []string{"openid"},
		},
	}}

	t.Run("omitted client is kept", func(t *testing.T) {
		update := AuthConfig{BearerAuth: &BearerAuthConfig{Enabled: true}}
		update.ApplyOIDCClientUpdate(stored)
		require.NotNil(t, update.BearerAuth.OIDCClient, "a caller unaware of oidc_client must not drop it")
		assert.Equal(t, *stored.BearerAuth.OIDCClient, *update.BearerAuth.OIDCClient)
		assert.NotSame(t, stored.BearerAuth.OIDCClient, update.BearerAuth.OIDCClient, "the stored config must be copied, not shared")
	})

	t.Run("empty client id removes it", func(t *testing.T) {
		update := AuthConfig{BearerAuth: &BearerAuthConfig{Enabled: true, OIDCClient: &OIDCClientConfig{}}}
		update.ApplyOIDCClientUpdate(stored)
		assert.Nil(t, update.BearerAuth.OIDCClient)
	})

	t.Run("omitted secret is kept for the same client", func(t *testing.T) {
		update := AuthConfig{BearerAuth: &BearerAuthConfig{Enabled: true, OIDCClient: &OIDCClientConfig{
			Issuer: "https://idp.example.com", ClientID: "app-client", Scopes: []string{"openid", "email"},
		}}}
		update.ApplyOIDCClientUpdate(stored)
		assert.Equal(t, "stored-secret", update.BearerAuth.OIDCClient.ClientSecret)
		assert.Equal(t, []string{"openid", "email"}, update.BearerAuth.OIDCClient.Scopes, "the new scopes should apply")
	})

	t.Run("explicit empty secret clears the stored one", func(t *testing.T) {
		update := AuthConfig{BearerAuth: &BearerAuthConfig{Enabled: true, OIDCClient: oidcClientFromAPI(&api.ServiceOIDCClient{
			Issuer: strP("https://idp.example.com"), ClientId: "app-client", ClientSecret: strP(""),
		})}}
		update.ApplyOIDCClientUpdate(stored)
		assert.Empty(t, update.BearerAuth.OIDCClient.ClientSecret, "an explicit empty secret switches the client to PKCE only")
	})

	t.Run("new secret replaces the stored one", func(t *testing.T) {
		update := AuthConfig{BearerAuth: &BearerAuthConfig{Enabled: true, OIDCClient: &OIDCClientConfig{
			Issuer: "https://idp.example.com", ClientID: "app-client", ClientSecret: "new-secret",
		}}}
		update.ApplyOIDCClientUpdate(stored)
		assert.Equal(t, "new-secret", update.BearerAuth.OIDCClient.ClientSecret)
	})

	t.Run("secret is not carried to a different client", func(t *testing.T) {
		update := AuthConfig{BearerAuth: &BearerAuthConfig{Enabled: true, OIDCClient: &OIDCClientConfig{
			Issuer: "https://idp.example.com", ClientID: "other-client",
		}}}
		update.ApplyOIDCClientUpdate(stored)
		assert.Empty(t, update.BearerAuth.OIDCClient.ClientSecret)
	})

	t.Run("secret is not carried to a different issuer", func(t *testing.T) {
		update := AuthConfig{BearerAuth: &BearerAuthConfig{Enabled: true, OIDCClient: &OIDCClientConfig{
			Issuer: "https://other.example.com", ClientID: "app-client",
		}}}
		update.ApplyOIDCClientUpdate(stored)
		assert.Empty(t, update.BearerAuth.OIDCClient.ClientSecret)
	})
}

func TestAuthConfig_NormalizeOIDCClient(t *testing.T) {
	auth := AuthConfig{BearerAuth: &BearerAuthConfig{Enabled: true, OIDCClient: &OIDCClientConfig{}}}
	auth.NormalizeOIDCClient()
	assert.Nil(t, auth.BearerAuth.OIDCClient, "an empty client on create means no per-service client")
}

func TestService_OIDCClientSecretEncryption(t *testing.T) {
	key, err := crypt.GenerateKey()
	require.NoError(t, err)
	enc, err := crypt.NewFieldEncrypt(key)
	require.NoError(t, err)

	svc := validProxy()
	svc.Auth.BearerAuth = &BearerAuthConfig{Enabled: true, OIDCClient: &OIDCClientConfig{ClientID: "c", ClientSecret: "plain-secret"}}

	// The store encrypts a copy; the caller's service must keep the plaintext.
	stored := svc.Copy()
	require.NoError(t, stored.EncryptSensitiveData(enc))
	assert.Equal(t, "plain-secret", svc.Auth.BearerAuth.OIDCClient.ClientSecret, "encrypting a copy must not touch the original")
	assert.NotEqual(t, "plain-secret", stored.Auth.BearerAuth.OIDCClient.ClientSecret, "the secret must be encrypted at rest")

	require.NoError(t, stored.DecryptSensitiveData(enc))
	assert.Equal(t, "plain-secret", stored.Auth.BearerAuth.OIDCClient.ClientSecret)
}

func TestAuthConfig_ClearSecretsClearsOIDCClientSecret(t *testing.T) {
	auth := AuthConfig{BearerAuth: &BearerAuthConfig{Enabled: true, OIDCClient: &OIDCClientConfig{ClientID: "c", ClientSecret: "s"}}}
	auth.ClearSecrets()
	assert.Empty(t, auth.BearerAuth.OIDCClient.ClientSecret)
	assert.Equal(t, "c", auth.BearerAuth.OIDCClient.ClientID)
}
