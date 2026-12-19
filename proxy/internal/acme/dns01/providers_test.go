package dns01

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// unsetEnv clears key for the test and restores it afterwards.
func unsetEnv(t *testing.T, keys ...string) {
	t.Helper()
	for _, key := range keys {
		t.Setenv(key, "")
		require.NoError(t, os.Unsetenv(key))
	}
}

func clearCloudflareEnv(t *testing.T) {
	t.Helper()
	unsetEnv(t,
		"CF_API_EMAIL", "CF_API_KEY", "CF_DNS_API_TOKEN", "CF_ZONE_API_TOKEN",
		"CLOUDFLARE_EMAIL", "CLOUDFLARE_API_KEY", "CLOUDFLARE_DNS_API_TOKEN", "CLOUDFLARE_ZONE_API_TOKEN",
		"CF_API_EMAIL_FILE", "CF_API_KEY_FILE", "CF_DNS_API_TOKEN_FILE", "CF_ZONE_API_TOKEN_FILE",
		"CLOUDFLARE_EMAIL_FILE", "CLOUDFLARE_API_KEY_FILE", "CLOUDFLARE_DNS_API_TOKEN_FILE", "CLOUDFLARE_ZONE_API_TOKEN_FILE",
	)
}

func TestParseProviderName(t *testing.T) {
	assert.Equal(t, []ProviderName{ProviderCloudflare, ProviderGCloud, ProviderRoute53}, SupportedProviders(), "supported providers")

	name, err := ParseProviderName(" Cloudflare ")
	require.NoError(t, err)
	assert.Equal(t, ProviderCloudflare, name, "names are normalized")

	_, err = ParseProviderName("powerdns")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unknown DNS provider "powerdns"`)
	assert.Contains(t, err.Error(), "cloudflare, gcloud, route53", "the error must list the supported providers")

	_, err = ParseProviderName("")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cloudflare, gcloud, route53", "a missing provider must list the supported ones")

	_, err = NewProvider("powerdns")
	assert.Error(t, err, "NewProvider must refuse unknown names")
}

func TestNewProvider_CloudflareMissingCredentials(t *testing.T) {
	clearCloudflareEnv(t)

	_, err := NewProvider(ProviderCloudflare)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CLOUDFLARE_DNS_API_TOKEN", "the error must name the missing variable")
}

func TestNewProvider_CloudflareToken(t *testing.T) {
	clearCloudflareEnv(t)
	t.Setenv("CF_DNS_API_TOKEN", "dummy-token")

	p, err := NewProvider(ProviderCloudflare)
	require.NoError(t, err)
	assert.NotNil(t, p)
}

func TestNewProvider_Route53StaticCredentials(t *testing.T) {
	// Keep the AWS SDK away from the host's config files and IMDS.
	dir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	unsetEnv(t, "AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_ASSUME_ROLE_ARN", "AWS_HOSTED_ZONE_ID")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLEEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "dummy-secret")
	t.Setenv("AWS_REGION", "us-east-1")

	p, err := NewProvider(ProviderRoute53)
	require.NoError(t, err)
	assert.NotNil(t, p)
}

func TestNewProvider_GCloudServiceAccount(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	sa, err := json.Marshal(map[string]string{
		"type":           "service_account",
		"project_id":     "example-project",
		"private_key_id": "0000",
		"private_key":    string(keyPEM),
		"client_email":   "dns@example-project.iam.gserviceaccount.com",
		"token_uri":      "https://oauth2.googleapis.com/token",
	})
	require.NoError(t, err)
	saFile := filepath.Join(t.TempDir(), "sa.json")
	require.NoError(t, os.WriteFile(saFile, sa, 0o600))

	unsetEnv(t, "GCE_SERVICE_ACCOUNT", "GCE_IMPERSONATE_SERVICE_ACCOUNT")
	t.Setenv("GCE_PROJECT", "example-project")
	t.Setenv("GCE_SERVICE_ACCOUNT_FILE", saFile)

	// Construction parses the key file only; no token is fetched.
	p, err := NewProvider(ProviderGCloud)
	require.NoError(t, err)
	assert.NotNil(t, p)
}
