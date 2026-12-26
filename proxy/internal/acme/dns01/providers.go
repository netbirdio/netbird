package dns01

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/providers/dns/gcloud"
	"github.com/go-acme/lego/v4/providers/dns/route53"
)

// ProviderName identifies a supported DNS provider.
type ProviderName string

const (
	// ProviderCloudflare is Cloudflare DNS.
	ProviderCloudflare ProviderName = "cloudflare"
	// ProviderRoute53 is AWS Route 53.
	ProviderRoute53 ProviderName = "route53"
	// ProviderGCloud is Google Cloud DNS.
	ProviderGCloud ProviderName = "gcloud"
)

// providerFactories lists the providers explicitly, rather than through
// lego's by-name lookup, which would link every provider lego ships into the
// binary. Each factory takes credentials where the lego provider looks for
// them: lego's environment variables, plus the platform's default
// credentials where the provider supports them, such as the AWS SDK default
// chain for Route 53 (environment, shared config and profiles, web
// identity, IAM role).
var providerFactories = map[ProviderName]func() (challenge.Provider, error){
	ProviderCloudflare: func() (challenge.Provider, error) {
		p, err := cloudflare.NewDNSProvider()
		if err != nil {
			return nil, err
		}
		return p, nil
	},
	ProviderRoute53: func() (challenge.Provider, error) {
		if err := checkAWSCredentials(); err != nil {
			return nil, err
		}
		p, err := route53.NewDNSProvider()
		if err != nil {
			return nil, err
		}
		return p, nil
	},
	ProviderGCloud: func() (challenge.Provider, error) {
		p, err := gcloud.NewDNSProvider()
		if err != nil {
			return nil, err
		}
		return p, nil
	},
}

// awsCredentialsTimeout bounds the credential lookup, which may query the
// EC2 instance metadata service or a container credentials endpoint.
const awsCredentialsTimeout = 10 * time.Second

// checkAWSCredentials resolves credentials through the AWS SDK's default
// chain, the same chain lego's route53 provider loads its configuration from,
// so missing credentials fail at startup rather than at the first order. An
// AWS_ASSUME_ROLE_ARN role is assumed by lego with these base credentials.
func checkAWSCredentials() error {
	ctx, cancel := context.WithTimeout(context.Background(), awsCredentialsTimeout)
	defer cancel()

	cfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return fmt.Errorf("load AWS configuration: %w", err)
	}
	if cfg.Credentials == nil {
		return errors.New(missingAWSCredentials)
	}
	if _, err := cfg.Credentials.Retrieve(ctx); err != nil {
		return fmt.Errorf("%s: %w", missingAWSCredentials, err)
	}
	return nil
}

const missingAWSCredentials = "no AWS credentials found: set AWS_ACCESS_KEY_ID and " +
	"AWS_SECRET_ACCESS_KEY, a shared credentials file or AWS_PROFILE, or run with an IAM role"

// SupportedProviders returns the names accepted by NewProvider, sorted.
func SupportedProviders() []ProviderName {
	names := make([]ProviderName, 0, len(providerFactories))
	for name := range providerFactories {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// ParseProviderName normalizes a configured provider name and checks that it
// is supported.
func ParseProviderName(s string) (ProviderName, error) {
	name := ProviderName(strings.ToLower(strings.TrimSpace(s)))
	if name == "" {
		return "", fmt.Errorf("no DNS provider configured, supported: %s", supportedList())
	}
	if _, ok := providerFactories[name]; !ok {
		return "", fmt.Errorf("unknown DNS provider %q, supported: %s", s, supportedList())
	}
	return name, nil
}

// NewProvider builds the named provider from its environment variables.
func NewProvider(name ProviderName) (challenge.Provider, error) {
	factory, ok := providerFactories[name]
	if !ok {
		return nil, fmt.Errorf("unknown DNS provider %q, supported: %s", name, supportedList())
	}
	p, err := factory()
	if err != nil {
		return nil, fmt.Errorf("configure DNS provider %q: %w", name, err)
	}
	return p, nil
}

func supportedList() string {
	names := SupportedProviders()
	parts := make([]string, len(names))
	for i, n := range names {
		parts[i] = string(n)
	}
	return strings.Join(parts, ", ")
}
