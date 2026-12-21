// Package dns01 obtains certificates through the ACME DNS-01 challenge using
// lego, for proxies that are not reachable from the CA or need wildcards.
package dns01

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	legodns01 "github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
	log "github.com/sirupsen/logrus"
)

const (
	userAgent = "netbird-proxy"

	accountDoesNotExist = "urn:ietf:params:acme:error:accountDoesNotExist"

	// envDisableCNAMESupport is lego's only switch for following CNAME
	// records at _acme-challenge names. lego reads it on every challenge.
	envDisableCNAMESupport = "LEGO_DISABLE_CNAME_SUPPORT"
)

// Config configures an Issuer.
type Config struct {
	// CertDir holds the ACME account key.
	CertDir string
	// DirectoryURL is the ACME directory. Empty means Let's Encrypt.
	DirectoryURL string
	// EABKID and EABHMACKey are optional External Account Binding
	// credentials; both must be set for EAB to be used.
	EABKID     string
	EABHMACKey string
	// Provider is the DNS provider that publishes the challenge records.
	Provider ProviderName
	// Resolvers are recursive resolvers (host or host:port) used to check
	// that challenge records have propagated. Empty uses the system ones.
	Resolvers []string
	// FollowCNAME makes lego follow a CNAME at _acme-challenge.<name> and
	// write the challenge record at its target.
	FollowCNAME bool
	// Logger receives the issuer's and lego's log output.
	Logger *log.Logger
}

// option adjusts an Issuer for tests that run against a local CA.
type option func(*Issuer)

// withChallengeProvider replaces the provider built from Config.Provider.
func withChallengeProvider(p challenge.Provider) option {
	return func(i *Issuer) { i.provider = p }
}

// withChallengeOptions appends lego DNS-01 challenge options.
func withChallengeOptions(opts ...legodns01.ChallengeOption) option {
	return func(i *Issuer) { i.challengeOpts = append(i.challengeOpts, opts...) }
}

// withHTTPClient replaces the HTTP client used to talk to the CA.
func withHTTPClient(c *http.Client) option {
	return func(i *Issuer) { i.httpClient = c }
}

// Issuer obtains certificates from an ACME CA through the DNS-01 challenge.
// The ACME account is resolved or registered on the first Obtain, so a CA
// outage does not prevent the proxy from starting.
type Issuer struct {
	directoryURL  string
	eabKID        string
	eabHMACKey    string
	user          *acmeUser
	provider      challenge.Provider
	challengeOpts []legodns01.ChallengeOption
	httpClient    *http.Client
	logger        *log.Logger

	// mu serializes client setup; client is nil until setup succeeded.
	mu     sync.Mutex
	client *lego.Client
}

// NewIssuer validates cfg, builds the DNS provider and loads or creates the
// account key. It does not contact the CA.
func NewIssuer(cfg Config, opts ...option) (*Issuer, error) {
	logger := cfg.Logger
	if logger == nil {
		logger = log.StandardLogger()
	}
	routeLegoLog(logger)

	if cfg.CertDir == "" {
		return nil, errors.New("certificate directory is required for the ACME account key")
	}

	i := &Issuer{
		directoryURL: cfg.DirectoryURL,
		logger:       logger,
	}
	if i.directoryURL == "" {
		i.directoryURL = lego.LEDirectoryProduction
	}
	for _, opt := range opts {
		opt(i)
	}

	if cfg.EABKID != "" && cfg.EABHMACKey != "" {
		if err := checkEABKey(cfg.EABHMACKey); err != nil {
			return nil, err
		}
		i.eabKID = cfg.EABKID
		i.eabHMACKey = cfg.EABHMACKey
	}

	resolvers, err := parseResolvers(cfg.Resolvers)
	if err != nil {
		return nil, err
	}
	if len(resolvers) > 0 {
		i.challengeOpts = append([]legodns01.ChallengeOption{legodns01.AddRecursiveNameservers(resolvers)}, i.challengeOpts...)
	}

	if i.provider == nil {
		p, err := NewProvider(cfg.Provider)
		if err != nil {
			return nil, err
		}
		i.provider = p
	}

	key, err := loadOrCreateAccountKey(cfg.CertDir)
	if err != nil {
		return nil, fmt.Errorf("load ACME account key: %w", err)
	}
	if err := applyCNAMESetting(cfg.FollowCNAME, logger); err != nil {
		return nil, err
	}
	i.user = &acmeUser{key: key}
	return i, nil
}

// Authority returns the ACME directory URL certificates are ordered from.
func (i *Issuer) Authority() string {
	return i.directoryURL
}

// applyCNAMESetting sets lego's process-wide CNAME switch from follow, which
// comes from --acme-dns-follow-cname and wins over the environment.
func applyCNAMESetting(follow bool, logger *log.Logger) error {
	disable := strconv.FormatBool(!follow)
	if current, ok := os.LookupEnv(envDisableCNAMESupport); ok && current != "" {
		parsed, err := strconv.ParseBool(current)
		if err != nil || parsed == follow {
			logger.Warnf("%s=%q is ignored: --acme-dns-follow-cname=%t takes precedence, setting %s=%s",
				envDisableCNAMESupport, current, follow, envDisableCNAMESupport, disable)
		}
	}
	if err := os.Setenv(envDisableCNAMESupport, disable); err != nil {
		return fmt.Errorf("set %s: %w", envDisableCNAMESupport, err)
	}
	return nil
}

// checkEABKey accepts the base64 URL encodings lego decodes, with or without
// padding, so a bad key fails at startup rather than at registration.
func checkEABKey(key string) error {
	if _, err := base64.RawURLEncoding.DecodeString(key); err == nil {
		return nil
	}
	if _, err := base64.URLEncoding.DecodeString(key); err != nil {
		return fmt.Errorf("decode EAB HMAC key: %w", err)
	}
	return nil
}

// parseResolvers checks each entry is a host or host:port and returns them
// with surrounding space removed.
func parseResolvers(entries []string) ([]string, error) {
	var out []string
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		host, port, err := net.SplitHostPort(entry)
		if err != nil {
			// A bare host, or a bare IPv6 address without brackets.
			host = entry
			if strings.Contains(entry, ":") {
				if _, perr := netip.ParseAddr(entry); perr != nil {
					return nil, fmt.Errorf("invalid DNS resolver %q: %w", raw, err)
				}
			}
		} else if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return nil, fmt.Errorf("invalid port in DNS resolver %q: %w", raw, err)
		}
		if host == "" {
			return nil, fmt.Errorf("invalid DNS resolver %q: missing host", raw)
		}
		out = append(out, entry)
	}
	return out, nil
}

// Obtain orders one certificate for names and returns its private key and
// bundled chain as PEM. lego v4 takes no context: when ctx ends first, Obtain
// returns but the in-flight order cannot be aborted and finishes, or fails,
// in the background with its result discarded.
func (i *Issuer) Obtain(ctx context.Context, names []string) ([]byte, []byte, error) {
	type result struct {
		res *certificate.Resource
		err error
	}
	done := make(chan result, 1)
	go func() {
		res, err := i.obtain(names)
		done <- result{res: res, err: err}
	}()

	select {
	case <-ctx.Done():
		return nil, nil, fmt.Errorf("wait for certificate: %w", ctx.Err())
	case r := <-done:
		if r.err != nil {
			return nil, nil, r.err
		}
		return r.res.PrivateKey, r.res.Certificate, nil
	}
}

func (i *Issuer) obtain(names []string) (*certificate.Resource, error) {
	client, err := i.setupClient()
	if err != nil {
		return nil, err
	}
	res, err := client.Certificate.Obtain(certificate.ObtainRequest{
		Domains: names,
		Bundle:  true,
	})
	if err != nil {
		return nil, singleCause(names, err)
	}
	if res == nil || len(res.PrivateKey) == 0 || len(res.Certificate) == 0 {
		return nil, errors.New("CA returned an empty certificate")
	}
	return res, nil
}

// singleCause unwraps lego's per-domain error list for a one-name order. Its
// message prefixes each cause with the domain, which the cause itself often
// names already, so the caller would see the domain repeated.
func singleCause(names []string, err error) error {
	if len(names) != 1 {
		return err
	}
	multi, ok := err.(interface{ Unwrap() []error })
	if !ok {
		return err
	}
	causes := multi.Unwrap()
	if len(causes) != 1 || causes[0] == nil {
		return err
	}
	return causes[0]
}

// setupClient creates the lego client and resolves or registers the ACME
// account. It runs once successfully; failures are retried on the next call.
func (i *Issuer) setupClient() (*lego.Client, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.client != nil {
		return i.client, nil
	}

	cfg := lego.NewConfig(i.user)
	cfg.CADirURL = i.directoryURL
	cfg.UserAgent = userAgent
	cfg.Certificate.KeyType = certcrypto.EC256
	if i.httpClient != nil {
		cfg.HTTPClient = i.httpClient
	}

	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("create ACME client for %s: %w", i.directoryURL, err)
	}
	if err := client.Challenge.SetDNS01Provider(i.provider, i.challengeOpts...); err != nil {
		return nil, fmt.Errorf("set DNS-01 provider: %w", err)
	}

	reg, err := i.resolveOrRegister(client)
	if err != nil {
		return nil, err
	}
	i.user.registration.Store(reg)
	i.client = client
	return client, nil
}

// resolveOrRegister looks the account up by its key and registers it only
// when the CA does not know it, accepting the CA's terms of service.
func (i *Issuer) resolveOrRegister(client *lego.Client) (*registration.Resource, error) {
	reg, err := client.Registration.ResolveAccountByKey()
	if err == nil {
		i.logger.Debugf("using existing ACME account at %s", i.directoryURL)
		return reg, nil
	}
	var problem *acme.ProblemDetails
	if !errors.As(err, &problem) || problem.Type != accountDoesNotExist {
		return nil, fmt.Errorf("look up ACME account: %w", err)
	}

	if i.eabKID != "" {
		reg, err = client.Registration.RegisterWithExternalAccountBinding(registration.RegisterEABOptions{
			TermsOfServiceAgreed: true,
			Kid:                  i.eabKID,
			HmacEncoded:          i.eabHMACKey,
		})
	} else {
		reg, err = client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	}
	if err != nil {
		return nil, fmt.Errorf("register ACME account: %w", err)
	}
	i.logger.Infof("registered ACME account at %s", i.directoryURL)
	return reg, nil
}
