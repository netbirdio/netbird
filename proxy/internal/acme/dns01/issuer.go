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
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	legodns01 "github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/singleflight"
)

const (
	userAgent = "netbird-proxy"

	accountDoesNotExist = "urn:ietf:params:acme:error:accountDoesNotExist"

	// envDisableCNAMESupport is lego's only switch for following CNAME
	// records at _acme-challenge names. lego reads it on every challenge.
	envDisableCNAMESupport = "LEGO_DISABLE_CNAME_SUPPORT"

	// envCACertificates lists PEM files lego trusts for the CA's own HTTPS
	// certificate instead of the system roots.
	envCACertificates = "LEGO_CA_CERTIFICATES"

	// keptResultMaxAge is long enough for the caller's next retry to collect
	// an unclaimed certificate and short enough that a renewal is never
	// answered with an old one.
	keptResultMaxAge = 6 * time.Hour
)

// Config configures an Issuer.
type Config struct {
	// CertDir holds the ACME account key.
	CertDir string
	// DirectoryURL is the ACME directory. Empty means Let's Encrypt.
	DirectoryURL string
	// EABKID and EABHMACKey are optional External Account Binding
	// credentials; they must be set together or not at all.
	EABKID     string
	EABHMACKey string
	// Provider is the DNS provider that publishes the challenge records.
	Provider ProviderName
	// Resolvers are recursive resolvers (host or host:port) used to check
	// that challenge records have propagated. Empty uses the system ones.
	// lego keeps them process-wide: the last Issuer to place its first order
	// decides them for every issuer in the process.
	Resolvers []string
	// FollowCNAME makes lego follow a CNAME at _acme-challenge.<name> and
	// write the challenge record at its target. lego reads it from the
	// process environment, so the last Issuer built decides it for all.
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

// withOrder replaces the function that places an order with the CA.
func withOrder(order orderFunc) option {
	return func(i *Issuer) { i.order = order }
}

// withClock replaces the clock that ages kept order results.
func withClock(now func() time.Time) option {
	return func(i *Issuer) { i.now = now }
}

// orderFunc places one certificate order for names and waits for its result.
type orderFunc func(names []string) (*certificate.Resource, error)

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
	order         orderFunc
	now           func() time.Time

	// flights shares an order between callers asking for the same names,
	// since lego cannot abort one a caller has stopped waiting for.
	flights singleflight.Group

	// keptMu guards kept, which holds a successful order's result by flight
	// key until an Obtain collects it or it ages out, so a result nobody
	// waited for is not lost. Held across DoChan so no flight slips between.
	keptMu sync.Mutex
	kept   map[string]keptResult

	// mu serializes client setup; client is nil until setup succeeded.
	mu         sync.Mutex
	legoConfig *lego.Config
	client     *lego.Client
}

// keptResult is an order's result and the time the order finished.
type keptResult struct {
	res      *certificate.Resource
	finished time.Time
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

	if (cfg.EABKID == "") != (cfg.EABHMACKey == "") {
		return nil, errors.New("ACME EAB key ID and HMAC key must be set together")
	}

	i := &Issuer{
		directoryURL: cfg.DirectoryURL,
		logger:       logger,
		now:          time.Now,
		kept:         make(map[string]keptResult),
	}
	i.order = i.obtain
	if i.directoryURL == "" {
		i.directoryURL = lego.LEDirectoryProduction
	}
	for _, opt := range opts {
		opt(i)
	}

	if cfg.EABKID != "" {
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

	i.user = &acmeUser{}
	i.legoConfig, err = newLegoConfig(i.user)
	if err != nil {
		return nil, err
	}

	key, err := loadOrCreateAccountKey(cfg.CertDir)
	if err != nil {
		return nil, fmt.Errorf("load ACME account key: %w", err)
	}
	i.user.key = key
	if err := applyCNAMESetting(cfg.FollowCNAME, logger); err != nil {
		return nil, err
	}
	return i, nil
}

// newLegoConfig returns lego's default configuration for user. lego panics
// when it cannot load a file named in LEGO_CA_CERTIFICATES; that is returned
// as an error, so a bad file fails startup instead of crashing the proxy.
func newLegoConfig(user registration.User) (cfg *lego.Config, err error) {
	defer func() {
		if r := recover(); r != nil {
			cfg, err = nil, fmt.Errorf("load CA certificates from %s: %v", envCACertificates, r)
		}
	}()
	return lego.NewConfig(user), nil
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
		} else if err := checkResolverPort(port); err != nil {
			return nil, fmt.Errorf("invalid port in DNS resolver %q: %w", raw, err)
		}
		if host == "" {
			return nil, fmt.Errorf("invalid DNS resolver %q: missing host", raw)
		}
		out = append(out, entry)
	}
	return out, nil
}

func checkResolverPort(port string) error {
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("port 0 is not allowed")
	}
	return nil
}

// Obtain orders one certificate for names and returns its private key and
// bundled chain as PEM. It starts no order when ctx is already done. lego v4
// takes no context: when ctx ends first, Obtain returns but the order cannot
// be aborted and keeps running in the background. A later Obtain for the
// same names joins that order while it runs, or receives its certificate
// once if it succeeded with nobody waiting, instead of placing a new order.
func (i *Issuer) Obtain(ctx context.Context, names []string) ([]byte, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("wait for certificate: %w", err)
	}
	key := flightKey(names)
	kept, done := i.collectOrJoin(key, names)
	if kept != nil {
		return kept.PrivateKey, kept.Certificate, nil
	}

	select {
	case <-ctx.Done():
		return nil, nil, fmt.Errorf("wait for certificate: %w", ctx.Err())
	case r := <-done:
		if r.Err != nil {
			return nil, nil, r.Err
		}
		res, ok := r.Val.(*certificate.Resource)
		if !ok || res == nil {
			return nil, nil, errors.New("CA returned no certificate")
		}
		i.dropKept(key, res)
		return res.PrivateKey, res.Certificate, nil
	}
}

// collectOrJoin takes the kept result for key, or else starts or joins the
// order for names and returns the channel its result arrives on.
func (i *Issuer) collectOrJoin(key string, names []string) (*certificate.Resource, <-chan singleflight.Result) {
	i.keptMu.Lock()
	defer i.keptMu.Unlock()
	i.dropExpiredKept()
	if k, ok := i.kept[key]; ok {
		delete(i.kept, key)
		return k.res, nil
	}
	return nil, i.flights.DoChan(key, func() (any, error) {
		res, err := i.order(names)
		if err == nil && res != nil {
			finished := i.now()
			i.keptMu.Lock()
			i.kept[key] = keptResult{res: res, finished: finished}
			i.keptMu.Unlock()
		}
		return res, err
	})
}

// dropExpiredKept removes kept results older than keptResultMaxAge. The
// caller holds keptMu.
func (i *Issuer) dropExpiredKept() {
	now := i.now()
	for key, k := range i.kept {
		if now.Sub(k.finished) > keptResultMaxAge {
			delete(i.kept, key)
		}
	}
}

// dropKept forgets res once a waiting caller received it. A different
// result stored under key since then belongs to a later order and stays.
func (i *Issuer) dropKept(key string, res *certificate.Resource) {
	i.keptMu.Lock()
	defer i.keptMu.Unlock()
	if i.kept[key].res == res {
		delete(i.kept, key)
	}
}

// flightKey identifies an order by its names regardless of their order.
func flightKey(names []string) string {
	sorted := slices.Clone(names)
	slices.Sort(sorted)
	return strings.Join(sorted, "\n")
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

	cfg := i.legoConfig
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
