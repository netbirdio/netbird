package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/acme"

	"github.com/netbirdio/netbird/shared/externalipmap"
	"github.com/netbirdio/netbird/shared/management/domain"
	"github.com/netbirdio/netbird/shared/profiling"

	"github.com/netbirdio/netbird/client/embed"
	"github.com/netbirdio/netbird/proxy"
	nbacme "github.com/netbirdio/netbird/proxy/internal/acme"
	"github.com/netbirdio/netbird/proxy/internal/auth"
	"github.com/netbirdio/netbird/proxy/internal/ratelimit"
	"github.com/netbirdio/netbird/trustedproxy"
	"github.com/netbirdio/netbird/util"
)

const (
	// envPreallocatedBuffers caps the per-tunnel buffer pool. Zero (unset)
	// keeps the upstream uncapped default.
	envPreallocatedBuffers = "NB_PROXY_PREALLOCATED_BUFFERS"
	// envMaxBatchSize overrides the per-tunnel batch size, which controls
	// how many buffers each receive/TUN worker eagerly allocates. Zero
	// (unset) keeps the platform default.
	envMaxBatchSize = "NB_PROXY_MAX_BATCH_SIZE"

	applicationName = "proxy"
)

const DefaultManagementURL = "https://api.netbird.io:443"

// envProxyToken is the environment variable name for the proxy access token.
//
//nolint:gosec
const envProxyToken = "NB_PROXY_TOKEN"

var (
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = "unknown"
	GoVersion = "unknown"
)

var (
	logLevel              string
	debugLogs             bool
	mgmtAddr              string
	addr                  string
	proxyDomain           string
	maxDialTimeout        time.Duration
	maxSessionIdleTimeout time.Duration
	certDir               string
	acmeCerts             bool
	acmeAddr              string
	acmeDir               string
	acmeEABKID            string
	acmeEABHMACKey        string
	acmeChallengeType     string
	acmeDNSProvider       string
	acmeDNSResolvers      []string
	acmeDNSWildcard       bool
	acmeDNSFollowCNAME    bool
	debugEndpoint         bool
	debugEndpointAddr     string
	healthAddr            string
	forwardedProto        string
	trustedProxies        string
	certFile              string
	certKeyFile           string
	certLockMethod        string
	wildcardCertDir       string
	wgPort                uint16
	externalIPMap         []string
	proxyProtocol         bool
	preSharedKey          string
	supportsCustomPorts   bool
	requireSubdomain      bool
	private               bool
	geoDataDir            string
	crowdsecAPIURL        string
	crowdsecAPIKey        string
	appsecURL             string
	appsecTimeout         time.Duration
	appsecMaxBodyBytes    int64
	captureBudgetBytes    int64
	appsecMaxConcurrent   int
	credentialLimits      proxy.CredentialRateLimits
	sourceLimits          = proxy.DefaultSourceRateLimits()
	sourceLimitMode       string
)

var rootCmd = &cobra.Command{
	Use:          "proxy",
	Short:        "NetBird reverse proxy server",
	Long:         "NetBird reverse proxy server for proxying traffic to NetBird networks.",
	Version:      Version,
	SilenceUsage: true,
	RunE:         runServer,
}

func init() {
	rootCmd.PersistentFlags().StringVar(&logLevel, "log-level", envStringOrDefault("NB_PROXY_LOG_LEVEL", "info"), "Log level: panic, fatal, error, warn, info, debug, trace")
	rootCmd.PersistentFlags().BoolVar(&debugLogs, "debug", envBoolOrDefault("NB_PROXY_DEBUG_LOGS", false), "Enable debug logs")
	_ = rootCmd.PersistentFlags().MarkDeprecated("debug", "use --log-level instead")
	rootCmd.Flags().StringVar(&mgmtAddr, "mgmt", envStringOrDefault("NB_PROXY_MANAGEMENT_ADDRESS", DefaultManagementURL), "Management address to connect to")
	rootCmd.Flags().StringVar(&addr, "addr", envStringOrDefault("NB_PROXY_ADDRESS", ":443"), "Reverse proxy address to listen on")
	rootCmd.Flags().StringVar(&proxyDomain, "domain", envStringOrDefault("NB_PROXY_DOMAIN", ""), "The Domain at which this proxy will be reached. e.g., netbird.example.com")
	rootCmd.Flags().StringVar(&certDir, "cert-dir", envStringOrDefault("NB_PROXY_CERTIFICATE_DIRECTORY", "./certs"), "Directory to store certificates")
	rootCmd.Flags().BoolVar(&acmeCerts, "acme-certs", envBoolOrDefault("NB_PROXY_ACME_CERTIFICATES", false), "Generate ACME certificates automatically")
	rootCmd.Flags().StringVar(&acmeAddr, "acme-addr", envStringOrDefault("NB_PROXY_ACME_ADDRESS", ":80"), "HTTP address for ACME HTTP-01 challenges (only used when acme-challenge-type is http-01)")
	rootCmd.Flags().StringVar(&acmeDir, "acme-dir", envStringOrDefault("NB_PROXY_ACME_DIRECTORY", acme.LetsEncryptURL), "URL of ACME challenge directory")
	rootCmd.Flags().StringVar(&acmeEABKID, "acme-eab-kid", envStringOrDefault("NB_PROXY_ACME_EAB_KID", ""), "ACME EAB KID for account registration")
	rootCmd.Flags().StringVar(&acmeEABHMACKey, "acme-eab-hmac-key", envStringOrDefault("NB_PROXY_ACME_EAB_HMAC_KEY", ""), "ACME EAB HMAC key for account registration")
	rootCmd.Flags().StringVar(&acmeChallengeType, "acme-challenge-type", envStringOrDefault("NB_PROXY_ACME_CHALLENGE_TYPE", "tls-alpn-01"), "ACME challenge type: tls-alpn-01 (default, port 443 only), http-01 (requires port 80) or dns-01 (requires --acme-dns-provider)")
	rootCmd.Flags().StringVar(&acmeDNSProvider, "acme-dns-provider", envStringOrDefault("NB_PROXY_ACME_DNS_PROVIDER", ""), "DNS provider for the dns-01 challenge: cloudflare, route53 or gcloud. Credentials are read from the provider's own environment variables")
	rootCmd.Flags().StringSliceVar(&acmeDNSResolvers, "acme-dns-resolvers", envStringSliceOrDefault("NB_PROXY_ACME_DNS_RESOLVERS", nil), "Comma-separated recursive DNS resolvers (host or host:port) used to check dns-01 record propagation (default: system resolvers)")
	rootCmd.Flags().BoolVar(&acmeDNSWildcard, "acme-dns-wildcard", envBoolOrDefault("NB_PROXY_ACME_DNS_WILDCARD", true), "With dns-01, cover each service domain with a wildcard certificate for its parent domain, shared by sibling services. Set to false for one certificate per service domain")
	rootCmd.Flags().BoolVar(&acmeDNSFollowCNAME, "acme-dns-follow-cname", envBoolOrDefault("NB_PROXY_ACME_DNS_FOLLOW_CNAME", false), "With dns-01, follow a CNAME at each _acme-challenge name and publish the challenge record at its target. Each challenge name needs its own explicit CNAME")
	rootCmd.Flags().BoolVar(&debugEndpoint, "debug-endpoint", envBoolOrDefault("NB_PROXY_DEBUG_ENDPOINT", false), "Enable debug HTTP endpoint")
	rootCmd.Flags().StringVar(&debugEndpointAddr, "debug-endpoint-addr", envStringOrDefault("NB_PROXY_DEBUG_ENDPOINT_ADDRESS", "localhost:8444"), "Address for the debug HTTP endpoint")
	rootCmd.Flags().StringVar(&healthAddr, "health-addr", envStringOrDefault("NB_PROXY_HEALTH_ADDRESS", "localhost:8080"), "Address for the health probe endpoint (liveness/readiness/startup)")
	rootCmd.Flags().StringVar(&forwardedProto, "forwarded-proto", envStringOrDefault("NB_PROXY_FORWARDED_PROTO", "auto"), "X-Forwarded-Proto value for backends: auto, http, or https")
	rootCmd.Flags().StringVar(&trustedProxies, "trusted-proxies", envStringOrDefault("NB_PROXY_TRUSTED_PROXIES", ""), "Comma-separated list of trusted upstream proxy CIDR ranges (e.g. '10.0.0.0/8,192.168.1.1')")
	rootCmd.Flags().StringVar(&certFile, "cert-file", envStringOrDefault("NB_PROXY_CERTIFICATE_FILE", "tls.crt"), "TLS certificate filename within the certificate directory")
	rootCmd.Flags().StringVar(&certKeyFile, "cert-key-file", envStringOrDefault("NB_PROXY_CERTIFICATE_KEY_FILE", "tls.key"), "TLS certificate key filename within the certificate directory")
	rootCmd.Flags().StringVar(&certLockMethod, "cert-lock-method", envStringOrDefault("NB_PROXY_CERT_LOCK_METHOD", "auto"), "Certificate lock method for cross-replica coordination: auto, flock, or k8s-lease")
	rootCmd.Flags().StringVar(&wildcardCertDir, "wildcard-cert-dir", envStringOrDefault("NB_PROXY_WILDCARD_CERT_DIR", ""), "Directory containing wildcard certificate pairs (<name>.crt/<name>.key). Wildcard patterns are extracted from SANs automatically")
	rootCmd.Flags().Uint16Var(&wgPort, "wg-port", envUint16OrDefault("NB_PROXY_WG_PORT", 0), "WireGuard listen port (0 = random). Fixed port only works with single-account deployments")
	rootCmd.Flags().StringSliceVar(&externalIPMap, "external-ip-map", envStringSliceOrDefault("NB_PROXY_EXTERNAL_IP_MAP", nil), "Comma-separated external IPs to advertise as ICE candidates, as IP or IP/internal-IP-or-interface (e.g. '203.0.113.5/10.0.0.5'). Requires a fixed --wg-port forwarded on the NAT")
	rootCmd.Flags().BoolVar(&proxyProtocol, "proxy-protocol", envBoolOrDefault("NB_PROXY_PROXY_PROTOCOL", false), "Enable PROXY protocol on TCP listeners to preserve client IPs behind L4 proxies")
	rootCmd.Flags().StringVar(&preSharedKey, "preshared-key", envStringOrDefault("NB_PROXY_PRESHARED_KEY", ""), "Define a pre-shared key for the tunnel between proxy and peers")
	rootCmd.Flags().BoolVar(&supportsCustomPorts, "supports-custom-ports", envBoolOrDefault("NB_PROXY_SUPPORTS_CUSTOM_PORTS", true), "Whether the proxy can bind arbitrary ports for UDP/TCP passthrough")
	rootCmd.Flags().BoolVar(&requireSubdomain, "require-subdomain", envBoolOrDefault("NB_PROXY_REQUIRE_SUBDOMAIN", false), "Require a subdomain label in front of the cluster domain")
	rootCmd.Flags().BoolVar(&private, "private", envBoolOrDefault("NB_PROXY_PRIVATE", false), "Enable private services accessible with NetBird-Only authentication mode.")
	_ = rootCmd.Flags().MarkHidden("private")
	rootCmd.Flags().DurationVar(&maxDialTimeout, "max-dial-timeout", envDurationOrDefault("NB_PROXY_MAX_DIAL_TIMEOUT", 0), "Cap per-service backend dial timeout (0 = no cap)")
	rootCmd.Flags().DurationVar(&maxSessionIdleTimeout, "max-session-idle-timeout", envDurationOrDefault("NB_PROXY_MAX_SESSION_IDLE_TIMEOUT", 0), "Cap per-service session idle timeout (0 = no cap)")
	rootCmd.Flags().StringVar(&geoDataDir, "geo-data-dir", envStringOrDefault("NB_PROXY_GEO_DATA_DIR", "/var/lib/netbird/geolocation"), "Directory for the GeoLite2 MMDB file (auto-downloaded if missing)")
	rootCmd.Flags().StringVar(&crowdsecAPIURL, "crowdsec-api-url", envStringOrDefault("NB_PROXY_CROWDSEC_API_URL", ""), "CrowdSec LAPI URL for IP reputation checks")
	rootCmd.Flags().StringVar(&crowdsecAPIKey, "crowdsec-api-key", envStringOrDefault("NB_PROXY_CROWDSEC_API_KEY", ""), "CrowdSec bouncer API key")
	rootCmd.Flags().StringVar(&appsecURL, "crowdsec-appsec-url", envStringOrDefault("NB_PROXY_CROWDSEC_APPSEC_URL", ""), "CrowdSec AppSec (WAF) endpoint for HTTP request inspection, e.g. http://127.0.0.1:7422/ (reuses the bouncer API key)")
	rootCmd.Flags().DurationVar(&appsecTimeout, "crowdsec-appsec-timeout", envDurationOrDefault("NB_PROXY_CROWDSEC_APPSEC_TIMEOUT", 0), "Timeout for a single AppSec inspection call (0 = 200ms)")
	rootCmd.Flags().IntVar(&appsecMaxConcurrent, "crowdsec-appsec-max-concurrent", envIntOrDefault("NB_PROXY_CROWDSEC_APPSEC_MAX_CONCURRENT", 0), "Cap on AppSec inspections in flight; further requests are denied in enforce mode rather than queued (0 = 256, negative = no cap)")
	rootCmd.Flags().Int64Var(&captureBudgetBytes, "capture-budget-bytes", envInt64OrDefault("NB_PROXY_CAPTURE_BUDGET_BYTES", 0), "Total in-flight request-body buffering across the proxy, shared by AppSec inspection and agent-network capture (0 or negative = 256MiB)")
	rootCmd.Flags().Int64Var(&appsecMaxBodyBytes, "crowdsec-appsec-max-body-bytes", envInt64OrDefault("NB_PROXY_CROWDSEC_APPSEC_MAX_BODY_BYTES", 0), "Cap on the request body mirrored to AppSec (0 = 64KiB, negative = headers and URI only)")
	addCredentialLimitFlags()
	addSourceLimitFlags()
}

// addSourceLimitFlags registers the instance-wide per-source limits. Zero
// disables an individual check.
func addSourceLimitFlags() {
	f := rootCmd.Flags()
	d := proxy.DefaultSourceRateLimits()
	f.StringVar(&sourceLimitMode, "ratelimit-mode", envStringOrDefault("NB_PROXY_RATELIMIT_MODE", string(d.Mode)), "Instance-wide per-source rate limiting: off, observe (report only) or enforce")
	f.Float64Var(&sourceLimits.ConnRate, "ratelimit-conn-rate", envFloatOrDefault("NB_PROXY_RATELIMIT_CONN_RATE", d.ConnRate), "New connections per second one source may open (0 = unlimited)")
	f.IntVar(&sourceLimits.ConnBurst, "ratelimit-conn-burst", envIntOrDefault("NB_PROXY_RATELIMIT_CONN_BURST", d.ConnBurst), "New connections one source may open at once")
	f.IntVar(&sourceLimits.MaxConnsPerSource, "ratelimit-max-conns", envIntOrDefault("NB_PROXY_RATELIMIT_MAX_CONNS", d.MaxConnsPerSource), "Concurrent connections one source may hold (0 = unlimited)")
	f.Float64Var(&sourceLimits.RequestRate, "ratelimit-request-rate", envFloatOrDefault("NB_PROXY_RATELIMIT_REQUEST_RATE", d.RequestRate), "HTTP requests per second one source may send across all services (0 = unlimited)")
	f.IntVar(&sourceLimits.RequestBurst, "ratelimit-request-burst", envIntOrDefault("NB_PROXY_RATELIMIT_REQUEST_BURST", d.RequestBurst), "HTTP requests one source may send at once")
	f.IntVar(&sourceLimits.MissLimit, "ratelimit-miss-limit", envIntOrDefault("NB_PROXY_RATELIMIT_MISS_LIMIT", d.MissLimit), "Unknown hosts, refused access checks and failed credentials within --ratelimit-miss-window that block a source (0 = never block)")
	f.DurationVar(&sourceLimits.MissWindow, "ratelimit-miss-window", envDurationOrDefault("NB_PROXY_RATELIMIT_MISS_WINDOW", d.MissWindow), "Rolling window for counting misses and distinct hostnames per source")
	f.DurationVar(&sourceLimits.BlockDuration, "ratelimit-block-duration", envDurationOrDefault("NB_PROXY_RATELIMIT_BLOCK_DURATION", d.BlockDuration), "How long a source that reached --ratelimit-miss-limit is refused on every service")
	f.IntVar(&sourceLimits.MaxHostsPerWindow, "ratelimit-max-hosts", envIntOrDefault("NB_PROXY_RATELIMIT_MAX_HOSTS", d.MaxHostsPerWindow), "Distinct hostnames one source may request within --ratelimit-miss-window (0 = unlimited)")
	f.IntVar(&sourceLimits.MaxSources, "ratelimit-max-sources", envIntOrDefault("NB_PROXY_RATELIMIT_MAX_SOURCES", d.MaxSources), "Maximum client sources tracked at once")
}

// addCredentialLimitFlags registers the per-service credential guessing limits.
// Zero keeps the built-in default for that limit.
func addCredentialLimitFlags() {
	f := rootCmd.Flags()
	form, header := auth.DefaultCredentialLimits(), auth.DefaultHeaderLimits()
	f.IntVar(&credentialLimits.FailureLimit, "auth-failure-limit", envIntOrDefault("NB_PROXY_AUTH_FAILURE_LIMIT", 0), fmt.Sprintf("Rejected PIN, password or header credentials one source may submit to a service within --auth-failure-window before it is blocked (0 = default %d)", form.FailureLimit))
	f.DurationVar(&credentialLimits.FailureWindow, "auth-failure-window", envDurationOrDefault("NB_PROXY_AUTH_FAILURE_WINDOW", 0), fmt.Sprintf("Rolling window for counting rejected credentials per source (0 = default %s)", form.FailureWindow))
	f.DurationVar(&credentialLimits.BlockDuration, "auth-block-duration", envDurationOrDefault("NB_PROXY_AUTH_BLOCK_DURATION", 0), fmt.Sprintf("How long a source that reached --auth-failure-limit is blocked from a service (0 = default %s)", form.BlockDuration))
	f.DurationVar(&credentialLimits.FormCheckInterval, "auth-form-check-interval", envDurationOrDefault("NB_PROXY_AUTH_FORM_CHECK_INTERVAL", 0), fmt.Sprintf("Interval at which a service's PIN and password check budget gains one check (0 = default %s)", form.CheckInterval))
	f.IntVar(&credentialLimits.FormCheckBurst, "auth-form-check-burst", envIntOrDefault("NB_PROXY_AUTH_FORM_CHECK_BURST", 0), fmt.Sprintf("Size of a service's PIN and password check budget (0 = default %d)", form.CheckBurst))
	f.DurationVar(&credentialLimits.HeaderCheckInterval, "auth-header-check-interval", envDurationOrDefault("NB_PROXY_AUTH_HEADER_CHECK_INTERVAL", 0), fmt.Sprintf("Interval at which a service's header credential check budget gains one check (0 = default %s)", header.CheckInterval))
	f.IntVar(&credentialLimits.HeaderCheckBurst, "auth-header-check-burst", envIntOrDefault("NB_PROXY_AUTH_HEADER_CHECK_BURST", 0), fmt.Sprintf("Size of a service's header credential check budget (0 = default %d)", header.CheckBurst))
}

// Execute runs the root command.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

// SetVersionInfo sets version information for the CLI.
func SetVersionInfo(version, commit, buildDate, goVersion string) {
	Version = version
	Commit = commit
	BuildDate = buildDate
	GoVersion = goVersion
	rootCmd.Version = version
	rootCmd.SetVersionTemplate("Version: {{.Version}}, Commit: " + Commit + ", BuildDate: " + BuildDate + ", Go: " + GoVersion + "\n")
}

func runServer(cmd *cobra.Command, args []string) error {
	proxyToken := os.Getenv(envProxyToken)
	if proxyToken == "" {
		return fmt.Errorf("proxy token is required: set %s environment variable", envProxyToken)
	}

	level := logLevel
	if debugLogs {
		level = "debug"
	}
	logger := log.New()

	_ = util.InitLogger(logger, level, util.LogConsole)

	logger.Infof("configured log level: %s", level)

	stopProfiling := profiling.Start(applicationName)
	defer stopProfiling()

	var wgPool, wgBatch uint64
	var perf embed.Performance
	if raw := os.Getenv(envPreallocatedBuffers); raw != "" {
		n, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return fmt.Errorf("invalid %s %q: %w", envPreallocatedBuffers, raw, err)
		}
		wgPool = n
		v := uint32(n)
		perf.PreallocatedBuffersPerPool = &v
		logger.Infof("tunnel preallocated buffers per pool: %d", n)
	}
	if raw := os.Getenv(envMaxBatchSize); raw != "" {
		n, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return fmt.Errorf("invalid %s %q: %w", envMaxBatchSize, raw, err)
		}
		wgBatch = n
		v := uint32(n)
		perf.MaxBatchSize = &v
		logger.Infof("tunnel max batch size override: %d", n)
	}
	if wgPool > 0 {
		// Each bind recv goroutine (IPv4 + IPv6 + ICE relay) plus
		// RoutineReadFromTUN eagerly reserves `batch` message buffers for
		// the lifetime of the Device. A pool cap below that floor blocks
		// the receive pipeline at startup.
		batch := wgBatch
		if batch == 0 {
			batch = 128
		}
		const recvGoroutines = 4
		floor := batch * recvGoroutines
		if wgPool < floor {
			logger.Warnf("%s=%d is below the eager-allocation floor (~%d for batch=%d); startup may deadlock",
				envPreallocatedBuffers, wgPool, floor, batch)
		}
	}

	switch forwardedProto {
	case "auto", "http", "https":
	default:
		return fmt.Errorf("invalid --forwarded-proto value %q: must be auto, http, or https", forwardedProto)
	}

	_, err := domain.ValidateDomains([]string{proxyDomain})
	if err != nil {
		return fmt.Errorf("invalid domain value %q: %w", proxyDomain, err)
	}

	mode, err := ratelimit.ParseMode(sourceLimitMode)
	if err != nil {
		return fmt.Errorf("invalid --ratelimit-mode: %w", err)
	}
	sourceLimits.Mode = mode

	parsedTrustedProxies, err := trustedproxy.Parse(trustedProxies)
	if err != nil {
		return fmt.Errorf("invalid --trusted-proxies: %w", err)
	}

	for i := range externalIPMap {
		externalIPMap[i] = strings.TrimSpace(externalIPMap[i])
	}
	if err := externalipmap.Validate(externalIPMap); err != nil {
		return fmt.Errorf("invalid --external-ip-map: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	srv := proxy.New(ctx, serverConfig(logger, proxyToken, parsedTrustedProxies, perf))

	return srv.ListenAndServe(ctx, addr)
}

// serverConfig maps the parsed flags and environment onto the proxy config.
// Kept separate from runServer so registering a new flag does not grow the
// startup path.
func serverConfig(logger *log.Logger, proxyToken string, trustedProxyList *trustedproxy.List, perf embed.Performance) proxy.Config {
	return proxy.Config{
		ListenAddr:                   addr,
		Logger:                       logger,
		Version:                      Version,
		ManagementAddress:            mgmtAddr,
		ProxyURL:                     proxyDomain,
		ProxyToken:                   proxyToken,
		CertificateDirectory:         certDir,
		CertificateFile:              certFile,
		CertificateKeyFile:           certKeyFile,
		GenerateACMECertificates:     acmeCerts,
		ACMEChallengeAddress:         acmeAddr,
		ACMEDirectory:                acmeDir,
		ACMEEABKID:                   acmeEABKID,
		ACMEEABHMACKey:               acmeEABHMACKey,
		ACMEChallengeType:            acmeChallengeType,
		ACMEDNSProvider:              acmeDNSProvider,
		ACMEDNSResolvers:             acmeDNSResolvers,
		ACMEDNSWildcard:              acmeDNSWildcard,
		ACMEDNSFollowCNAME:           acmeDNSFollowCNAME,
		DebugEndpointEnabled:         debugEndpoint,
		DebugEndpointAddress:         debugEndpointAddr,
		HealthAddr:                   healthAddr,
		ForwardedProto:               forwardedProto,
		TrustedProxies:               trustedProxyList,
		CertLockMethod:               nbacme.CertLockMethod(certLockMethod),
		WildcardCertDir:              wildcardCertDir,
		WireguardPort:                wgPort,
		NATExternalIPs:               externalIPMap,
		Performance:                  perf,
		ProxyProtocol:                proxyProtocol,
		PreSharedKey:                 preSharedKey,
		SupportsCustomPorts:          supportsCustomPorts,
		RequireSubdomain:             requireSubdomain,
		Private:                      private,
		MaxDialTimeout:               maxDialTimeout,
		MaxSessionIdleTimeout:        maxSessionIdleTimeout,
		MappingBatchWatchdog:         envDurationOrDefault("NB_PROXY_MAPPING_BATCH_WATCHDOG", 0),
		GeoDataDir:                   geoDataDir,
		CrowdSecAPIURL:               crowdsecAPIURL,
		CrowdSecAPIKey:               crowdsecAPIKey,
		CrowdSecAppSecURL:            appsecURL,
		CrowdSecAppSecTimeout:        appsecTimeout,
		CrowdSecAppSecMaxBodyBytes:   appsecMaxBodyBytes,
		CrowdSecAppSecMaxConcurrent:  appsecMaxConcurrent,
		MiddlewareCaptureBudgetBytes: captureBudgetBytes,
		CredentialRateLimits:         credentialLimits,
		SourceRateLimits:             sourceLimits,
	}
}

func envBoolOrDefault(key string, def bool) bool {
	v, exists := os.LookupEnv(key)
	if !exists || v == "" {
		return def
	}
	parsed, err := strconv.ParseBool(v)
	if err != nil {
		log.Warnf("parse %s=%q: %v, using default %v", key, v, err, def)
		return def
	}
	return parsed
}

func envStringOrDefault(key string, def string) string {
	v, exists := os.LookupEnv(key)
	if !exists {
		return def
	}
	return v
}

func envStringSliceOrDefault(key string, def []string) []string {
	v, exists := os.LookupEnv(key)
	if !exists || v == "" {
		return def
	}
	return strings.Split(v, ",")
}

func envUint16OrDefault(key string, def uint16) uint16 {
	v, exists := os.LookupEnv(key)
	if !exists {
		return def
	}
	parsed, err := strconv.ParseUint(v, 10, 16)
	if err != nil {
		log.Warnf("parse %s=%q: %v, using default %d", key, v, err, def)
		return def
	}
	return uint16(parsed)
}

func envInt64OrDefault(key string, def int64) int64 {
	v, exists := os.LookupEnv(key)
	if !exists || v == "" {
		return def
	}
	parsed, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		log.Warnf("parse %s=%q: %v, using default %d", key, v, err, def)
		return def
	}
	return parsed
}

// envIntOrDefault parses at the platform int size, so a value that does not fit
// falls back to the default instead of wrapping on 32-bit builds.
func envIntOrDefault(key string, def int) int {
	v, exists := os.LookupEnv(key)
	if !exists || v == "" {
		return def
	}
	parsed, err := strconv.Atoi(v)
	if err != nil {
		log.Warnf("parse %s=%q: %v, using default %d", key, v, err, def)
		return def
	}
	return parsed
}

func envFloatOrDefault(key string, def float64) float64 {
	v, exists := os.LookupEnv(key)
	if !exists || v == "" {
		return def
	}
	parsed, err := strconv.ParseFloat(v, 64)
	if err != nil {
		log.Warnf("parse %s=%q: %v, using default %v", key, v, err, def)
		return def
	}
	return parsed
}

func envDurationOrDefault(key string, def time.Duration) time.Duration {
	v, exists := os.LookupEnv(key)
	if !exists || v == "" {
		return def
	}
	parsed, err := time.ParseDuration(v)
	if err != nil {
		log.Warnf("parse %s=%q: %v, using default %s", key, v, err, def)
		return def
	}
	return parsed
}
