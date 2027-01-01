package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel/metric"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c" //nolint:staticcheck
	"google.golang.org/grpc"

	"github.com/netbirdio/netbird/encryption"
	"github.com/netbirdio/netbird/encryption/certwatch"
	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
	"github.com/netbirdio/netbird/management/server/idp"
	"github.com/netbirdio/netbird/management/server/metrics"
	"github.com/netbirdio/netbird/management/server/store"
	alignedka "github.com/netbirdio/netbird/shared/alignedhb/keepalive"
	"github.com/netbirdio/netbird/shared/lifecycle"
	"github.com/netbirdio/netbird/shared/profiling"
	"github.com/netbirdio/netbird/util/wsproxy"
	wsproxyserver "github.com/netbirdio/netbird/util/wsproxy/server"
	"github.com/netbirdio/netbird/version"
)

const (
	// ManagementLegacyPort is the port that was used before by the Management gRPC server.
	// It is used for backward compatibility now.
	ManagementLegacyPort = 33073
	// DefaultSelfHostedDomain is the default domain used for self-hosted fresh installs.
	DefaultSelfHostedDomain = "netbird.selfhosted"

	// h2cMaxReadFrameSize lowers the advertised HTTP/2 max frame size from Go's
	// 1 MiB default to 16 KiB. Go-based proxies size their per-stream buffer from it.
	h2cMaxReadFrameSize = 16 << 10

	ContainerKeyBaseServer = "baseServer"

	applicationName = "management"

	// shutdownTimeout stays below the 10s that systemd (TimeoutStopSec) and Docker grant
	// before killing the process.
	shutdownTimeout = 9 * time.Second
	grpcStopTimeout = 3 * time.Second
	// shutdownCloseReserve is kept from the release for closing the stores.
	shutdownCloseReserve = 2 * time.Second
	// shutdownIdPReserve is kept from the extension shutdown hooks for stopping the embedded IdP.
	shutdownIdPReserve = 1 * time.Second
)

type Server interface {
	Start(ctx context.Context) error
	Stop() error
	Errors() <-chan error
	GetContainer(key string) (any, bool)
	SetContainer(key string, container any)
}

// BaseServer holds the HTTP server instance.
// Add any additional fields you need, such as database connections, Config, etc.
type BaseServer struct {
	// Config holds the server configuration
	Config *nbconfig.Config
	// container of dependencies, each dependency is identified by a unique string.
	container map[string]any
	// AfterInit is a function that will be called after the server is initialized
	afterInit []func(s *BaseServer)

	disableMetrics              bool
	dnsDomain                   string
	disableGeoliteUpdate        bool
	requireGeoliteUpdate        bool
	userDeleteFromIDPEnabled    bool
	mgmtSingleAccModeDomain     string
	mgmtMetricsPort             int
	mgmtPort                    int
	disableLegacyManagementPort bool
	letsEncryptListenAddress    string
	autoResolveDomains          bool

	proxyAuthClose    func()
	domainCleanupStop func()

	// grpcExtensions holds additional gRPC services, interceptors, and shutdown
	// hooks registered by external modules via RegisterGRPCExtension. Populated
	// during boot (single-threaded), consumed by GRPCServer() and Stop().
	grpcExtensions []GRPCExtension

	listener    net.Listener
	tlsConfig   *tls.Config
	certManager *autocert.Manager
	// certFileTLS and certWatcher serve HttpConfig.CertFile/CertKey to both the
	// gRPC credentials and the HTTPS listener.
	certFileTLS *tls.Config
	certWatcher *certwatch.Watcher
	update      *version.Update
	// certListener serves Let's Encrypt challenges when mgmtPort is not 443.
	certListener net.Listener

	errCh  chan error
	wg     sync.WaitGroup
	cancel context.CancelFunc

	lifecycle.StopHandlers
}

// Config holds the configuration parameters for creating a new server
type Config struct {
	NbConfig                    *nbconfig.Config
	DNSDomain                   string
	MgmtSingleAccModeDomain     string
	MgmtPort                    int
	MgmtMetricsPort             int
	DisableLegacyManagementPort bool
	DisableMetrics              bool
	DisableGeoliteUpdate        bool
	UserDeleteFromIDPEnabled    bool
	AutoResolveDomains          bool
	TLSConfig                   *tls.Config
	// LetsEncryptListenAddress is the separate Let's Encrypt challenge listener
	// used when MgmtPort is not 443. Empty disables it.
	LetsEncryptListenAddress string
	// RequireGeoliteUpdate stops the start when the geolocation databases can't be updated,
	// instead of using the existing ones. It has no effect with DisableGeoliteUpdate.
	RequireGeoliteUpdate bool
}

// NewServer initializes and configures a new Server instance
func NewServer(cfg *Config) *BaseServer {
	s := &BaseServer{
		Config:                      cfg.NbConfig,
		container:                   make(map[string]any),
		dnsDomain:                   cfg.DNSDomain,
		mgmtSingleAccModeDomain:     cfg.MgmtSingleAccModeDomain,
		disableMetrics:              cfg.DisableMetrics,
		disableGeoliteUpdate:        cfg.DisableGeoliteUpdate,
		requireGeoliteUpdate:        cfg.RequireGeoliteUpdate,
		userDeleteFromIDPEnabled:    cfg.UserDeleteFromIDPEnabled,
		mgmtPort:                    cfg.MgmtPort,
		disableLegacyManagementPort: cfg.DisableLegacyManagementPort,
		letsEncryptListenAddress:    cfg.LetsEncryptListenAddress,
		mgmtMetricsPort:             cfg.MgmtMetricsPort,
		autoResolveDomains:          cfg.AutoResolveDomains,
		tlsConfig:                   cfg.TLSConfig,
	}
	s.container[ContainerKeyBaseServer] = s

	stopProfiling := profiling.Start(applicationName)
	s.OnStop(stopProfiling)

	return s
}

func (s *BaseServer) AfterInit(fn func(s *BaseServer)) {
	s.afterInit = append(s.afterInit, fn)
}

// Start begins listening for HTTP requests on the configured address
func (s *BaseServer) Start(ctx context.Context) error {
	if err := s.start(ctx); err != nil {
		s.RunStopHandlers()
		return err
	}
	return nil
}

func (s *BaseServer) start(ctx context.Context) (err error) {
	srvCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	s.errCh = make(chan error, 4)

	if s.autoResolveDomains {
		s.ResolveDomains(srvCtx)
	}

	s.PeersManager()
	s.GeoLocationManager()

	err = s.Metrics().Expose(srvCtx, s.mgmtMetricsPort, "/metrics")
	if err != nil {
		return fmt.Errorf("failed to expose metrics: %v", err)
	}
	if err := s.PeerLiveness().Start(srvCtx); err != nil {
		return fmt.Errorf("start peer liveness: %w", err)
	}
	defer func() {
		if err != nil {
			s.releasePeerLiveness(ctx)
		}
	}()
	s.EphemeralManager().LoadInitialPeers(srvCtx)

	tlsEnabled, err := s.setupTLS(srvCtx)
	if err != nil {
		return err
	}

	installationID, err := getInstallationID(srvCtx, s.Store())
	if err != nil {
		log.WithContext(srvCtx).Errorf("cannot load TLS credentials: %v", err)
		return err
	}

	if !s.disableMetrics {
		idpManager := "disabled"
		if s.Config.IdpManagerConfig != nil && s.Config.IdpManagerConfig.ManagerType != "" {
			idpManager = s.Config.IdpManagerConfig.ManagerType
		}

		if s.Config.EmbeddedIdP != nil && s.Config.EmbeddedIdP.Enabled {
			idpManager = metrics.EmbeddedType
		}

		metricsWorker := metrics.NewWorker(srvCtx, installationID, s.Store(), s.PeersUpdateManager(), idpManager, s.mcpMetrics())
		go metricsWorker.Run(srvCtx)
	}

	// Eagerly create the gRPC server so that all AfterInit hooks are registered
	// before we iterate them. Lazy creation after the loop would miss hooks
	// registered during GRPCServer() construction (e.g., SetServiceManager).
	s.GRPCServer()
	s.startCertWatcher(srvCtx)

	for _, fn := range s.afterInit {
		if fn != nil {
			fn(s)
		}
	}

	var compatListener net.Listener
	if s.mgmtPort != ManagementLegacyPort && !s.disableLegacyManagementPort {
		// The Management gRPC server was running on port 33073 previously. Old clients that are already connected to it
		// are using port 33073. For compatibility purposes we keep running a 2nd gRPC server on port 33073.
		compatListener, err = s.serveGRPC(srvCtx, s.GRPCServer(), ManagementLegacyPort)
		if err != nil {
			return err
		}
		log.WithContext(srvCtx).Infof("running gRPC backward compatibility server: %s", compatListener.Addr().String())
	}

	rootHandler := s.handlerFunc(srvCtx, s.GRPCServer(), s.APIHandler(), s.IDPHandler(), s.Metrics().GetMeter())
	switch {
	case s.certManager != nil:
		if s.mgmtPort == 443 {
			// CertManager, HTTP and gRPC API all on the same port
			rootHandler = s.certManager.HTTPHandler(rootHandler)
			s.listener = s.certManager.Listener()
		} else {
			s.listener, err = tls.Listen("tcp", fmt.Sprintf(":%d", s.mgmtPort), s.certManager.TLSConfig())
			if err != nil {
				return fmt.Errorf("failed creating TLS listener on port %d: %v", s.mgmtPort, err)
			}
			if err := s.serveLetsEncryptChallenges(ctx); err != nil {
				return err
			}
		}
	case s.tlsConfig != nil:
		s.listener, err = tls.Listen("tcp", fmt.Sprintf(":%d", s.mgmtPort), s.tlsConfig)
		if err != nil {
			return fmt.Errorf("failed creating TLS listener on port %d: %v", s.mgmtPort, err)
		}
	default:
		s.listener, err = net.Listen("tcp", fmt.Sprintf(":%d", s.mgmtPort))
		if err != nil {
			return fmt.Errorf("failed creating TCP listener on port %d: %v", s.mgmtPort, err)
		}
	}

	log.WithContext(ctx).Infof("management server version %s", version.NetbirdVersion())
	log.WithContext(ctx).Infof("running HTTP server and gRPC server on the same port: %s", s.listener.Addr().String())
	s.serveGRPCWithHTTP(ctx, s.listener, rootHandler, tlsEnabled)

	s.update = version.NewUpdateAndStart("nb/management")
	s.update.SetDaemonVersion(version.NetbirdVersion())
	s.update.SetOnUpdateListener(func() {
		log.WithContext(ctx).Infof("your management version, \"%s\", is outdated, a new management version is available. Learn more here: https://github.com/netbirdio/netbird/releases", version.NetbirdVersion())
	})
	s.startDomainCleanup(srvCtx)

	return nil
}
func (s *BaseServer) startDomainCleanup(ctx context.Context) {
	if s.domainCleanupStop != nil {
		return
	}
	mgr := s.ReverseProxyDomainManager()
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	s.domainCleanupStop = func() {
		cancel()
		<-done
	}
	go func() {
		defer close(done)
		mgr.RunValidationCleanup(ctx)
	}()
}

// setupTLS resolves the listener's TLS source: an injected config wins over the HttpConfig certificate settings
func (s *BaseServer) setupTLS(ctx context.Context) (bool, error) {
	switch {
	case s.tlsConfig != nil:
		return true, nil
	case s.Config.HttpConfig.LetsEncryptDomain != "":
		certManager, err := encryption.CreateCertManager(s.Config.Datadir, s.Config.HttpConfig.LetsEncryptDomain)
		if err != nil {
			return false, fmt.Errorf("failed creating LetsEncrypt cert manager: %v", err)
		}
		s.certManager = certManager
		return true, nil
	case s.Config.HttpConfig.CertFile != "" && s.Config.HttpConfig.CertKey != "":
		tlsConfig, err := s.certFileTLSConfig()
		if err != nil {
			log.WithContext(ctx).Errorf("cannot load TLS credentials: %v", err)
			return false, err
		}
		s.tlsConfig = tlsConfig
		return true, nil
	default:
		return false, nil
	}
}

// certFileTLSConfig loads HttpConfig.CertFile and CertKey on first use and returns the same
// config afterwards, so the gRPC credentials and the HTTPS listener share one watcher.
func (s *BaseServer) certFileTLSConfig() (*tls.Config, error) {
	if s.certFileTLS != nil {
		return s.certFileTLS, nil
	}
	tlsConfig, watcher, err := encryption.LoadTLSConfig(s.Config.HttpConfig.CertFile, s.Config.HttpConfig.CertKey)
	if err != nil {
		return nil, err
	}
	s.certFileTLS, s.certWatcher = tlsConfig, watcher
	return tlsConfig, nil
}

// startCertWatcher reloads the certificate files, if they are in use, until the server stops.
func (s *BaseServer) startCertWatcher(ctx context.Context) {
	if s.certWatcher == nil {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func(w *certwatch.Watcher) {
		defer close(done)
		w.Watch(ctx)
	}(s.certWatcher)
	s.OnStop(func() {
		cancel()
		<-done
	})
}

// releasePeerLiveness retires the liveness instance after a failed start, so its peers do
// not stay connected until the instance row goes stale.
func (s *BaseServer) releasePeerLiveness(ctx context.Context) {
	releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout-shutdownCloseReserve)
	defer cancel()
	if err := s.PeerLiveness().Release(releaseCtx); err != nil {
		log.WithContext(ctx).Errorf("release peer liveness after failed start: %v", err)
	}
}

// Stop attempts a graceful shutdown within shutdownTimeout. Releasing the peer liveness
// instance may use the budget left after stopping the services and gRPC streams,
// except for shutdownCloseReserve, which stays for closing the stores; the extension hooks
// leave shutdownIdPReserve for stopping the embedded IdP. It returns an error when the
// instance could not be released or the shutdown ran out of time.
func (s *BaseServer) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	defer s.RunStopHandlers()
	if s.domainCleanupStop != nil {
		s.domainCleanupStop()
	}

	s.IntegratedValidator().Stop(ctx)
	if s.GeoLocationManager() != nil {
		_ = s.GeoLocationManager().Stop()
	}
	s.EphemeralManager().Stop()
	_ = s.Metrics().Close()
	if s.listener != nil {
		_ = s.listener.Close()
	}
	if s.certListener != nil {
		_ = s.certListener.Close()
	}
	s.ManagementGRPCServer().StartDraining()
	s.stopGRPCServer()
	deadline, _ := ctx.Deadline()
	releaseCtx, cancelRelease := context.WithDeadline(ctx, deadline.Add(-shutdownCloseReserve))
	releaseErr := s.PeerLiveness().Release(releaseCtx)
	cancelRelease()

	if s.proxyAuthClose != nil {
		s.proxyAuthClose()
		s.proxyAuthClose = nil
	}
	hooksCtx, cancelHooks := context.WithDeadline(ctx, deadline.Add(-shutdownIdPReserve))
	runExtensionShutdownHooks(hooksCtx, s.grpcExtensions)
	cancelHooks()
	_ = s.Store().Close(ctx)
	_ = s.EventStore().Close(ctx)
	if s.update != nil {
		s.update.StopWatch()
	}
	// Stop embedded IdP if configured
	if embeddedIdP, ok := s.IdpManager().(*idp.EmbeddedIdPManager); ok {
		_ = embeddedIdP.Stop(ctx)
	}

	select {
	case err := <-s.Errors():
		if err != nil {
			log.WithContext(ctx).Infof("stopped Management Service: %v", err)
			return releaseErr
		}
		log.WithContext(ctx).Infof("stopped Management Service")
		return releaseErr
	case <-ctx.Done():
		return errors.Join(releaseErr, ctx.Err())
	}
}

// stopGRPCServer stops the gRPC server, which waits for the stream handlers to finish
// their teardown, but gives up waiting after grpcStopTimeout so a stuck handler cannot
// block the shutdown.
func (s *BaseServer) stopGRPCServer() {
	stopped := make(chan struct{})
	go func() {
		s.GRPCServer().Stop()
		close(stopped)
	}()

	select {
	case <-stopped:
	case <-time.After(grpcStopTimeout):
		log.Warnf("gRPC server did not stop within %s, continuing shutdown", grpcStopTimeout)
	}
}

// Done returns a channel that is closed when the server stops
func (s *BaseServer) Errors() <-chan error {
	return s.errCh
}

// GetContainer retrieves a dependency from the BaseServer's container by its key
func (s *BaseServer) GetContainer(key string) (any, bool) {
	container, exists := s.container[key]
	return container, exists
}

// SetContainer stores a dependency in the BaseServer's container with the specified key
func (s *BaseServer) SetContainer(key string, container any) {
	if _, exists := s.container[key]; exists {
		log.Tracef("container with key %s already exists", key)
		return
	}
	s.container[key] = container
	log.Tracef("container with key %s set successfully", key)
}

// SetHandlerFunc allows overriding the default HTTP handler function.
// This is useful for multiplexing additional services on the same port.
func (s *BaseServer) SetHandlerFunc(handler http.Handler) {
	s.container["customHandler"] = handler
	log.Tracef("custom handler set successfully")
}

func (s *BaseServer) handlerFunc(_ context.Context, gRPCHandler *grpc.Server, httpHandler http.Handler, idpHandler http.Handler, meter metric.Meter) http.Handler {
	// Check if a custom handler was set (for multiplexing additional services)
	if customHandler, ok := s.GetContainer("customHandler"); ok {
		if handler, ok := customHandler.(http.Handler); ok {
			log.Tracef("using custom handler")
			return handler
		}
	}

	// Use default handler
	wsProxy := wsproxyserver.New(gRPCHandler, wsproxyserver.WithOTelMeter(meter))

	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.ProtoMajor == 2 && (strings.HasPrefix(request.Header.Get("Content-Type"), "application/grpc") ||
			strings.HasPrefix(request.Header.Get("Content-Type"), "application/grpc+proto")):
			gRPCHandler.ServeHTTP(writer, request)
		case request.URL.Path == wsproxy.ProxyPath+wsproxy.ManagementComponent:
			wsProxy.Handler().ServeHTTP(writer, request)
		case idpHandler != nil && strings.HasPrefix(request.URL.Path, "/oauth2"):
			idpHandler.ServeHTTP(writer, request)
		default:
			httpHandler.ServeHTTP(writer, request)
		}
	})
}

func (s *BaseServer) serveGRPC(ctx context.Context, grpcServer *grpc.Server, port int) (net.Listener, error) {
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return nil, err
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		err := grpcServer.Serve(listener)

		if ctx.Err() != nil {
			return
		}

		select {
		case s.errCh <- err:
		default:
		}
	}()

	return listener, nil
}

// serveLetsEncryptChallenges starts the separate Let's Encrypt challenge listener
// unless it is disabled. The main TLS listener uses the cert manager's TLS
// config, so it still answers TLS-ALPN-01 challenges when public port 443 is
// forwarded to it.
func (s *BaseServer) serveLetsEncryptChallenges(ctx context.Context) error {
	if s.letsEncryptListenAddress == "" {
		log.WithContext(ctx).Infof("LetsEncrypt challenge server disabled, challenges are answered on port %d", s.mgmtPort)
		return nil
	}

	cml, err := tls.Listen("tcp", s.letsEncryptListenAddress, s.certManager.TLSConfig())
	if err != nil {
		return fmt.Errorf("create LetsEncrypt challenge listener on %s: %w", s.letsEncryptListenAddress, err)
	}
	s.certListener = cml
	log.WithContext(ctx).Infof("running HTTP server (LetsEncrypt challenge handler): %s", cml.Addr().String())
	s.serveHTTP(ctx, cml, s.certManager.HTTPHandler(nil))
	return nil
}

func (s *BaseServer) serveHTTP(ctx context.Context, httpListener net.Listener, handler http.Handler) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		srv := &http.Server{
			Handler: handler,
			// Aligned heartbeat streams tune the TCP keepalive of their connection.
			ConnContext: alignedka.ConnContext,
		}
		err := srv.Serve(httpListener)
		if ctx.Err() != nil {
			return
		}

		select {
		case s.errCh <- err:
		default:
		}
	}()
}

func (s *BaseServer) serveGRPCWithHTTP(ctx context.Context, listener net.Listener, handler http.Handler, tlsEnabled bool) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		var err error
		if tlsEnabled {
			srv := &http.Server{
				Handler: handler,
				// Aligned heartbeat streams tune the TCP keepalive of their connection.
				ConnContext: alignedka.ConnContext,
			}
			err = srv.Serve(listener)
		} else {
			// the following magic is needed to support HTTP2 without TLS
			// and still share a single port between gRPC and HTTP APIs
			h1s := &http.Server{
				//nolint:staticcheck // h2c also handles the HTTP/1 Upgrade mechanism, which http.Server's UnencryptedHTTP2 does not
				Handler: h2c.NewHandler(handler, &http2.Server{MaxReadFrameSize: h2cMaxReadFrameSize}),
				// Aligned heartbeat streams tune the TCP keepalive of their connection.
				ConnContext: alignedka.ConnContext,
			}
			err = h1s.Serve(listener)
		}

		if ctx.Err() != nil {
			return
		}

		select {
		case s.errCh <- err:
		default:
		}
	}()
}

// ResolveDomains determines dnsDomain and mgmtSingleAccModeDomain based on store state.
// Fresh installs use the default self-hosted domain, while existing installs reuse the
// persisted account domain to keep addressing stable across config changes.
func (s *BaseServer) ResolveDomains(ctx context.Context) {
	st := s.Store()

	setDefault := func(logMsg string, args ...any) {
		if logMsg != "" {
			log.WithContext(ctx).Warnf(logMsg, args...)
		}
		s.dnsDomain = DefaultSelfHostedDomain
		s.mgmtSingleAccModeDomain = DefaultSelfHostedDomain
	}

	accountsCount, err := st.GetAccountsCounter(ctx)
	if err != nil {
		setDefault("resolve domains: failed to read accounts counter: %v; using default domain %q", err, DefaultSelfHostedDomain)
		return
	}

	if accountsCount == 0 {
		s.dnsDomain = DefaultSelfHostedDomain
		s.mgmtSingleAccModeDomain = DefaultSelfHostedDomain
		log.WithContext(ctx).Infof("resolve domains: fresh install detected, using default domain %q", DefaultSelfHostedDomain)
		return
	}

	accountID, err := st.GetAnyAccountID(ctx)
	if err != nil {
		setDefault("resolve domains: failed to get existing account ID: %v; using default domain %q", err, DefaultSelfHostedDomain)
		return
	}

	if accountID == "" {
		setDefault("resolve domains: empty account ID returned for existing accounts; using default domain %q", DefaultSelfHostedDomain)
		return
	}

	domain, _, err := st.GetAccountDomainAndCategory(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		setDefault("resolve domains: failed to get account domain for account %q: %v; using default domain %q", accountID, err, DefaultSelfHostedDomain)
		return
	}

	if domain == "" {
		setDefault("resolve domains: account %q has empty domain; using default domain %q", accountID, DefaultSelfHostedDomain)
		return
	}

	s.dnsDomain = domain
	s.mgmtSingleAccModeDomain = domain
	log.WithContext(ctx).Infof("resolve domains: using persisted account domain %q", domain)
}

func getInstallationID(ctx context.Context, store store.Store) (string, error) {
	installationID := store.GetInstallationID()
	if installationID != "" {
		return installationID, nil
	}

	installationID = strings.ToUpper(uuid.New().String())
	err := store.SaveInstallationID(ctx, installationID)
	if err != nil {
		return "", err
	}
	return installationID, nil
}
