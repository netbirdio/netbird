package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cenkalti/backoff/v4"
	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	gstatus "google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/netbirdio/netbird/client/internal/auth"
	"github.com/netbirdio/netbird/client/internal/expose"
	"github.com/netbirdio/netbird/client/internal/ipcauth"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/netbirdio/netbird/client/internal/localmetrics"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	sleephandler "github.com/netbirdio/netbird/client/internal/sleep/handler"
	"github.com/netbirdio/netbird/client/mdm"
	"github.com/netbirdio/netbird/client/system"
	mgm "github.com/netbirdio/netbird/shared/management/client"
	"github.com/netbirdio/netbird/shared/management/domain"

	"github.com/netbirdio/netbird/client/internal"
	"github.com/netbirdio/netbird/client/internal/peer"
	"github.com/netbirdio/netbird/client/internal/statemanager"
	"github.com/netbirdio/netbird/client/internal/updater"
	"github.com/netbirdio/netbird/client/netevents"
	"github.com/netbirdio/netbird/client/proto"
	"github.com/netbirdio/netbird/util"
	"github.com/netbirdio/netbird/util/capture"
	"github.com/netbirdio/netbird/version"
)

const (
	probeThreshold          = time.Second * 5
	retryInitialIntervalVar = "NB_CONN_RETRY_INTERVAL_TIME"
	maxRetryIntervalVar     = "NB_CONN_MAX_RETRY_INTERVAL_TIME"
	maxRetryTimeVar         = "NB_CONN_MAX_RETRY_TIME_TIME"
	retryMultiplierVar      = "NB_CONN_RETRY_MULTIPLIER"
	defaultInitialRetryTime = 30 * time.Minute
	defaultMaxRetryInterval = 60 * time.Minute
	defaultMaxRetryTime     = 14 * 24 * time.Hour
	defaultRetryMultiplier  = 1.7

	// JWT token cache TTL for the client daemon (disabled by default)
	defaultJWTCacheTTL = 0

	errRestoreResidualState = "failed to restore residual state: %v"
	errProfilesDisabled     = "profiles are disabled, you cannot use this feature without profiles enabled"
	// errUpdateSettingsDisabled is returned with codes.FailedPrecondition, not
	// codes.Unavailable: the daemon answered, and it refused. Unavailable means
	// "the daemon cannot serve this", which is why the CLI downgrades it to a
	// warning and the GUI reads it as an unreachable daemon — both wrong for a
	// refusal the caller has to act on.
	errUpdateSettingsDisabled = "update settings are disabled, you cannot use this feature without update settings enabled"
	errNetworksDisabled       = "network selection is disabled by the administrator"
	errActiveProfileChanged   = "the active profile changed while the request was waiting, try again"
	errSessionStarted         = "another user's connection started while the request was waiting"
)

var ErrServiceNotUp = errors.New("service is not up")

type statusSetter interface {
	Set(update internal.StatusType)
}

// Server for service control.
type Server struct {
	rootCtx   context.Context
	actCancel context.CancelFunc

	logFile string

	// uiLogPath is the desktop UI's absolute log path, reported via
	// RegisterUILog. Guarded by mutex. Consumed by DebugBundle so the bundle
	// can collect the GUI log even though the daemon runs as root and can't
	// resolve the user's config dir. Last-writer-wins (one UI per socket).
	// DebugBundle opens it on behalf of the bundle requester and refuses a file
	// that caller does not own, so a local user cannot read another user's log
	// or a root-only file through it.
	uiLogPath string

	oauthAuthFlow oauthAuthFlow
	// forceAccountPrompt makes the next startSSOLogin build its flow with a
	// forced account prompt. Armed when a login came back for an account other
	// than the hinted one: that flow's browser is gone, so the correction has to
	// ride on the user's next connect. Guarded by mutex; deliberately not
	// persisted — a lost flag only costs one more mismatch round.
	forceAccountPrompt bool
	// extendAuthSessionFlow holds the pending PKCE flow created by
	// RequestExtendAuthSession until WaitExtendAuthSession resolves it.
	// Kept separate from oauthAuthFlow (which is reserved for the SSH
	// JWT path) so a concurrent SSH auth doesn't clobber the session
	// extend flow or vice versa.
	extendAuthSessionFlow *auth.PendingFlow

	// guardedConfigMu serializes a privilege check against the write it
	// authorizes. Without it the two are separate steps over the same file, and a
	// change that was allowed because the profile had the SSH server disabled
	// could land after a concurrent privileged request enabled it.
	guardedConfigMu sync.Mutex

	mutex sync.Mutex
	// active profile config. Can be switched when mutex is not held during
	// network calls. Always check if value changed when used for a handler.
	config *profilemanager.Config
	proto.UnimplementedDaemonServiceServer
	// clientRunning tracks "the daemon wants to be connected" — set true by
	// Start / Up, cleared by Down / Logout. Persists across retry
	// loops, signal disconnects, and ErrResetConnection cycles. NOT
	// changed by connectWithRetryRuns goroutine exit — for that
	// (goroutine-still-alive) check, see connectionGoroutineRunning() which
	// derives from clientGiveUpChan close state. Protected by s.mutex.
	clientRunning     bool
	clientRunningChan chan struct{}
	clientGiveUpChan  chan struct{} // closed when connectWithRetryRuns goroutine exits

	connectClient *internal.ConnectClient

	statusRecorder *peer.Status
	// netEvents outlives every ConnectClient the daemon creates, so the
	// network state and the connection sweeper survive client restarts.
	netEvents      *netevents.Manager
	sessionWatcher *internal.SessionWatcher
	localMetrics   *localmetrics.Manager

	probeThrottle       *probeThrottle
	persistSyncResponse bool
	isSessionActive     atomic.Bool

	cpuProfileBuf *bytes.Buffer
	cpuProfiling  bool

	profileManager         *profilemanager.ServiceManager
	profilesDisabled       bool
	updateSettingsDisabled bool
	captureEnabled         bool
	bundleCapture          *bundleCapture
	// activeCapture is the session currently installed on the engine; guarded by s.mutex.
	activeCapture *capture.Session
	// activeCaptureCancel tears down the streaming pipe/cancel for the
	// active streaming capture so eviction unblocks the StartCapture RPC
	// handler. Nil for bundle captures (they own their own context).
	activeCaptureCancel func()
	networksDisabled    bool
	// updateNotificationsDisabled is the install-time default for hiding
	// new-version announcements; an MDM policy value overrides it. Guarded by s.mutex.
	updateNotificationsDisabled bool

	sleepHandler *sleephandler.SleepHandler

	// mdmTicker periodically re-reads the OS-native MDM policy and triggers
	// an engine restart when the policy changes. Launched once by Start;
	// stopped by the rootCtx cancellation.
	mdmTicker *mdm.Ticker

	// sessionIsolationStarted guards the one-time launch of the session
	// isolation loop by Start.
	sessionIsolationStarted bool
	// isolation keeps a user's profile from serving another Windows user. Nil
	// when isolation is off or not supported.
	isolation *sessionIsolation
	// machine connects the device itself while no profile is connected. Nil
	// where session isolation is off, as it relies on it to take a user's
	// profile down when they sign out.
	machine *machineTunnel
	// running describes the profile the connection was last started with.
	// s.config and the active profile can move on while that connection
	// stays up. Guarded by s.mutex.
	running runningProfile
	// enrolled is a registration made by the connect goroutine that the
	// running profile does not have on record yet. The goroutine must not
	// take s.mutex, so the isolation loop picks it up.
	enrolled atomic.Pointer[enrollment]

	// mdmLoader is the daemon-owned source of the active MDM policy.
	// Constructed once during Server.Start (with a nil PolicyFetcher on
	// desktop — the build-tagged Loader.loadPlatform reads the OS
	// registry / plist directly) and injected into every consumer:
	// mdmTicker for its periodic reload, the SetConfig / Login MDM
	// gates for conflict detection, and every Config produced via
	// getConfig() so its apply() picks up the same overlay.
	mdmLoader *mdm.Loader

	updateManager *updater.Manager

	jwtCache *jwtCache

	// loginAttemptFn stands in for the Management login round trip. Tests set
	// it to drive the login outcomes that need a server on the other end;
	// production leaves it nil, and every login goes through loginAttempt.
	loginAttemptFn func(ctx context.Context, cfg *profilemanager.Config, setupKey, jwtToken string) (internal.StatusType, error)

	isLoginRequiredFn func(ctx context.Context) (bool, error)
	// connectFn stands in for one engine run. Tests set it.
	connectFn func(ctx context.Context) error
	// mdmEnrollFn stands in for the setup-key registration with Management.
	mdmEnrollFn func(ctx context.Context, cfg *profilemanager.Config, setupKey string) error
}

type oauthAuthFlow struct {
	expiresAt time.Time
	flow      auth.OAuthFlow
	info      auth.AuthFlowInfo

	// config is the profile this flow was opened for. WaitSSOLogin submits the
	// token with it, wherever the active profile has moved by then.
	config *profilemanager.Config
	// target names the profile config belongs to.
	target registrationTarget

	// cacheGeneration is the SSH JWT cache's generation as of the start of the
	// request that created this flow. A logout or a profile switch clears the
	// flow, but the IdP may already have been polled by then, so reading the
	// generation any later would read the new session's one and let the old
	// session's token into the new session's cache.
	cacheGeneration uint64

	waitCancel context.CancelFunc
	// hint is the account the flow was asked to sign in (login_hint). The token
	// that comes back is compared against it; empty means nothing to compare.
	hint string
	// accountPrompted records that this flow already asked the IdP to re-decide
	// the account (or could not ask — the device flow has no way to). A token
	// for the wrong account is then let through with a warning instead of
	// erroring again, so the flow cannot loop.
	accountPrompted bool
}

// New server instance constructor.
func New(ctx context.Context, logFile string, configFile string, profilesDisabled bool, updateSettingsDisabled bool, captureEnabled bool, networksDisabled bool) *Server {
	statusRecorder := peer.NewRecorder("")
	s := &Server{
		rootCtx:                ctx,
		logFile:                logFile,
		persistSyncResponse:    true,
		statusRecorder:         statusRecorder,
		netEvents:              netevents.NewManager(statusRecorder),
		profileManager:         profilemanager.NewServiceManager(configFile),
		profilesDisabled:       profilesDisabled,
		updateSettingsDisabled: updateSettingsDisabled,
		captureEnabled:         captureEnabled,
		networksDisabled:       networksDisabled,
		jwtCache:               newJWTCache(),
		extendAuthSessionFlow:  auth.NewPendingFlow(),
		probeThrottle:          newProbeThrottle(probeThreshold),
	}
	agent := &serverAgent{s}
	s.sleepHandler = sleephandler.New(agent)
	s.startSleepDetector()

	s.localMetrics = localmetrics.NewManager(ctx, s.statusRecorder, s.clientMetricsGatherer)

	return s
}

// clientMetricsGatherer returns the Prometheus gatherer of the running
// engine's client metrics, or nil when no engine is running.
func (s *Server) clientMetricsGatherer() prometheus.Gatherer {
	s.mutex.Lock()
	connectClient := s.connectClient
	s.mutex.Unlock()

	if connectClient == nil {
		return nil
	}
	engine := connectClient.Engine()
	if engine == nil {
		return nil
	}
	return engine.GetClientMetrics().PrometheusGatherer()
}

func (s *Server) Start() error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if s.clientRunning {
		return nil
	}

	state := internal.CtxGetState(s.rootCtx)
	// Every contextState.Set in the connect/login/server paths must push a
	// SubscribeStatus snapshot, otherwise transitions that don't happen to
	// be accompanied by a Mark{Management,Signal,...} call (e.g. plain
	// StatusNeedsLogin after a PermissionDenied login, StatusLoginFailed
	// after OAuth init failure, StatusIdle in the Login defer) leave the
	// UI stuck on the previous status until the next unrelated peer event.
	// Binding the recorder here means new state.Set callsites don't have
	// to opt in individually.
	state.SetOnChange(s.statusRecorder.NotifyStateChange)

	if err := handlePanicLog(); err != nil {
		log.Warnf("failed to redirect stderr: %v", err)
	}

	if err := RestoreResidualState(s.rootCtx, s.profileManager.GetStatePath()); err != nil {
		log.Warnf(errRestoreResidualState, err)
	}

	if s.updateManager == nil {
		stateMgr := statemanager.New(s.profileManager.GetStatePath())
		s.updateManager = updater.NewManager(s.rootCtx, s.statusRecorder, stateMgr)
		s.updateManager.CheckUpdateSuccess(s.rootCtx)
		s.updateManager.SetNotificationsDisabled(s.checkUpdateNotificationsDisabled)
	}

	// MDM policy reload ticker: every minute the desktop daemon re-reads
	// the OS-native managed-config store and, on diff vs the previous
	// observation, cancels the active engine context so connectWithRetry-
	// Runs re-resolves Config (re-running profilemanager.Config.apply which
	// applies the freshly-read MDM policy as the last layer) and brings
	// the engine back with the new values.
	if s.mdmLoader == nil {
		// Desktop builds pass a nil PolicyFetcher: the Loader's
		// build-tagged loadPlatform reads the OS source directly
		// (registry on Windows, plist on macOS, no-op elsewhere).
		s.mdmLoader = mdm.NewLoader(nil)
	}
	if s.mdmTicker == nil {
		s.mdmTicker = mdm.NewTicker(mdm.DefaultReloadInterval, s.mdmLoader)
		go s.mdmTicker.Run(s.rootCtx, s.onMDMPolicyChange)
	}
	if !s.sessionIsolationStarted {
		s.sessionIsolationStarted = true
		s.restoreMachineTunnelState()
		s.isolation = newSessionIsolation(s)
		if s.isolation != nil {
			s.machine = newMachineTunnel(s)
			s.isolation.start(s.rootCtx)
		}
	}

	// if current state contains any error, return it
	// in all other cases we can continue execution only if status is idle and up command was
	// not in the progress or already successfully established connection.
	status, err := state.Status()
	if err != nil {
		return err
	}

	if status != internal.StatusIdle {
		return nil
	}

	ctx, cancel := context.WithCancel(s.rootCtx)
	s.actCancel = cancel

	// copy old default config
	_, err = s.profileManager.CopyDefaultProfileIfNotExists()
	if err != nil && !errors.Is(err, profilemanager.ErrorOldDefaultConfigNotFound) {
		return err
	}

	// A half-migrated machine still runs, it just keeps resolving profiles the
	// old way, so a failure here is logged and retried on the next start rather
	// than kept from starting at all.
	if err := s.profileManager.MigrateLegacyProfiles(); err != nil {
		log.Errorf("profile migration did not finish, retrying on next start: %v", err)
	}

	activeProf, err := s.profileManager.GetActiveProfileState()
	if err != nil {
		return fmt.Errorf("failed to get active profile state: %w", err)
	}

	config, existingConfig, err := s.getConfig(activeProf)
	if errors.Is(err, profilemanager.ErrAmbiguousActiveProfile) {
		// Running one of the namesakes anyway could connect the machine as
		// another users profile, so the daemon comes up on the default
		// profile instead of refusing to start.
		log.Errorf("starting on the default profile, the active one could not be resolved: %v", err)
		if err := s.profileManager.SetActiveProfileStateToDefault(); err != nil {
			return fmt.Errorf("set active profile to default: %w", err)
		}
		activeProf = &profilemanager.ActiveProfileState{ID: profilemanager.DefaultProfileName}
		config, existingConfig, err = s.getConfig(activeProf)
	}
	if err != nil {
		log.Errorf("failed to get active profile config: %v", err)

		return err
	}
	s.config = config

	s.statusRecorder.UpdateManagementAddress(config.ManagementURL.String())
	s.statusRecorder.UpdateRosenpass(config.RosenpassEnabled, config.RosenpassPermissive)
	s.statusRecorder.UpdateMLKEM(config.MLKEMInEffect())
	s.localMetrics.Reconcile(config.LocalMetricsEnabled, config.LocalMetricsAddress)

	if s.sessionWatcher == nil {
		s.sessionWatcher = internal.NewSessionWatcher(s.rootCtx, s.statusRecorder)
		s.sessionWatcher.SetOnExpireListener(s.onSessionExpire)
	}

	if config.DisableAutoConnect {
		state.Set(internal.StatusIdle)
		return nil
	}

	if !existingConfig {
		if _, ok := mdmSetupKey(config); !ok {
			log.Warnf("not trying to connect when configuration was just created")
			state.Set(internal.StatusNeedsLogin)
			return nil
		}
		log.Info("MDM setup key present, enrolling the new profile")
	}

	if s.isolation != nil && s.isolation.blockAutoconnect(config, activeProf.ID) {
		state.Set(internal.StatusIdle)
		return nil
	}

	if err := s.spawnConnection(ctx, config, activeProf); err != nil {
		return err
	}
	s.publishConfigChangedEvent(proto.MetadataSourceStartup)
	return nil
}

// spawnConnection starts the connection for the active profile and records
// what it was started with. It replaces the machine connection and fails when
// that one does not let go of the interface. The caller holds s.mutex.
func (s *Server) spawnConnection(ctx context.Context, config *profilemanager.Config, activeProf *profilemanager.ActiveProfileState) error {
	if s.machine != nil {
		if err := s.machine.stopLocked("a profile is connecting"); err != nil {
			return err
		}
	}
	s.running = s.newRunningProfile(config, activeProf)
	s.clientRunning = true
	s.clientRunningChan = make(chan struct{})
	s.clientGiveUpChan = make(chan struct{})
	go s.connectWithRetryRuns(ctx, config, s.statusRecorder, s.clientRunningChan, s.clientGiveUpChan)
	return nil
}

// connectWithRetryRuns runs the client connection with a backoff strategy where we retry the operation as additional
// mechanism to keep the client connected even when the connection is lost.
// we cancel retry if the client receive a stop or down command, or if disable auto connect is configured.
//
// The goroutine's exit is signalled to the daemon via close(giveUpChan)
// — placed in the function-scope defer so every return path (panic,
// DisableAutoConnect early-exit, backoff exhausted, ctx cancel) closes
// it. Callers that need to observe "is the goroutine still alive?" use
// Server.connectionGoroutineRunning() which non-blockingly checks the close state
// of clientGiveUpChan. The defer does NOT touch s.mutex; the daemon's
// "intent" (clientRunning) is maintained by the RPC handlers, not by this
// goroutine.
func (s *Server) connectWithRetryRuns(ctx context.Context, profileConfig *profilemanager.Config, statusRecorder *peer.Status, runningChan chan struct{}, giveUpChan chan struct{}) {
	// close(giveUpChan) MUST run on every exit path (DisableAutoConnect
	// return, backoff.Retry return, panic) — Down() blocks for up to 5s
	// waiting on this signal before flipping the state to Idle, and a
	// missed close leaves Down() always hitting the timeout.
	defer func() {
		if giveUpChan != nil {
			close(giveUpChan)
		}
	}()

	if profileConfig.DisableAutoConnect {
		var enrollment mdmEnrollment
		err := s.connectOnce(ctx, profileConfig, &enrollment, func() error {
			return s.connect(ctx, profileConfig, statusRecorder, runningChan)
		})
		if err != nil {
			log.Debugf("run client connection exited with error: %v", err)
		}
		log.Tracef("client connection exited")
		return
	}

	backOff := getConnectWithBackoff(ctx)
	go func() {
		t := time.NewTicker(24 * time.Hour)
		for {
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
				mgmtState := statusRecorder.GetManagementState()
				signalState := statusRecorder.GetSignalState()
				if mgmtState.Connected && signalState.Connected {
					log.Tracef("resetting status")
					backOff.Reset()
				} else {
					log.Tracef("not resetting status: mgmt: %v, signal: %v", mgmtState.Connected, signalState.Connected)
				}
			}
		}
	}()

	var enrollment mdmEnrollment
	runOperation := func() error {
		return s.connectOnce(ctx, profileConfig, &enrollment, func() error {
			return s.connect(ctx, profileConfig, statusRecorder, runningChan)
		})
	}

	if err := backoff.Retry(runOperation, backOff); err != nil {
		log.Errorf("operation failed: %v", err)
	}
	// giveUpChan is closed by the function-scope defer.
}

// connectOnce runs one connection attempt for connectWithRetryRuns. After an
// MDM enrollment it connects again at once instead of waiting for the outer
// backoff, whose first interval is measured in minutes.
func (s *Server) connectOnce(ctx context.Context, cfg *profilemanager.Config, e *mdmEnrollment, connect func() error) error {
	for {
		err := connect()
		if err == nil {
			log.Tracef("client connection exited gracefully, do not need to retry")
			return nil
		}

		// PermissionDenied means the daemon transitioned to NeedsLogin
		// inside connect(). Without backoff.Permanent the outer retry
		// re-enters connect(), which resets the state to Connecting and
		// makes the tray flicker between NeedsLogin and Connecting until
		// the user logs in. Stop retrying and let the state stick, unless
		// the MDM setup key can enroll the peer.
		st, ok := gstatus.FromError(err)
		if !ok || st.Code() != codes.PermissionDenied {
			log.Debugf("run client connection exited with error: %v. Will retry in the background", err)
			return err
		}
		if err := s.afterPermissionDenied(ctx, cfg, e, err); !errors.Is(err, errMDMEnrolled) {
			return err
		}
		// A Down during the enrollment round trip has already torn the run
		// down; connecting now would bring back what it removed.
		if err := ctx.Err(); err != nil {
			return backoff.Permanent(err)
		}
	}
}

// connectionGoroutineRunning reports whether the connectWithRetryRuns goroutine is
// still running. Returns false when no goroutine has ever been started
// AND when the most recent one has already closed clientGiveUpChan on
// exit (whether due to ctx cancel, DisableAutoConnect single-shot
// completion, or backoff retry exhaustion).
//
// MUST be called with s.mutex held — accesses s.clientGiveUpChan which
// is written by Start/Up under the same lock.
func (s *Server) connectionGoroutineRunning() bool {
	if s.clientGiveUpChan == nil {
		return false
	}
	select {
	case <-s.clientGiveUpChan:
		return false
	default:
		return true
	}
}

// attemptLogin runs a login round trip against Management, or the stand-in a
// test installed in place of it.
//
// config is the profile the login was authorized for, and target names it.
func (s *Server) attemptLogin(ctx context.Context, target registrationTarget, config *profilemanager.Config, setupKey, jwtToken string) (internal.StatusType, error) {
	if s.loginAttemptFn != nil {
		return s.loginAttemptFn(ctx, config, setupKey, jwtToken)
	}
	return s.loginAttempt(ctx, target, config, setupKey, jwtToken)
}

// isLoginRequired asks the Management of config whether the peer has to log in.
// target names the profile config belongs to.
func (s *Server) isLoginRequired(ctx context.Context, target registrationTarget, config *profilemanager.Config) (bool, error) {
	if s.isLoginRequiredFn != nil {
		return s.isLoginRequiredFn(ctx)
	}

	authClient, err := auth.NewAuth(ctx, config.PrivateKey, config.ManagementURL, config)
	if err != nil {
		log.Errorf("failed to create auth client: %v", err)
		return false, err
	}
	defer authClient.Close()

	needsLogin, err := authClient.IsLoginRequired(ctx)
	s.recordRegistration(target, authClient.Registered())
	return needsLogin, err
}

// loginAttempt attempts to login using the provided information. It returns
// StatusNeedsLogin when Management refused the peer's credentials and
// StatusLoginFailed for every other failure, so callers can tell an
// authentication decision apart from a login that never got made.
func (s *Server) loginAttempt(ctx context.Context, target registrationTarget, config *profilemanager.Config, setupKey, jwtToken string) (internal.StatusType, error) {
	if config == nil {
		return internal.StatusLoginFailed, gstatus.Error(codes.FailedPrecondition, "no profile config for this login")
	}
	authClient, err := auth.NewAuth(ctx, config.PrivateKey, config.ManagementURL, config)
	if err != nil {
		log.Errorf("failed to create auth client: %v", err)
		return internal.StatusLoginFailed, err
	}
	defer authClient.Close()

	var status internal.StatusType
	err, isAuthError := authClient.Login(ctx, setupKey, jwtToken)
	if err != nil {
		if isAuthError {
			log.Warnf("failed login: %v", err)
			status = internal.StatusNeedsLogin
		} else {
			log.Errorf("failed login: %v", err)
			status = internal.StatusLoginFailed
		}
		return status, err
	}
	s.recordRegistration(target, authClient.Registered())
	return "", nil
}

// registrationTarget names the profile a registration result belongs to.
type registrationTarget struct {
	id         profilemanager.ID
	configPath string
}

// registrationTargetOf names the profile activeProf selects. Callers pass the
// same state they loaded the config from, so that a result is stored on the
// profile that produced it. A profile whose file cannot be resolved yields a
// target that records nothing.
func (s *Server) registrationTargetOf(activeProf *profilemanager.ActiveProfileState) registrationTarget {
	cfgPath, err := s.profileManager.ActiveProfilePath(activeProf)
	if err != nil {
		log.Warnf("failed to resolve profile %s to record its registration: %v", activeProf.ID, err)
		return registrationTarget{}
	}
	return registrationTarget{id: activeProf.ID, configPath: cfgPath}
}

// recordRegistration stores on the target profile how its peer is registered.
// Session isolation reads it to tell a user's profile from a machine profile.
// An unknown kind keeps the stored value; a failure is logged and keeps it too.
// The write is serialized with SetConfig, which rewrites the same file.
func (s *Server) recordRegistration(target registrationTarget, kind profilemanager.RegistrationKind) {
	if kind == profilemanager.RegistrationUnknown || target.configPath == "" {
		return
	}
	s.guardedConfigMu.Lock()
	defer s.guardedConfigMu.Unlock()
	if _, err := profilemanager.UpdateConfig(profilemanager.ConfigInput{ConfigPath: target.configPath, Registration: &kind}); err != nil {
		log.Warnf("failed to record registration of profile %s: %v", target.id, err)
	}
}

// Login uses setup key to prepare configuration for the daemon.
func (s *Server) SetConfig(callerCtx context.Context, msg *proto.SetConfigRequest) (*proto.SetConfigResponse, error) {
	// Privilege gate: refuse the parts of the request that would let a local
	// user turn the root daemon into a root shell. Held across the write so the
	// config cannot gain the SSH server between the decision and the update.
	//
	// Taken before s.mutex: authorizeAndPrepareLogin takes s.mutex while holding
	// guardedConfigMu, so acquiring the two in the other order here would let a
	// concurrent login deadlock the daemon.
	s.guardedConfigMu.Lock()
	defer s.guardedConfigMu.Unlock()

	s.mutex.Lock()
	defer s.mutex.Unlock()

	resolved, err := s.targetProfile(callerCtx)
	if err != nil {
		return nil, err
	}

	stored, err := s.storedProfileConfig(resolved)
	if err != nil {
		return nil, err
	}

	config, err := s.setConfigInputFromRequest(msg, resolved)
	if err != nil {
		return nil, err
	}

	// Update-settings gate: refuse the request only when it would actually
	// change a persisted setting. The CLI builds a SetConfigRequest
	// unconditionally on every `netbird up` (setupSetConfigReq in
	// cmd/up.go) and fills it from its flags and environment, so a service
	// or container that restates the configuration it already runs with
	// must pass the gate. Deciding this on field presence alone refused
	// those callers, and — through the identical gate in Login — refused
	// their login too, which left a client configured by environment
	// (NB_MANAGEMENT_URL and friends) unable to come up at all.
	if s.checkUpdateSettingsDisabled() && configChangeRequested(stored, config) {
		return nil, gstatus.Errorf(codes.FailedPrecondition, errUpdateSettingsDisabled)
	}

	// MDM gate: refuse the whole request if any of its fields is enforced
	// by the active MDM policy. The error carries an MDMManagedFields-
	// Violation detail listing the offending key names. Non-conflicting
	// fields in the same request are not applied either.
	loaded, loadErr := s.mdmLoader.LoadWithError()
	policy, err := gatePolicy(callerCtx, loaded, loadErr, func() bool { return configChangeRequested(stored, config) })
	if err != nil {
		return nil, err
	}
	if err := rejectMDMManagedFieldConflicts(mdmManagedFieldConflicts(msg, policy)); err != nil {
		return nil, err
	}

	if err := requirePrivilegeForConfigChange(callerCtx, stored, policy, privilegedChangeFromSetConfig(msg)); err != nil {
		return nil, err
	}

	updatedConf, err := profilemanager.UpdateConfig(config)
	if err != nil {
		log.Errorf("failed to update profile config: %v", err)
		return nil, fmt.Errorf("failed to update profile config: %w", err)
	}

	if activeProf, err := s.profileManager.GetActiveProfileState(); err == nil {
		if activePath, err := s.profileManager.ActiveProfilePath(activeProf); err == nil && activePath == config.ConfigPath {
			s.localMetrics.Reconcile(updatedConf.LocalMetricsEnabled, updatedConf.LocalMetricsAddress)
		}
	}

	return &proto.SetConfigResponse{}, nil
}

// setConfigInputFromRequest translates a SetConfigRequest into the
// profilemanager.ConfigInput that profilemanager.UpdateConfig consumes.
// Pure mapping with no business logic beyond presence-aware copying of
// optional fields and the "empty / clean" semantics for the two slice
// fields (DNS labels, NAT external IPs). Extracted from SetConfig to
// keep the handler's cognitive complexity below the SonarCube
// threshold; the body is intentionally linear because each proto
// field is its own optional case. Returns the resolved ConfigInput.
func (s *Server) setConfigInputFromRequest(msg *proto.SetConfigRequest, resolved *profilemanager.Profile) (profilemanager.ConfigInput, error) {
	var config profilemanager.ConfigInput

	profPath := resolved.Path
	if profPath == "" {
		profPath = profilemanager.DefaultConfigPath
	}
	config.ConfigPath = profPath

	if msg.ManagementUrl != "" {
		config.ManagementURL = msg.ManagementUrl
	}
	if msg.InterfaceName != nil {
		config.InterfaceName = msg.InterfaceName
	}
	if msg.WireguardPort != nil {
		wgPort := int(*msg.WireguardPort)
		config.WireguardPort = &wgPort
	}
	if msg.OptionalPreSharedKey != nil {
		config.PreSharedKey = msg.OptionalPreSharedKey
	}

	if msg.CleanDNSLabels {
		config.DNSLabels = domain.List{}
	} else if msg.DnsLabels != nil {
		config.DNSLabels = domain.FromPunycodeList(msg.DnsLabels)
	}

	if msg.CleanNATExternalIPs {
		config.NATExternalIPs = make([]string, 0)
	} else if msg.NatExternalIPs != nil {
		config.NATExternalIPs = msg.NatExternalIPs
	}

	config.CustomDNSAddress = msg.CustomDNSAddress
	if string(msg.CustomDNSAddress) == "empty" {
		config.CustomDNSAddress = []byte{}
	}
	config.ExtraIFaceBlackList = msg.ExtraIFaceBlacklist

	if msg.DnsRouteInterval != nil {
		interval := msg.DnsRouteInterval.AsDuration()
		config.DNSRouteInterval = &interval
	}

	config.RosenpassEnabled = msg.RosenpassEnabled
	config.RosenpassPermissive = msg.RosenpassPermissive
	config.MLKEMEnabled = msg.PqMlkemEnabled
	config.MLKEMStrict = msg.PqMlkemStrict
	config.LocalMetricsEnabled = msg.EnableLocalMetrics
	config.LocalMetricsAddress = msg.LocalMetricsAddress
	config.DisableAutoConnect = msg.DisableAutoConnect
	config.ServerSSHAllowed = msg.ServerSSHAllowed
	config.RemoteJobsAllowed = msg.RemoteJobsAllowed
	config.ServerVNCAllowed = msg.ServerVNCAllowed
	config.DisableVNCApproval = msg.DisableVNCApproval
	config.NetworkMonitor = msg.NetworkMonitor
	config.DisableClientRoutes = msg.DisableClientRoutes
	config.DisableServerRoutes = msg.DisableServerRoutes
	config.DisableDNS = msg.DisableDns
	config.DisableFirewall = msg.DisableFirewall
	config.BlockLANAccess = msg.BlockLanAccess
	config.DisableNotifications = msg.DisableNotifications
	config.BlockInbound = msg.BlockInbound
	config.DisableIPv6 = msg.DisableIpv6
	config.ForceRelay = msg.ForceRelay
	config.EnableSSHRoot = msg.EnableSSHRoot
	config.EnableSSHSFTP = msg.EnableSSHSFTP
	config.EnableSSHLocalPortForwarding = msg.EnableSSHLocalPortForwarding
	config.EnableSSHRemotePortForwarding = msg.EnableSSHRemotePortForwarding
	if msg.DisableSSHAuth != nil {
		config.DisableSSHAuth = msg.DisableSSHAuth
	}
	if msg.SshJWTCacheTTL != nil {
		ttl := int(*msg.SshJWTCacheTTL)
		config.SSHJWTCacheTTL = &ttl
	}
	if msg.Mtu != nil {
		mtu := uint16(*msg.Mtu)
		config.MTU = &mtu
	}
	return config, nil
}

// Login uses setup key to prepare configuration for the daemon.
func (s *Server) Login(callerCtx context.Context, msg *proto.LoginRequest) (*proto.LoginResponse, error) {
	activeProf, err := s.profileManager.GetActiveProfileState()
	if err != nil {
		return nil, fmt.Errorf("failed to get active profile state: %w", err)
	}

	// The stored config of the profile this request targets backs all three
	// gates below. It is read before anything changes daemon state, so a
	// refused login neither switches the profile nor cancels a login already
	// in progress, and it is the profile the switch further down would
	// activate.
	stored, err := s.storedLoginConfig(callerCtx, activeProf, msg)
	if err != nil {
		return nil, err
	}

	// Config-override gates. LoginRequest carries the same surface as
	// SetConfigRequest (managementUrl, PSK, ssh/rosenpass/port toggles,
	// ...), so the same protections must apply. Without these the CLI
	// command `netbird up --management-url=X` (which falls through to
	// Login when SetConfig is rejected — see cmd/up.go) would silently
	// bypass `--disable-update-settings` and any MDM policy.
	//
	// The update-settings gate is value-aware, as in SetConfig: it looks at
	// what a login would actually persist (loginOverridesInput) and refuses
	// only a real divergence from the stored config. A login that restates
	// the values already on disk changes nothing, so it must go through —
	// that is what keeps a re-login, or a container restart carrying
	// NB_MANAGEMENT_URL, working with the kill switch on.
	if s.checkUpdateSettingsDisabled() && configChangeRequested(stored, loginOverridesInput(msg)) {
		return nil, gstatus.Errorf(codes.FailedPrecondition, errUpdateSettingsDisabled)
	}

	policy, err := s.loginGatePolicy(callerCtx, stored, msg)
	if err != nil {
		return nil, err
	}
	if err := rejectMDMManagedFieldConflicts(loginRequestMDMConflicts(msg, policy)); err != nil {
		return nil, err
	}

	// Privilege gate: same restrictions as SetConfig, since LoginRequest can carry
	// the same fields.
	if err := requirePrivilegeForConfigChange(callerCtx, stored, policy, privilegedChangeFromLogin(msg)); err != nil {
		return nil, err
	}

	state := internal.CtxGetState(s.rootCtx)
	status := state.CurrentStatus()
	if status == internal.StatusConnected {
		return &proto.LoginResponse{}, nil
	}

	defer func() {
		status, err := state.Status()
		if err != nil || (status != internal.StatusNeedsLogin && status != internal.StatusLoginFailed) {
			state.Set(internal.StatusIdle)
		}
	}()

	ctx, activeProf, switched, err := s.authorizeAndPrepareLogin(callerCtx, msg)
	if err != nil {
		// The RPC boundary is where this gets recorded: nothing logs handler
		// errors for us, and a caller that retries would otherwise leave no
		// trace in the daemon log. A refusal is skipped because the gate has
		// already logged the decision, with the caller's identity.
		if gstatus.Code(err) != codes.PermissionDenied {
			log.Errorf("failed to prepare login: %v", err)
		}
		return nil, err
	}

	log.Infof("active profile: %s", activeProf.ID)

	s.mutex.Lock()

	if msg.Hostname != "" {
		// nolint
		ctx = context.WithValue(ctx, system.DeviceNameCtxKey, msg.Hostname)
	}

	s.mutex.Unlock()

	config, _, err := s.getConfig(activeProf)
	if err != nil {
		log.Errorf("failed to get active profile config: %v", err)
		return nil, fmt.Errorf("failed to get active profile config: %w", err)
	}
	if afterLoginPrepared != nil {
		afterLoginPrepared()
	}
	s.mutex.Lock()
	// SwitchProfile and Up install their own config under s.mutex. If one ran
	// since the check, its config must stay.
	current, err := s.profileManager.GetActiveProfileState()
	if err != nil {
		s.mutex.Unlock()
		return nil, fmt.Errorf("active profile state: %w", err)
	}
	if current == nil || *current != *activeProf {
		s.mutex.Unlock()
		log.Warnf("login for profile %s aborted: %s", activeProf.ID, errActiveProfileChanged)
		return nil, gstatus.Error(codes.Aborted, errActiveProfileChanged)
	}
	s.config = config
	if switched {
		s.jwtCache.clear()
	}
	s.mutex.Unlock()

	s.localMetrics.Reconcile(config.LocalMetricsEnabled, config.LocalMetricsAddress)

	// A probe that errors leaves the login undecided: Management unreachable, a
	// restart mid-request, an internal error. Those are returned for the caller
	// to retry, because turning them into an SSO prompt asks the user to solve
	// something that is not theirs to solve, and a browser login cannot succeed
	// while Management is unreachable anyway. Only Management refusing the
	// peer's key is a decision, and IsLoginRequired reports that as
	// needsLogin=true rather than an error.
	target := s.registrationTargetOf(activeProf)
	needsLogin, err := s.isLoginRequired(ctx, target, config)
	if err != nil {
		state.Set(internal.StatusLoginFailed)
		return nil, err
	}
	if !needsLogin {
		state.Set(internal.StatusIdle)
		return &proto.LoginResponse{}, nil
	}

	if msg.SetupKey == "" {
		if resp, done, err := s.loginWithMDMSetupKey(ctx, target, config, state); done {
			return resp, err
		}
		return s.startSSOLogin(ctx, msg, target, config, state)
	}

	// Setup-key path: we are about to dial Management with the key, so the
	// Connecting paint is meaningful here — unlike the SSO branch above,
	// which returns NeedsLogin and parks on the browser leg.
	state.Set(internal.StatusConnecting)

	if loginStatus, err := s.attemptLogin(ctx, target, config, msg.SetupKey, ""); err != nil {
		state.Set(loginStatus)
		return nil, err
	}

	return &proto.LoginResponse{}, nil
}

// loginWithMDMSetupKey logs in with the MDM setup key in place of a browser
// sign-in. done is false when there is no key or Management refused it, so
// the caller falls back to SSO; a transport failure is returned for the
// caller to retry, as SSO could not reach Management either.
func (s *Server) loginWithMDMSetupKey(ctx context.Context, target registrationTarget, config *profilemanager.Config, state statusSetter) (*proto.LoginResponse, bool, error) {
	setupKey, ok := mdmSetupKey(config)
	if !ok {
		return nil, false, nil
	}

	state.Set(internal.StatusConnecting)
	loginStatus, err := s.attemptLogin(ctx, target, config, setupKey, "")
	switch {
	case err == nil:
		log.Info("MDM setup key logged the peer in")
		return &proto.LoginResponse{}, true, nil
	case isTransientEnrollError(err):
		state.Set(loginStatus)
		return nil, true, err
	case auth.IsPeerLoginExpired(err):
		log.Debug("peer login expired, the MDM setup key cannot renew it, falling back to SSO")
		return nil, false, nil
	default:
		log.Warnf("MDM setup key refused by Management, falling back to SSO: %v", err)
		return nil, false, nil
	}
}

// startSSOLogin opens the interactive leg of a login: it reuses the in-flight
// OAuth flow when one is still valid for the same client, and otherwise
// requests fresh auth info and parks the daemon on StatusNeedsLogin.
func (s *Server) startSSOLogin(ctx context.Context, msg *proto.LoginRequest, target registrationTarget, config *profilemanager.Config, state statusSetter) (*proto.LoginResponse, error) {
	hint := ""
	if msg.Hint != nil {
		hint = *msg.Hint
	}
	oAuthFlow, err := auth.NewOAuthFlow(ctx, config, msg.IsUnixDesktopClient, false, hint, false)
	if err != nil {
		state.Set(internal.StatusLoginFailed)
		return nil, err
	}

	s.mutex.Lock()
	promptForAccount := s.forceAccountPrompt
	s.forceAccountPrompt = false
	s.mutex.Unlock()
	if promptForAccount && auth.RetryFlowForAccount(oAuthFlow) == nil {
		// The device flow cannot ask; run it as-is. accountPrompted still goes
		// true below so a second mismatch is let through instead of looping.
		log.Warnf("the previous login returned a different account, but this flow cannot ask the IdP to choose one")
	}

	if resp := s.reuseOAuthFlow(ctx, oAuthFlow, config, state, promptForAccount); resp != nil {
		return resp, nil
	}

	authInfo, err := oAuthFlow.RequestAuthInfo(ctx)
	if err != nil {
		log.Errorf("getting a request OAuth flow failed: %v", err)
		return nil, err
	}

	if err := s.replaceOAuthFlow(oauthAuthFlow{
		flow:            oAuthFlow,
		info:            authInfo,
		config:          config,
		expiresAt:       time.Now().Add(time.Duration(authInfo.ExpiresIn) * time.Second),
		hint:            hint,
		accountPrompted: promptForAccount,
		target:          target,
	}); err != nil {
		return nil, err
	}

	state.Set(internal.StatusNeedsLogin)

	return &proto.LoginResponse{
		NeedsSSOLogin:           true,
		VerificationURI:         authInfo.VerificationURI,
		VerificationURIComplete: authInfo.VerificationURIComplete,
		UserCode:                authInfo.UserCode,
	}, nil
}

// replaceOAuthFlow installs next as the shared OAuth flow record and takes over
// the wait it displaces, so a WaitSSOLogin still parked on the old flow is not
// left without an owner: nothing would preempt it, and it could go on to run
// attemptLogin or mutate the record behind the new flow.
//
// The displaced cancel is read in the same critical section that replaces the
// record, so two callers racing here cannot both take the same predecessor. The
// cancel runs after the unlock — the displaced wait takes s.mutex as it unwinds.
//
// A flow opened for a profile that is no longer active is refused: the switch
// already dropped the pending flows, and storing this one would let the new
// profile's waiter collect it.
func (s *Server) replaceOAuthFlow(next oauthAuthFlow) error {
	s.mutex.Lock()
	if !sameLoginTarget(s.config, next.config) {
		s.mutex.Unlock()
		log.Warnf("auth flow discarded: %s", errActiveProfileChanged)
		return gstatus.Error(codes.Aborted, errActiveProfileChanged)
	}
	staleCancel := s.oauthAuthFlow.waitCancel
	s.oauthAuthFlow = next
	s.mutex.Unlock()

	if staleCancel != nil {
		staleCancel()
	}
	return nil
}

func (s *Server) expireOAuthFlow(flow auth.OAuthFlow) {
	s.mutex.Lock()
	if s.oauthAuthFlow.flow == flow {
		s.oauthAuthFlow.expiresAt = time.Now()
	}
	s.mutex.Unlock()
}

// reuseOAuthFlow returns the cached auth info when the previous flow targets
// the same client and still has enough life left, and otherwise cancels the
// stale wait and returns nil so the caller requests a fresh flow.
//
// A flow opened for another peer key or Management is never reused: its token
// would be submitted with that flow's config, not this login's.
//
// promptForAccount rules reuse out: the cached flow was built without the
// account prompt, so handing its URL back would repeat the silent
// authorization that returned the wrong account — and with the flag already
// consumed, no later round would ask either. The predecessor's wait is still
// cancelled on the way out, so it is not orphaned on its device-code window.
//
// The whole decision runs off one snapshot taken under s.mutex: a concurrent
// WaitSSOLogin replaces waitCancel and expires the flow, so reading the fields
// one at a time could cancel a wait that no longer belongs to the flow just
// judged stale, or answer with auth info from a flow that was already replaced.
// The cancel itself is called after unlocking — it runs arbitrary teardown, and
// WaitSSOLogin takes s.mutex on the way out.
func (s *Server) reuseOAuthFlow(ctx context.Context, oAuthFlow auth.OAuthFlow, config *profilemanager.Config, state statusSetter, promptForAccount bool) *proto.LoginResponse {
	s.mutex.Lock()
	current := s.oauthAuthFlow
	s.mutex.Unlock()

	if current.flow == nil || !sameLoginTarget(current.config, config) || current.flow.GetClientID(ctx) != oAuthFlow.GetClientID(ctx) {
		return nil
	}

	if promptForAccount || !current.expiresAt.After(time.Now().Add(90*time.Second)) {
		log.Warnf("canceling previous waiting execution")
		if current.waitCancel != nil {
			current.waitCancel()
		}
		return nil
	}

	log.Debugf("using previous oauth flow info")
	state.Set(internal.StatusNeedsLogin)
	return &proto.LoginResponse{
		NeedsSSOLogin:           true,
		VerificationURI:         current.info.VerificationURI,
		VerificationURIComplete: current.info.VerificationURIComplete,
		UserCode:                current.info.UserCode,
	}
}

// sameLoginTarget reports whether two configs log the same peer in to the same
// Management. A config without a key names no peer, so it matches nothing.
func sameLoginTarget(a, b *profilemanager.Config) bool {
	if a == nil || b == nil || a.PrivateKey == "" {
		return false
	}
	return a.PrivateKey == b.PrivateKey && urlString(a.ManagementURL) == urlString(b.ManagementURL)
}

func urlString(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.String()
}

// WaitSSOLogin validates the supplied userCode against the in-flight OAuth
// device/PKCE flow and blocks until the user finishes the browser leg.
//
// The daemon holds StatusNeedsLogin for the whole browser wait (set on
// entry): the login is not done until the token returns, so a client that
// (re)attaches mid-wait — a restarted UI, a second `netbird up` — reads
// "login required" and offers the affordance, instead of a Connecting that
// never resolves. The wait is also tied to the caller's context (see the
// goroutine below), so a client that goes away cancels the wait instead of
// orphaning it on rootCtx until the device-code window expires.
//
// State transitions on exit:
//
//	┌──────────────────────────────────────────┬──────────────────────────────────┐
//	│ Outcome                                  │ contextState                     │
//	├──────────────────────────────────────────┼──────────────────────────────────┤
//	│ Success → loginAttempt ok                │ NeedsLogin held; the caller's Up │
//	│                                          │   drives Connecting → Connected  │
//	│ Success → loginAttempt → still-NeedsLogin│ StatusNeedsLogin (loginAttempt)  │
//	│ Success → loginAttempt error             │ StatusLoginFailed (loginAttempt) │
//	│ UserCode mismatch                        │ StatusLoginFailed                │
//	│ WaitToken: context.Canceled              │ NeedsLogin held. Caller gone     │
//	│   (caller went away — UI restart /       │   (UI/CLI) → a fresh client      │
//	│   Ctrl+C — or internal abort: profile    │   shows the login affordance;    │
//	│   switch / app quit / another            │   internal aborts are            │
//	│   WaitSSOLogin via actCancel/waitCancel) │   overwritten by the next Up.    │
//	│ WaitToken: context.DeadlineExceeded      │ StatusNeedsLogin                 │
//	│   (OAuth device-code window expired      │   (retryable; the UI's "Connect" │
//	│   while waiting on the browser leg)      │   re-enters the Login flow)      │
//	│ WaitToken: any other error               │ StatusLoginFailed                │
//	│   (access_denied, expired_token, HTTP    │   (genuine auth/IO failure;      │
//	│   failure, token validation rejection)   │   surfaced verbatim to caller)   │
//	└──────────────────────────────────────────┴──────────────────────────────────┘
//
// The defer still applies a StatusIdle fallback for the early
// oauth-flow-not-initialized return (before the entry Set), so a half state
// doesn't leak when there is nothing to wait on.
func (s *Server) WaitSSOLogin(callerCtx context.Context, msg *proto.WaitSSOLoginRequest) (*proto.WaitSSOLoginResponse, error) {
	s.mutex.Lock()
	if s.actCancel != nil {
		s.actCancel()
	}
	ctx, cancel := context.WithCancel(s.rootCtx)

	// Tie the in-flight browser wait to the caller. ctx stays rooted in
	// rootCtx so CtxGetState resolves the daemon's contextState, but if the
	// UI window or CLI that drove the login goes away mid-flow (restart,
	// Ctrl+C) the gRPC callerCtx cancels and we cancel the wait instead of
	// orphaning it on rootCtx until the OAuth device-code window expires.
	// The goroutine exits as soon as either context completes, so it can't
	// outlive the RPC.
	go func() {
		select {
		case <-callerCtx.Done():
			cancel()
		case <-ctx.Done():
		}
	}()

	md, ok := metadata.FromIncomingContext(callerCtx)
	if ok {
		ctx = metadata.NewOutgoingContext(ctx, md)
	}

	if msg.Hostname != "" {
		// nolint
		ctx = context.WithValue(ctx, system.DeviceNameCtxKey, msg.Hostname)
	}

	s.actCancel = cancel
	// One snapshot of the flow this wait belongs to. hint and accountPrompted
	// are judged against the token that comes back below, and WaitToken blocks
	// for the whole browser leg: a concurrent Login or RequestJWTAuth replaces
	// s.oauthAuthFlow meanwhile, so re-reading them after the wait would judge
	// this flow's token against another flow's account.
	pending := s.oauthAuthFlow
	flow := pending.flow
	s.mutex.Unlock()

	if flow == nil {
		return nil, gstatus.Errorf(codes.Internal, "oauth flow is not initialized")
	}

	state := internal.CtxGetState(ctx)
	defer func() {
		s, err := state.Status()
		if err != nil || (s != internal.StatusNeedsLogin && s != internal.StatusLoginFailed) {
			state.Set(internal.StatusIdle)
		}
	}()

	// Hold NeedsLogin for the whole browser wait — the login is not done
	// until the token returns, so a client that (re)attaches mid-wait
	// (restarted UI, second `netbird up`) reads "login required" and offers
	// the affordance instead of a Connecting that never resolves.
	state.Set(internal.StatusNeedsLogin)

	flowInfo := pending.info

	if flowInfo.UserCode != msg.UserCode {
		state.Set(internal.StatusLoginFailed)
		return nil, gstatus.Errorf(codes.InvalidArgument, "sso user code is invalid")
	}

	waitCTX, cancel := context.WithCancel(ctx)
	defer cancel()

	// Swap in this wait's cancel and take over the one it displaces in a single
	// critical section, so two WaitSSOLogin calls racing here cannot both read
	// the same predecessor and leave one wait uncancelled. Cancelling happens
	// after the unlock: the displaced wait takes s.mutex as it unwinds.
	s.mutex.Lock()
	if s.oauthAuthFlow.flow != flow {
		s.mutex.Unlock()
		return nil, gstatus.Errorf(codes.Canceled, "sso login was replaced by a newer login")
	}
	staleCancel := s.oauthAuthFlow.waitCancel
	s.oauthAuthFlow.waitCancel = cancel
	s.mutex.Unlock()

	if staleCancel != nil {
		staleCancel()
	}

	tokenInfo, err := flow.WaitToken(waitCTX, flowInfo)
	if err != nil {
		s.expireOAuthFlow(flow)
		switch {
		case errors.Is(err, context.Canceled):
			// External abort. If our caller cancelled (the client closed
			// the browser-login popup, or the UI went away — callerCtx is
			// done), clear the abandoned OAuth flow so a fresh Login starts
			// a new device code instead of reusing this one. The entry
			// NeedsLogin stays in place, so a reattaching client shows the
			// login affordance. An internal abort (actCancel from a new
			// Login/WaitSSOLogin, callerCtx still live) leaves the flow for
			// the new owner — don't clobber it.
			if callerCtx.Err() != nil {
				s.mutex.Lock()
				if s.oauthAuthFlow.flow == flow {
					s.oauthAuthFlow = oauthAuthFlow{}
				}
				s.mutex.Unlock()
			}
		case errors.Is(err, context.DeadlineExceeded):
			// OAuth device-code window expired with no user action.
			// Retryable — leave the daemon in NeedsLogin so the UI
			// keeps the Login affordance instead of reading as a
			// hard failure.
			state.Set(internal.StatusNeedsLogin)
		default:
			state.Set(internal.StatusLoginFailed)
		}
		log.Errorf("waiting for browser login failed: %v", err)
		return nil, err
	}

	s.expireOAuthFlow(flow)

	if !tokenInfo.MatchesAccount(pending.hint) {
		if !pending.accountPrompted {
			// The IdP answered from a session belonging to another account. The
			// browser for this flow is gone, so a new URL cannot be handed out
			// here — arm the prompt for the user's next connect and fail this
			// round. Never log in with the token: on a registered peer the
			// server would reject it, and on a fresh one it would silently
			// register the peer under the wrong account.
			log.Warnf("login returned an account other than the one this profile is bound to; the next connect will ask the IdP to choose")
			s.mutex.Lock()
			if s.oauthAuthFlow.flow == flow {
				s.oauthAuthFlow = oauthAuthFlow{}
				s.forceAccountPrompt = true
			}
			s.mutex.Unlock()
			state.Set(internal.StatusNeedsLogin)
			return nil, gstatus.Errorf(codes.FailedPrecondition, "the login used a different account than this profile; connect again to choose the account")
		}
		// Already asked once; the account may legitimately differ (a changed
		// email address). Refusing again would lock the user out of the profile,
		// and the management server still rejects a token that does not own the
		// peer.
		log.Warnf("login still returned a different account after the prompt, continuing with it")
	}

	if loginStatus, err := s.attemptLogin(ctx, pending.target, pending.config, "", tokenInfo.GetTokenToUse()); err != nil {
		state.Set(loginStatus)
		return nil, err
	}

	log.Infof("SSO login flow finished, returning success to caller")
	return &proto.WaitSSOLoginResponse{
		Email: tokenInfo.Email,
	}, nil
}

// switchProfileForUp switches to the profile named in msg, if any, and drops
// the pending auth flows of the profile it left. The caller holds s.mutex.
func (s *Server) switchProfileForUp(callerCtx context.Context, msg *proto.UpRequest) error {
	if msg == nil || msg.ProfileName == nil {
		return nil
	}
	resolved, err := s.targetProfile(callerCtx)
	if err != nil {
		return err
	}
	if err := s.admitSwitch(resolved); err != nil {
		return err
	}
	switched, err := s.switchProfileIfNeeded(callerCtx, resolved)
	if err != nil {
		log.Errorf("failed to switch profile: %v", err)
		return err
	}
	if switched {
		s.dropPendingAuthFlows()
	}
	return nil
}

// admitIsolation refuses a connect that session isolation does not allow for
// the profile and otherwise wakes the isolation loop. It is a no-op when
// isolation is off.
func (s *Server) admitIsolation(config *profilemanager.Config, profileID profilemanager.ID) error {
	if s.isolation == nil {
		return nil
	}
	if err := s.isolation.checkConnect(config, profileID); err != nil {
		return gstatus.Error(codes.FailedPrecondition, err.Error())
	}
	s.isolation.kick()
	return nil
}

// admitSwitch checks session isolation for the profile about to be selected,
// so a refused connect or select leaves the active profile alone. The caller
// holds s.mutex.
func (s *Server) admitSwitch(resolved *profilemanager.Profile) error {
	if s.isolation == nil {
		return nil
	}
	activeProf, err := s.profileManager.GetActiveProfileState()
	if err != nil {
		return fmt.Errorf("active profile state: %w", err)
	}
	if s.isActiveProfile(activeProf, resolved) {
		return nil
	}
	config, err := s.storedProfileConfig(resolved)
	if err != nil {
		return fmt.Errorf("read profile %s: %w", resolved.ID, err)
	}
	return s.admitIsolation(config, resolved.ID)
}

// requireUpStillAllowed repeats the gate's decision for an Up: it approved a plain
// Up for the profile active then, and a named one while no other user's connection
// ran. Both can have changed since. The caller holds s.mutex.
func (s *Server) requireUpStillAllowed(ctx context.Context, msg *proto.UpRequest) error {
	if msg == nil || msg.ProfileName == nil {
		return s.requireTargetStillActive(ctx)
	}
	return s.requireNoOtherUsersSession(ctx)
}

// Up starts engine work in the daemon.
func (s *Server) Up(callerCtx context.Context, msg *proto.UpRequest) (*proto.UpResponse, error) {
	log.Infof("up request received")
	s.mutex.Lock()
	if err := s.requireUpStillAllowed(callerCtx, msg); err != nil {
		s.mutex.Unlock()
		return nil, err
	}
	// clientRunning is the daemon-intent flag (set by previous Up/Start, cleared
	// by Down). connectionGoroutineRunning() reports whether the previous retry-loop
	// goroutine is still trying. When intent is up AND goroutine is alive,
	// the existing engine is on the job — just wait for it. When intent
	// is up but the goroutine has given up (backoff exhausted) OR when
	// intent is down, fall through to spawn a fresh retry loop.
	if s.clientRunning && s.connectionGoroutineRunning() {
		state := internal.CtxGetState(s.rootCtx)
		status, err := state.Status()
		if err != nil {
			s.mutex.Unlock()
			return nil, err
		}
		if status == internal.StatusNeedsLogin {
			s.actCancel()
		}
		s.mutex.Unlock()

		return s.waitForUp(callerCtx)
	}
	if err := RestoreResidualState(callerCtx, s.profileManager.GetStatePath()); err != nil {
		log.Warnf(errRestoreResidualState, err)
	}

	state := internal.CtxGetState(s.rootCtx)

	// if current state contains any error, return it
	// in all other cases we can continue execution only if status is idle and up command was
	// not in the progress or already successfully established connection.
	status, err := state.Status()
	if err != nil {
		s.mutex.Unlock()
		return nil, err
	}

	// StatusNeedsLogin is a legitimate fresh-start entry state: a successful
	// WaitSSOLogin deliberately leaves the daemon in NeedsLogin (the login is
	// done, the token is in hand, but the engine hasn't been brought up yet —
	// see WaitSSOLogin's state-transition table). The same holds after a
	// mid-session expiry tore the engine down (clientRunning == false) and the
	// user re-authenticated. In both cases the caller's Up is expected to drive
	// the connection; treat NeedsLogin like Idle and reset to Idle so the
	// engine's own StatusConnecting → StatusConnected progression starts from a
	// clean slate. Without this, the first Up after an SSO login fails with
	// "up already in progress" and the user has to trigger Up a second time
	// (CLI: re-run `netbird up`; GUI: click Connect again).
	if status == internal.StatusNeedsLogin {
		status = internal.StatusIdle
		state.Set(internal.StatusIdle)
	}

	if status != internal.StatusIdle {
		s.mutex.Unlock()
		return nil, fmt.Errorf("up already in progress: current status %s", status)
	}

	// it should be nil here, but in case it isn't we cancel it.
	if s.actCancel != nil {
		s.actCancel()
	}
	ctx, cancel := context.WithCancel(s.rootCtx)
	md, ok := metadata.FromIncomingContext(callerCtx)
	if ok {
		ctx = metadata.NewOutgoingContext(ctx, md)
	}

	s.actCancel = cancel

	if s.config == nil {
		s.mutex.Unlock()
		return nil, fmt.Errorf("config is not defined, please call login command first")
	}

	if err := s.switchProfileForUp(callerCtx, msg); err != nil {
		s.mutex.Unlock()
		return nil, err
	}
	activeProf, err := s.profileManager.GetActiveProfileState()
	if err != nil {
		s.mutex.Unlock()
		log.Errorf("failed to get active profile state: %v", err)
		return nil, fmt.Errorf("failed to get active profile state: %w", err)
	}

	log.Infof("active profile: %s", activeProf.ID)

	config, _, err := s.getConfig(activeProf)
	if err != nil {
		s.mutex.Unlock()
		log.Errorf("failed to get active profile config: %v", err)
		return nil, fmt.Errorf("failed to get active profile config: %w", err)
	}
	if err := s.admitIsolation(config, activeProf.ID); err != nil {
		s.mutex.Unlock()
		return nil, err
	}
	s.config = config

	s.statusRecorder.UpdateManagementAddress(s.config.ManagementURL.String())
	s.statusRecorder.UpdateRosenpass(s.config.RosenpassEnabled, s.config.RosenpassPermissive)
	s.statusRecorder.UpdateMLKEM(s.config.MLKEMInEffect())
	s.localMetrics.Reconcile(s.config.LocalMetricsEnabled, s.config.LocalMetricsAddress)

	if err := s.spawnConnection(ctx, s.config, activeProf); err != nil {
		s.mutex.Unlock()
		return nil, gstatus.Error(codes.Unavailable, err.Error())
	}
	s.publishConfigChangedEvent(proto.MetadataSourceUpRPC)

	s.mutex.Unlock()
	if msg.GetAsync() {
		return &proto.UpResponse{}, nil
	}
	return s.waitForUp(callerCtx)
}

// todo: handle potential race conditions
func (s *Server) waitForUp(callerCtx context.Context) (*proto.UpResponse, error) {
	timeoutCtx, cancel := context.WithTimeout(callerCtx, 50*time.Second)
	defer cancel()

	select {
	case <-s.clientGiveUpChan:
		return nil, fmt.Errorf("client gave up to connect")
	case <-s.clientRunningChan:
		s.isSessionActive.Store(true)
		return &proto.UpResponse{}, nil
	case <-callerCtx.Done():
		log.Debug("context done, stopping the wait for engine to become ready")
		return nil, callerCtx.Err()
	case <-timeoutCtx.Done():
		log.Debug("up is timed out, stopping the wait for engine to become ready")
		return nil, timeoutCtx.Err()
	}
}

// storedProfileConfig loads the on-disk config of the profile a request
// targets, so a privileged-change decision can be made against the values the
// profile currently holds. A profile that has no config file yet yields nil,
// which every caller must read as "nothing enabled yet".
func (s *Server) storedProfileConfig(resolved *profilemanager.Profile) (*profilemanager.Config, error) {
	path := resolved.Path
	if path == "" {
		path = profilemanager.DefaultConfigPath
	}

	return s.storedConfigAtPath(path)
}

// storedLoginConfig loads the on-disk config of the profile a login request
// targets: the one it names, or the active one when it names none. Used to decide
// a privileged change before the request is allowed to switch profiles.
func (s *Server) storedLoginConfig(ctx context.Context, activeProf *profilemanager.ActiveProfileState, msg *proto.LoginRequest) (*profilemanager.Config, error) {
	if msg.ProfileName == nil {
		cfgPath, err := s.profileManager.ActiveProfilePath(activeProf)
		if err != nil {
			return nil, fmt.Errorf("active profile file path: %w", err)
		}
		return s.storedConfigAtPath(cfgPath)
	}

	// Mirrors switchProfileIfNeeded, so this reads the very profile the switch
	// would activate.
	resolved, err := s.targetProfile(ctx)
	if err != nil {
		return nil, err
	}
	return s.storedProfileConfig(resolved)
}

// storedConfigAtPath reads a profile config file as written, without the MDM
// policy, yielding nil when the file does not exist yet. The privilege gate
// lays the policy on top itself, so it can check both the file and the config
// the engine runs.
//
// Reading it has no side effect: profilemanager.GetExistingConfig does not
// write, so a request that the gates go on to refuse leaves the profile file as
// it found it.
func (s *Server) storedConfigAtPath(path string) (*profilemanager.Config, error) {
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil, nil //nolint:nilnil
		}
		return nil, fmt.Errorf("stat profile config: %w", err)
	}

	cfg, err := profilemanager.GetExistingConfig(path)
	if err != nil {
		return nil, fmt.Errorf("read profile config: %w", err)
	}
	return cfg, nil
}

// callerIdentity returns the kernel-authenticated identity of the RPC caller.
//
// Every profile-addressing RPC scopes itself with this rather than with the
// username its request carries: that field is whatever the client chose to
// send, so scoping by it lets any local caller address another user's profile.
// The username fields on the wire are kept for compatibility and ignored.
func callerIdentity(ctx context.Context) (ipcauth.Identity, error) {
	id, ok := ipcauth.CallerIdentity(ctx)
	if !ok {
		return ipcauth.Identity{}, gstatus.Error(codes.Unauthenticated, "caller identity could not be verified on the daemon control channel")
	}
	return id, nil
}

// switchProfileIfNeeded makes the profile the gate resolved the active one and
// installs its config, and reports whether the active profile changed. The
// caller holds s.mutex.
//
// The gate authorizes against the active profile while handlers act on
// s.config, so the two change together: the config is loaded before the switch
// is recorded, and a failure here leaves both as they were. A switch that
// succeeded stays in place even if the caller fails later.
func (s *Server) switchProfileIfNeeded(ctx context.Context, resolved *profilemanager.Profile) (bool, error) {
	activeProf, err := s.profileManager.GetActiveProfileState()
	if err != nil {
		return false, fmt.Errorf("active profile state: %w", err)
	}
	if s.isActiveProfile(activeProf, resolved) {
		return false, nil
	}

	if s.checkProfilesDisabled() {
		log.Errorf("profiles are disabled, you cannot use this feature without profiles enabled")
		return false, gstatus.Errorf(codes.Unavailable, errProfilesDisabled)
	}

	if err := s.requireNoOtherUsersSession(ctx); err != nil {
		return false, err
	}

	next := &profilemanager.ActiveProfileState{
		ID:       resolved.ID,
		Username: legacyDirHint(resolved),
	}
	config, _, err := s.getConfig(next)
	if err != nil {
		return false, fmt.Errorf("load config of profile %s: %w", resolved.ID, err)
	}

	log.Infof("switching to profile %s (%s)", resolved.Name, resolved.ID)
	if err := s.profileManager.SetActiveProfileState(next); err != nil {
		return false, fmt.Errorf("set active profile state: %w", err)
	}
	s.config = config

	return true, nil
}

// requireNoOtherUsersSession refuses the caller while a session someone else
// holds is running. It repeats the gate's check, since such a session may have
// started after the gate ran. The caller holds s.mutex.
func (s *Server) requireNoOtherUsersSession(ctx context.Context) error {
	if !s.clientRunning || ipcauth.ProfileOwnershipDisabled() {
		return nil
	}
	id, ok := ipcauth.CallerIdentity(ctx)
	if !ok {
		return gstatus.Error(codes.PermissionDenied, "caller identity could not be verified on the daemon control channel")
	}
	if ipcauth.IsPrivilegedCaller(id) {
		return nil
	}
	if holder, _ := s.sessionHolderLocked(); holder.Matches(id) {
		return nil
	}
	return gstatus.Error(codes.PermissionDenied, errSessionStarted)
}

// requireTargetStillActive refuses a request that names no profile once a switch
// has moved the active profile away from the one the gate authorized, since the
// handler acts on s.config and would reach a profile nobody checked. The caller
// holds s.mutex.
func (s *Server) requireTargetStillActive(ctx context.Context) error {
	if _, ok := ipcauth.TargetFromContext(ctx); !ok {
		// The gate hands the authorized profile to every request it admits to
		// these handlers, so none means an in-process call such as the sleep
		// handler's Up, which acts for the daemon itself.
		return nil
	}

	target, err := s.targetProfile(ctx)
	if err != nil {
		return err
	}
	activeProf, err := s.profileManager.GetActiveProfileState()
	if err != nil {
		return fmt.Errorf("active profile state: %w", err)
	}
	if !s.isActiveProfile(activeProf, target) {
		log.Warnf("request for profile %s aborted: %s", target.ID, errActiveProfileChanged)
		return gstatus.Error(codes.Aborted, errActiveProfileChanged)
	}
	return nil
}

func (s *Server) dropPendingAuthFlows() {
	// A pending login flow and the account-prompt flag describe the previous
	// profile's login; carried across a switch they would judge the new
	// profile's token against the old profile's account. CancelFunc is
	// non-blocking, so calling it under the mutex is safe.
	if cancel := s.oauthAuthFlow.waitCancel; cancel != nil {
		cancel()
	}
	s.oauthAuthFlow = oauthAuthFlow{}
	s.forceAccountPrompt = false

	// A pending session extend belongs to the previous profile too: its device
	// code was issued by that profile's IdP client, and WaitExtendAuthSession
	// would submit the resulting token against the new profile's engine.
	s.extendAuthSessionFlow.CancelWait()
	s.extendAuthSessionFlow.Clear()

	s.jwtCache.clear()
}

// SwitchProfile switches the active profile in the daemon.
func (s *Server) SwitchProfile(callerCtx context.Context, msg *proto.SwitchProfileRequest) (*proto.SwitchProfileResponse, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if msg != nil && msg.ProfileName != nil {
		resolved, err := s.targetProfile(callerCtx)
		if err != nil {
			return nil, err
		}
		if err := s.admitSwitch(resolved); err != nil {
			return nil, err
		}
		if _, err := s.switchProfileIfNeeded(callerCtx, resolved); err != nil {
			log.Errorf("failed to switch profile: %v", err)
			return nil, err
		}
	}
	activeProf, err := s.profileManager.GetActiveProfileState()
	if err != nil {
		log.Errorf("failed to get active profile state: %v", err)
		return nil, fmt.Errorf("failed to get active profile state: %w", err)
	}
	config, _, err := s.getConfig(activeProf)
	if err != nil {
		log.Errorf("failed to get default profile config: %v", err)
		return nil, fmt.Errorf("failed to get default profile config: %w", err)
	}

	s.config = config
	s.localMetrics.Reconcile(config.LocalMetricsEnabled, config.LocalMetricsAddress)

	s.dropPendingAuthFlows()

	if msg != nil && msg.ProfileName != nil {
		s.publishProfileListChanged(*msg.ProfileName)
	}

	return &proto.SwitchProfileResponse{Id: activeProf.ID.String()}, nil
}

// Down engine work in the daemon.
func (s *Server) Down(ctx context.Context, _ *proto.DownRequest) (*proto.DownResponse, error) {
	s.mutex.Lock()

	giveUpChan := s.clientGiveUpChan

	if err := s.cleanupConnection(); err != nil {
		s.mutex.Unlock()
		if errors.Is(err, ErrServiceNotUp) {
			log.Debugf("Down called while service not up: %v", err)
			return nil, err
		}
		log.Errorf("failed to shut down properly: %v", err)
		return nil, err
	}

	s.mutex.Unlock()

	// Wait for the connectWithRetryRuns goroutine to finish with a short timeout.
	// This prevents the goroutine from setting ErrResetConnection after Down() returns.
	// The giveUpChan is closed by the goroutine's deferred cleanup (see
	// connectWithRetryRuns) on every exit path. A timeout here typically
	// means the goroutine is still wedged inside a slow teardown step.
	if giveUpChan != nil {
		select {
		case <-giveUpChan:
			log.Debugf("client goroutine finished, giveUpChan closed")
		case <-time.After(5 * time.Second):
			log.Warnf("timeout waiting for client goroutine to finish, proceeding anyway")
		}
	}

	// Set Idle only after the retry goroutine has exited (or timed out).
	// Setting it earlier races with the goroutine's own Set(StatusConnecting)
	// at the top of each retry attempt, which would leave the snapshot
	// stuck at Connecting long after the user asked to disconnect.
	internal.CtxGetState(s.rootCtx).Set(internal.StatusIdle)

	// Clear stale management/signal errors so the next Up() (typically for a
	// different profile) starts with a clean status snapshot. Without this,
	// a managementError left over from a LoginFailed cycle persists in the
	// statusRecorder and appears in the new profile's initial
	// SubscribeStatus snapshot, making the new profile look like it also
	// failed to log in.
	s.statusRecorder.MarkManagementDisconnected(nil)
	s.statusRecorder.MarkSignalDisconnected(nil)

	return &proto.DownResponse{}, nil
}

// clearPendingAuthFlows drops both pending authentication flows and wakes their
// waiters. A flow is only ever authorized against the profile that was active
// when it started, so leaving one behind across a switch or a logout would hand
// its result to whoever owns the profile that comes next.
//
// The caller holds s.mutex.
func (s *Server) clearPendingAuthFlows() {
	if s.oauthAuthFlow.waitCancel != nil {
		s.oauthAuthFlow.waitCancel()
	}
	s.oauthAuthFlow = oauthAuthFlow{}

	s.extendAuthSessionFlow.CancelWait()
	s.extendAuthSessionFlow.Clear()
}

func (s *Server) cleanupConnection() error {
	s.clearPendingAuthFlows()

	if s.actCancel == nil {
		return ErrServiceNotUp
	}

	// Daemon intent flips to "down" — all callers (Down RPC,
	// Logout RPC handlers) tear down the connection because the user
	// explicitly asked for it. MDM restart does NOT go through this
	// path, so its clientRunning stays true.
	s.clientRunning = false

	// Capture the engine reference before cancelling the context.
	// After actCancel(), the connectWithRetryRuns goroutine wakes up
	// and sets connectClient.engine = nil, causing connectClient.Stop()
	// to skip the engine shutdown entirely.
	var engine *internal.Engine
	if s.connectClient != nil {
		engine = s.connectClient.Engine()
	}

	s.actCancel()

	if s.connectClient == nil {
		return nil
	}

	// TODO: consider calling s.connectClient.Stop() instead of engine.Stop().
	// actCancel() lets the run loop stop the engine too, so both stop it
	// concurrently; ConnectClient.Stop cancels and waits for the run loop,
	// making the run loop the sole owner of engine shutdown.
	if engine != nil {
		if err := engine.Stop(); err != nil {
			log.Errorf("failed to stop engine during cleanup: %v", err)
		}
	}

	s.connectClient = nil
	s.isSessionActive.Store(false)

	log.Infof("service is down")

	return nil
}

func (s *Server) Logout(ctx context.Context, msg *proto.LogoutRequest) (*proto.LogoutResponse, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if msg.ProfileName != nil && *msg.ProfileName != "" {
		return s.handleProfileLogout(ctx, msg)
	}

	return s.handleActiveProfileLogout(ctx)
}

func (s *Server) handleProfileLogout(ctx context.Context, msg *proto.LogoutRequest) (*proto.LogoutResponse, error) {
	resolved, err := s.targetProfile(ctx)
	if err != nil {
		return nil, err
	}

	activeProf, err := s.profileManager.GetActiveProfileState()
	if err != nil {
		return nil, gstatus.Errorf(codes.FailedPrecondition, "failed to get active profile state: %v", err)
	}

	if err := s.validateProfileLogout(resolved.ID, s.isActiveProfile(activeProf, resolved)); err != nil {
		return nil, err
	}

	if err := s.logoutFromProfile(ctx, resolved); err != nil {
		log.Errorf("failed to logout from profile %s: %v", resolved.ID, err)
		// A refused deregistration is already a status error carrying the reason
		// and the command to run; rewrapping it as Internal would flatten both
		// into a gRPC dump for the user.
		if _, isStatus := gstatus.FromError(err); isStatus {
			return nil, err
		}
		return nil, gstatus.Errorf(codes.Internal, "logout: %v", err)
	}

	s.cleanupAfterProfileLogout(resolved)

	return &proto.LogoutResponse{}, nil
}

// cleanupAfterProfileLogout tears the connection down and asks for a new login
// when the profile that was just deregistered is the one the daemon is running.
// The active profile is read again here rather than reused from the pre-flight
// check: Login switches profiles under guardedConfigMu, which this path does not
// hold, so a login that landed meanwhile must not have its fresh connection
// dropped by a logout that targeted the profile it replaced.
func (s *Server) cleanupAfterProfileLogout(profile *profilemanager.Profile) {
	activeProf, err := s.profileManager.GetActiveProfileState()
	if err != nil {
		log.Errorf("failed to get active profile state after logout from profile %s: %v", profile.ID, err)
		return
	}

	if !s.isActiveProfile(activeProf, profile) {
		return
	}

	if err := s.cleanupConnection(); err != nil && !errors.Is(err, ErrServiceNotUp) {
		log.Errorf("failed to cleanup connection: %v", err)
	}
	s.jwtCache.clear()
	state := internal.CtxGetState(s.rootCtx)
	state.Set(internal.StatusNeedsLogin)
}

func (s *Server) handleActiveProfileLogout(ctx context.Context) (*proto.LogoutResponse, error) {
	if err := s.requireTargetStillActive(ctx); err != nil {
		return nil, err
	}

	if s.config == nil {
		activeProf, err := s.profileManager.GetActiveProfileState()
		if err != nil {
			return nil, gstatus.Errorf(codes.FailedPrecondition, "failed to get active profile state: %v", err)
		}

		config, _, err := s.getConfig(activeProf)
		if err != nil {
			return nil, gstatus.Errorf(codes.FailedPrecondition, "not logged in")
		}
		s.config = config
	}

	if err := s.sendLogoutRequest(ctx); err != nil {
		log.Errorf("failed to send logout request: %v", err)
		return nil, err
	}

	if err := s.cleanupConnection(); err != nil && !errors.Is(err, ErrServiceNotUp) {
		// todo review to update the status in case any type of error
		log.Errorf("failed to cleanup connection: %v", err)
		return nil, err
	}
	s.jwtCache.clear()

	state := internal.CtxGetState(s.rootCtx)
	state.Set(internal.StatusNeedsLogin)

	return &proto.LogoutResponse{}, nil
}

// provisionProfileIdentity resolves the active profile's config and puts the
// keys that identify the peer on disk, reporting whether the config file
// already existed.
//
// This is the daemon's provisioning point: the config resolved here is the one
// the peer runs with, so it needs its identity, and that has to reach disk — a
// key that stays in memory would come back different on the next start and
// re-register the peer. Reads themselves are pure, so the write is here, in
// the open, instead of hiding inside the reader.
func provisionProfileIdentity(sm *profilemanager.ServiceManager, activeProf *profilemanager.ActiveProfileState) (*profilemanager.Config, bool, error) {
	cfgPath, err := sm.ActiveProfilePath(activeProf)
	if err != nil {
		return nil, false, fmt.Errorf("failed to get active profile file path: %w", err)
	}

	_, err = os.Stat(cfgPath)
	configExisted := !os.IsNotExist(err)

	log.Debugf("active profile config existed: %t, err %v", configExisted, err)

	config, err := profilemanager.ReadConfigOrDefault(cfgPath)
	if err != nil {
		return nil, false, fmt.Errorf("failed to get config: %w", err)
	}

	generated, err := config.EnsureIdentity()
	if err != nil {
		return nil, false, fmt.Errorf("ensure profile identity: %w", err)
	}

	if generated || !configExisted {
		if err := profilemanager.WriteOutConfig(cfgPath, config); err != nil {
			return nil, false, fmt.Errorf("write out profile config: %w", err)
		}
	}

	return config, configExisted, nil
}

// getConfig resolves the active profile's config, provisions its identity and
// reports whether the config file already existed.
func (s *Server) getConfig(activeProf *profilemanager.ActiveProfileState) (*profilemanager.Config, bool, error) {
	config, configExisted, err := provisionProfileIdentity(s.profileManager, activeProf)
	if err != nil {
		return nil, false, err
	}

	// Apply the daemon-owned MDM policy on top of the just-resolved Config.
	// profilemanager's apply() initialises the policy to empty — the Loader
	// lives outside Config, so this overlay step is driven externally here.
	// After the write above, on purpose: the overlay is runtime-only and
	// re-derived on every load, so the file keeps the profile's own values.
	config.ApplyMDMPolicy(s.mdmLoader.Load())

	return config, configExisted, nil
}

// validateProfileLogout gates a profile-addressed logout. Deregistering the
// profile the daemon already runs is what a plain `netbird logout` does, so the
// profiles-disabled kill switch must not block it. Logging out of any other
// profile is profile management and stays gated.
func (s *Server) validateProfileLogout(id profilemanager.ID, isActive bool) error {
	if id == "" {
		return gstatus.Errorf(codes.InvalidArgument, "profile name must be provided")
	}

	if isActive {
		return nil
	}

	if s.checkProfilesDisabled() {
		return gstatus.Errorf(codes.Unavailable, errProfilesDisabled)
	}

	return nil
}

// isActiveProfile reports whether profile is the one the daemon runs.
//
// The comparison ends on the config file rather than on the ID, because a
// legacy profile ID is a display name that two users can each hold: the path is
// what tells alice's `work` from bob's. It is not the caller's username, which
// says nothing about which profile the daemon activated.
func (s *Server) isActiveProfile(activeProf *profilemanager.ActiveProfileState, profile *profilemanager.Profile) bool {
	if activeProf == nil || profile == nil || activeProf.ID != profile.ID {
		return false
	}
	if profile.ID == profilemanager.DefaultProfileName {
		return true
	}

	activePath, err := s.profileManager.ActiveProfilePath(activeProf)
	if err != nil {
		log.Warnf("cannot resolve the active profile's path, treating %s as not active: %v", profile.ID, err)
		return false
	}
	return activePath == profile.Path
}

// legacyDirHint records which per-username directory a pre-migration profile's
// file sits in, which is all the active-profile state still reads its username
// for. A profile in the shared directory needs no hint: its ID is unique.
func legacyDirHint(profile *profilemanager.Profile) string {
	if profile.Path == "" || profile.ID == profilemanager.DefaultProfileName {
		return ""
	}
	dir := filepath.Base(filepath.Dir(profile.Path))
	if dir == profilemanager.DefaultProfilePathDir {
		return ""
	}
	return dir
}

// logoutFromProfile deregisters profile, reusing the running config when
// profile is the one the daemon is connected with. That decision is made on the
// profile's file rather than on its ID, for the same reason the logout gate is:
// a legacy profile ID is a display name two users can share, and sending the
// running config for a namesake would deregister the active peer instead of the
// requested one.
func (s *Server) logoutFromProfile(ctx context.Context, profile *profilemanager.Profile) error {
	activeProf, err := s.profileManager.GetActiveProfileState()
	if err == nil && s.isActiveProfile(activeProf, profile) && s.connectClient != nil {
		return s.sendLogoutRequest(ctx)
	}

	cfgPath := profile.Path
	if cfgPath == "" {
		cfgPath = profilemanager.DefaultConfigPath
	}

	config, err := profilemanager.GetExistingConfig(cfgPath)
	if err != nil {
		return fmt.Errorf("profile '%s' not found", profile.ID)
	}
	// Honour any MDM-enforced ManagementURL when issuing the logout
	// RPC: the user-stored value may have been overridden by policy.
	config.ApplyMDMPolicy(s.mdmLoader.Load())

	return s.sendLogoutRequestWithConfig(ctx, config)
}

func (s *Server) sendLogoutRequest(ctx context.Context) error {
	return s.sendLogoutRequestWithConfig(ctx, s.config)
}

func (s *Server) sendLogoutRequestWithConfig(ctx context.Context, config *profilemanager.Config) error {
	// Privilege gate: deregistering frees this machine's key to be registered
	// against another management server, which is only restricted while the SSH
	// server makes that a privilege handover.
	// Ahead of the privilege gate on purpose. A profile with no identity was
	// never registered — a logout clears the keys in place, so logging the same
	// profile out twice lands here — so there is nothing to deregister and
	// nothing for the gate to protect: what it guards against is handing this
	// machine's registered key to another management server. Behind the gate,
	// an unprivileged caller would be refused instead, and for a profile whose
	// ServerSSHAllowed is unset that is every caller, since an absent value
	// counts as SSH enabled.
	if config.PrivateKey == "" {
		log.Infof("profile carries no identity, nothing to deregister")
		return nil
	}

	if err := requirePrivilegeForDeregistration(ctx, config); err != nil {
		return err
	}

	key, err := wgtypes.ParseKey(config.PrivateKey)
	if err != nil {
		return fmt.Errorf("parse private key: %w", err)
	}

	mgmTlsEnabled := config.ManagementURL.Scheme == "https"
	mgmClient, err := mgm.NewClient(ctx, config.ManagementURL.Host, key, mgmTlsEnabled)
	if err != nil {
		return fmt.Errorf("connect to management server: %w", err)
	}
	defer func() {
		if err := mgmClient.Close(); err != nil {
			log.Errorf("close management client: %v", err)
		}
	}()

	if err := mgmClient.Logout(); err != nil {
		// The peer is already gone from the management server (e.g. deleted
		// from the dashboard). The logout's goal — deregistering this peer —
		// is therefore already satisfied, so treat NotFound as success rather
		// than blocking the logout/profile-removal flow.
		if logoutPeerGone(err) {
			log.Infof("peer already removed from management server, treating logout as successful")
			return nil
		}
		return err
	}

	return nil
}

// Status returns the daemon status
func (s *Server) Status(
	ctx context.Context,
	msg *proto.StatusRequest,
) (*proto.StatusResponse, error) {
	s.mutex.Lock()
	// Only wait if the retry-loop goroutine is alive and making
	// progress. clientRunning=true with connectionGoroutineRunning=false means the
	// backoff has given up — there is nothing to wait for; let the
	// caller observe the failed status directly.
	alive := s.connectionGoroutineRunning()
	s.mutex.Unlock()

	if msg.WaitForReady != nil && *msg.WaitForReady && alive {
		state := internal.CtxGetState(s.rootCtx)
		status, err := state.Status()
		if err != nil {
			return nil, err
		}

		if status != internal.StatusIdle && status != internal.StatusConnected && status != internal.StatusConnecting {
			s.actCancel()
		}

		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
	loop:
		for {
			select {
			case <-s.clientGiveUpChan:
				ticker.Stop()
				break loop
			case <-s.clientRunningChan:
				ticker.Stop()
				break loop
			case <-ticker.C:
				status, err := state.Status()
				if err != nil {
					continue
				}
				if status != internal.StatusIdle && status != internal.StatusConnected && status != internal.StatusConnecting {
					s.actCancel()
				}
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}

	return s.buildStatusResponse(ctx, msg)
}

// buildStatusResponse composes a StatusResponse from the current daemon
// state. Shared between the unary Status RPC and the SubscribeStatus
// stream so both paths return identical snapshots. ctx scopes the health
// probe runProbes may trigger — a caller that disconnects cancels it.
func (s *Server) buildStatusResponse(ctx context.Context, msg *proto.StatusRequest) (*proto.StatusResponse, error) {
	state := internal.CtxGetState(s.rootCtx)
	status, err := state.Status()
	if err != nil {
		// state.Status() blanks the status when err is set (e.g. management
		// retry loop wrapped a connection error). The underlying status is
		// still meaningful and the failure is already surfaced via
		// FullStatus.ManagementState.Error, so don't propagate err — that
		// would tear down the SubscribeStatus stream and cause the UI to
		// mark the daemon as unreachable on every retry.
		status = state.CurrentStatus()
	}

	if status == internal.StatusNeedsLogin && s.isSessionActive.Load() {
		log.Debug("status requested while session is active, returning SessionExpired")
		status = internal.StatusSessionExpired
		s.isSessionActive.Store(false)
	}

	statusResponse := proto.StatusResponse{
		Status:                 string(status),
		DaemonVersion:          version.NetbirdVersion(),
		MachineTunnelConnected: s.machineTunnelConnected(),
	}

	if deadline := s.statusRecorder.GetSessionExpiresAt(); !deadline.IsZero() {
		statusResponse.SessionExpiresAt = timestamppb.New(deadline)
	}
	if status == internal.StatusConnected && msg.GetFullPeerStatus {
		statusResponse.ClientRoutesDisabled, statusResponse.RunningConfig = s.runningEngineConfig()
	}

	s.statusRecorder.UpdateManagementAddress(s.config.ManagementURL.String())
	s.statusRecorder.UpdateRosenpass(s.config.RosenpassEnabled, s.config.RosenpassPermissive)
	// The ML-KEM mode is not refreshed here: the running engine sets it with the
	// Management floor applied, which the local setting alone would hide.

	if msg.GetFullPeerStatus {
		s.runProbes(ctx, msg.ShouldRunProbes)
		fullStatus := s.statusRecorder.GetFullStatus()
		pbFullStatus := fullStatus.ToProto()
		pbFullStatus.Events = s.statusRecorder.GetEventHistory()
		pbFullStatus.SshServerState = s.getSSHServerState()
		pbFullStatus.VncServerState = s.getVNCServerState()
		pbFullStatus.NetworksRevision = s.statusRecorder.GetNetworksRevision()
		statusResponse.FullStatus = pbFullStatus
	}

	return &statusResponse, nil
}

func (s *Server) runningEngineConfig() (*bool, *proto.RunningConfig) {
	s.mutex.Lock()
	connectClient := s.connectClient
	s.mutex.Unlock()

	if connectClient == nil {
		return nil, nil
	}
	engine := connectClient.Engine()
	if engine == nil {
		return nil, nil
	}
	disabled := engine.ClientRoutesDisabled()
	var running *proto.RunningConfig
	if cfg := engine.ProfileConfig(); cfg != nil {
		running = runningConfigFromProfile(cfg)
	}
	return &disabled, running
}

// getSSHServerState retrieves the current SSH server state including enabled status and active sessions
func (s *Server) getSSHServerState() *proto.SSHServerState {
	s.mutex.Lock()
	connectClient := s.connectClient
	s.mutex.Unlock()

	if connectClient == nil {
		return nil
	}

	engine := connectClient.Engine()
	if engine == nil {
		return nil
	}

	enabled, sessions := engine.GetSSHServerStatus()
	sshServerState := &proto.SSHServerState{
		Enabled: enabled,
	}

	for _, session := range sessions {
		sshServerState.Sessions = append(sshServerState.Sessions, &proto.SSHSessionInfo{
			Username:      session.Username,
			RemoteAddress: session.RemoteAddress,
			Command:       session.Command,
			JwtUsername:   session.JWTUsername,
			PortForwards:  session.PortForwards,
		})
	}

	return sshServerState
}

// getVNCServerState retrieves the current VNC server state.
func (s *Server) getVNCServerState() *proto.VNCServerState {
	s.mutex.Lock()
	connectClient := s.connectClient
	s.mutex.Unlock()

	if connectClient == nil {
		return nil
	}

	engine := connectClient.Engine()
	if engine == nil {
		return nil
	}

	enabled, sessions := engine.GetVNCServerStatus()
	pbSessions := make([]*proto.VNCSessionInfo, 0, len(sessions))
	for _, sess := range sessions {
		pbSessions = append(pbSessions, &proto.VNCSessionInfo{
			RemoteAddress: sess.RemoteAddress,
			Mode:          sess.Mode,
			Username:      sess.Username,
			UserID:        sess.UserID,
			Initiator:     sess.Initiator,
		})
	}
	return &proto.VNCServerState{
		Enabled:  enabled,
		Sessions: pbSessions,
	}
}

// GetPeerSSHHostKey retrieves SSH host key for a specific peer
func (s *Server) GetPeerSSHHostKey(
	ctx context.Context,
	req *proto.GetPeerSSHHostKeyRequest,
) (*proto.GetPeerSSHHostKeyResponse, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	s.mutex.Lock()
	connectClient := s.connectClient
	statusRecorder := s.statusRecorder
	s.mutex.Unlock()

	if connectClient == nil {
		return nil, errors.New("client not initialized")
	}

	engine := connectClient.Engine()
	if engine == nil {
		return nil, errors.New("engine not started")
	}

	peerAddress := req.GetPeerAddress()
	hostKey, found := engine.GetPeerSSHKey(peerAddress)

	response := &proto.GetPeerSSHHostKeyResponse{
		Found: found,
	}

	if !found {
		return response, nil
	}

	response.SshHostKey = hostKey

	if statusRecorder == nil {
		return response, nil
	}

	fullStatus := statusRecorder.GetFullStatus()
	for _, peerState := range fullStatus.Peers {
		if peerState.IP == peerAddress || peerState.FQDN == peerAddress {
			response.PeerIP = peerState.IP
			response.PeerFQDN = peerState.FQDN
			break
		}
	}

	return response, nil
}

// getJWTCacheTTL returns the JWT cache TTL from config or default (disabled)
func (s *Server) getJWTCacheTTL() time.Duration {
	s.mutex.Lock()
	config := s.config
	s.mutex.Unlock()

	if config == nil || config.SSHJWTCacheTTL == nil {
		return defaultJWTCacheTTL
	}

	seconds := *config.SSHJWTCacheTTL
	if seconds == 0 {
		log.Debug("SSH JWT cache disabled (configured to 0)")
		return 0
	}

	ttl := time.Duration(seconds) * time.Second
	log.Debugf("SSH JWT cache TTL set to %v from config", ttl)
	return ttl
}

// cachedJWT returns the cached SSH JWT to the identity that obtained it, and a
// miss on a control channel that carries no caller identity.
// generation is the cache generation read with the profile the request was
// checked against, so a token cached after a later switch is not served.
func (s *Server) cachedJWT(ctx context.Context, generation uint64) (string, bool) {
	caller, ok := ipcauth.CallerIdentity(ctx)
	if !ok {
		// Expected and handled on a control channel with no peer identity: the
		// caller re-authenticates. daemonServerOptions warns about it once at
		// startup, so this stays out of the per-request log.
		log.Debug("not serving the cached SSH JWT: the caller's identity cannot be verified on this control channel")
		return "", false
	}
	return s.jwtCache.getAt(caller, generation)
}

// RequestJWTAuth initiates JWT authentication flow for SSH
func (s *Server) RequestJWTAuth(
	ctx context.Context,
	msg *proto.RequestJWTAuthRequest,
) (*proto.RequestJWTAuthResponse, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	// The generation is read here, with the config and under the same lock, not
	// where the flow is stored below: RequestAuthInfo talks to the IdP in
	// between, and a switch or a logout during that call would otherwise be
	// read as the generation this flow belongs to. SwitchProfile holds
	// s.mutex across its own clear(), so the pair cannot be torn.
	s.mutex.Lock()
	if err := s.requireTargetStillActive(ctx); err != nil {
		s.mutex.Unlock()
		return nil, err
	}
	config := s.config
	cacheGeneration := s.jwtCache.currentGeneration()
	s.mutex.Unlock()

	if config == nil {
		return nil, gstatus.Errorf(codes.FailedPrecondition, "client is not configured")
	}

	jwtCacheTTL := s.getJWTCacheTTL()
	if jwtCacheTTL > 0 {
		if cachedToken, found := s.cachedJWT(ctx, cacheGeneration); found {
			log.Debugf("JWT token found in cache, returning cached token for SSH authentication")

			return &proto.RequestJWTAuthResponse{
				CachedToken: cachedToken,
				MaxTokenAge: int64(jwtCacheTTL.Seconds()),
			}, nil
		}
	}

	hint := ""
	if msg.Hint != nil {
		hint = *msg.Hint
	}

	if hint == "" {
		hint = profilemanager.GetLoginHint()
	}

	// the daemon has no graphical session of its own, only the caller can answer this
	oAuthFlow, err := auth.NewOAuthFlow(ctx, config, msg.GetHasGraphicalSession(), false, hint, false)
	if err != nil {
		return nil, gstatus.Errorf(codes.Internal, "failed to create OAuth flow: %v", err)
	}

	authInfo, err := oAuthFlow.RequestAuthInfo(ctx)
	if err != nil {
		return nil, gstatus.Errorf(codes.Internal, "failed to request auth info: %v", err)
	}

	// This flow carries no profile hint: leaving the previous login's hint and
	// accountPrompted in place would have WaitSSOLogin judge a later token
	// against them.
	if err := s.replaceOAuthFlow(oauthAuthFlow{
		flow:            oAuthFlow,
		info:            authInfo,
		config:          config,
		expiresAt:       time.Now().Add(time.Duration(authInfo.ExpiresIn) * time.Second),
		cacheGeneration: cacheGeneration,
	}); err != nil {
		return nil, err
	}

	return &proto.RequestJWTAuthResponse{
		VerificationURI:         authInfo.VerificationURI,
		VerificationURIComplete: authInfo.VerificationURIComplete,
		UserCode:                authInfo.UserCode,
		DeviceCode:              authInfo.DeviceCode,
		ExpiresIn:               int64(authInfo.ExpiresIn),
		MaxTokenAge:             int64(jwtCacheTTL.Seconds()),
	}, nil
}

// WaitJWTToken waits for JWT authentication completion
func (s *Server) WaitJWTToken(
	ctx context.Context,
	req *proto.WaitJWTTokenRequest,
) (*proto.WaitJWTTokenResponse, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	s.mutex.Lock()
	oAuthFlow := s.oauthAuthFlow.flow
	authInfo := s.oauthAuthFlow.info
	// Recorded when the flow was created, not read here: the flow survives a
	// profile switch, and everything from RequestJWTAuth to the IdP answering
	// has to count as the same session for the cache.
	generation := s.oauthAuthFlow.cacheGeneration
	s.mutex.Unlock()

	if oAuthFlow == nil || authInfo.DeviceCode != req.DeviceCode {
		return nil, gstatus.Errorf(codes.InvalidArgument, "invalid device code or no active auth flow")
	}

	tokenInfo, err := oAuthFlow.WaitToken(ctx, authInfo)
	if err != nil {
		return nil, gstatus.Errorf(codes.Internal, "failed to get token: %v", err)
	}

	token := tokenInfo.GetTokenToUse()

	jwtCacheTTL := s.getJWTCacheTTL()
	switch caller, ok := ipcauth.CallerIdentity(ctx); {
	case jwtCacheTTL <= 0:
		log.Debug("JWT caching disabled, not storing token")
	case !ok:
		log.Debug("not caching the SSH JWT: the caller's identity cannot be verified on this control channel")
	default:
		if s.jwtCache.store(token, caller, jwtCacheTTL, generation) {
			log.Debugf("JWT token cached for SSH authentication, TTL: %v", jwtCacheTTL)
		} else {
			log.Debug("not caching the SSH JWT: the session it was obtained under ended while the IdP was polled")
		}
	}

	s.mutex.Lock()
	if s.oauthAuthFlow.flow == oAuthFlow {
		s.oauthAuthFlow = oauthAuthFlow{}
	}
	s.mutex.Unlock()
	return &proto.WaitJWTTokenResponse{
		Token:     tokenInfo.GetTokenToUse(),
		TokenType: tokenInfo.TokenType,
		ExpiresIn: int64(tokenInfo.ExpiresIn),
	}, nil
}

// RequestExtendAuthSession initiates the SSO session-extension flow and
// returns the verification URI the UI should open. The flow state is held
// in s.extendAuthSessionFlow until WaitExtendAuthSession resolves it.
func (s *Server) RequestExtendAuthSession(
	ctx context.Context,
	msg *proto.RequestExtendAuthSessionRequest,
) (*proto.RequestExtendAuthSessionResponse, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	s.mutex.Lock()
	config := s.config
	connectClient := s.connectClient
	s.mutex.Unlock()

	if config == nil {
		return nil, gstatus.Errorf(codes.FailedPrecondition, "client is not configured")
	}
	if connectClient == nil {
		return nil, gstatus.Errorf(codes.FailedPrecondition, "client is not running")
	}
	if connectClient.Engine() == nil {
		return nil, gstatus.Errorf(codes.FailedPrecondition, "session can no longer be extended, log in again to reconnect")
	}

	hint := ""
	if msg.Hint != nil {
		hint = *msg.Hint
	}
	if hint == "" {
		hint = profilemanager.GetLoginHint()
	}

	// the daemon has no graphical session of its own, only the caller can answer this
	oAuthFlow, err := auth.NewOAuthFlow(ctx, config, msg.GetHasGraphicalSession(), false, hint, true)
	if err != nil {
		return nil, gstatus.Errorf(codes.Internal, "failed to create OAuth flow: %v", err)
	}

	authInfo, err := oAuthFlow.RequestAuthInfo(ctx)
	if err != nil {
		return nil, gstatus.Errorf(codes.Internal, "failed to request auth info: %v", err)
	}

	s.extendAuthSessionFlow.Set(oAuthFlow, authInfo)

	return &proto.RequestExtendAuthSessionResponse{
		VerificationURI:         authInfo.VerificationURI,
		VerificationURIComplete: authInfo.VerificationURIComplete,
		UserCode:                authInfo.UserCode,
		DeviceCode:              authInfo.DeviceCode,
		ExpiresIn:               int64(authInfo.ExpiresIn),
	}, nil
}

// WaitExtendAuthSession blocks until the user completes the SSO step
// initiated by RequestExtendAuthSession, then forwards the resulting JWT
// to the management server's ExtendAuthSession RPC. The returned deadline
// is also applied locally via the engine so SubscribeStatus consumers see
// the refreshed state.
func (s *Server) WaitExtendAuthSession(
	ctx context.Context,
	req *proto.WaitExtendAuthSessionRequest,
) (*proto.WaitExtendAuthSessionResponse, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	oAuthFlow, authInfo, ok := s.extendAuthSessionFlow.Get()

	s.mutex.Lock()
	connectClient := s.connectClient
	s.mutex.Unlock()

	if !ok || authInfo.DeviceCode != req.DeviceCode {
		return nil, gstatus.Errorf(codes.InvalidArgument, "invalid device code or no active extend-session flow")
	}

	// Preempt a previous WaitExtendAuthSession (e.g. when the tray
	// notification and the about-to-expire dialog both start a flow on
	// the same deadline). The older waiter exits via context.Canceled;
	// the new one takes over the IdP poll.
	s.extendAuthSessionFlow.CancelWait()

	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.extendAuthSessionFlow.SetWaitCancel(cancel)

	tokenInfo, err := oAuthFlow.WaitToken(waitCtx, authInfo)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil, gstatus.Errorf(codes.Canceled, "extend-session flow preempted")
		}
		return nil, gstatus.Errorf(codes.Internal, "failed to obtain JWT token: %v", err)
	}

	// Clear pending flow before talking to mgm so a retry can re-initiate.
	s.extendAuthSessionFlow.Clear()

	if connectClient == nil {
		return nil, gstatus.Errorf(codes.FailedPrecondition, "client is not running")
	}
	engine := connectClient.Engine()
	if engine == nil {
		return nil, gstatus.Errorf(codes.FailedPrecondition, "engine is not initialised")
	}

	deadline, err := engine.ExtendAuthSession(ctx, tokenInfo.GetTokenToUse())
	if err != nil {
		// Log the full wrapped chain, but return only the innermost gRPC
		// status (code + clean desc) so the UI shows the root cause, not
		// the daemon's wrapping layers.
		log.Errorf("management ExtendAuthSession failed: %v", err)
		if st := innermostStatus(err); st != nil {
			return nil, gstatus.Error(st.Code(), st.Message())
		}
		return nil, gstatus.Errorf(codes.Internal, "%v", err)
	}

	resp := &proto.WaitExtendAuthSessionResponse{}
	if !deadline.IsZero() {
		resp.SessionExpiresAt = timestamppb.New(deadline)
	}
	return resp, nil
}

// DismissSessionWarning forwards the user's "Dismiss" click on the
// T-WarningLead notification down to the engine's sessionWatcher so the
// T-FinalWarningLead fallback is suppressed for the current deadline.
// Best-effort: when the client/engine is not yet running the call is a
// successful no-op (the watcher has no deadline to dismiss anyway).
func (s *Server) DismissSessionWarning(
	_ context.Context,
	_ *proto.DismissSessionWarningRequest,
) (*proto.DismissSessionWarningResponse, error) {
	s.mutex.Lock()
	connectClient := s.connectClient
	s.mutex.Unlock()
	if connectClient == nil {
		return &proto.DismissSessionWarningResponse{}, nil
	}
	if engine := connectClient.Engine(); engine != nil {
		engine.DismissSessionWarning()
	}
	return &proto.DismissSessionWarningResponse{}, nil
}

// ExposeService exposes a local port via the NetBird reverse proxy.
func (s *Server) ExposeService(req *proto.ExposeServiceRequest, srv proto.DaemonService_ExposeServiceServer) error {
	s.mutex.Lock()
	if !s.clientRunning {
		s.mutex.Unlock()
		return gstatus.Errorf(codes.FailedPrecondition, "client is not running, run 'netbird up' first")
	}
	connectClient := s.connectClient
	s.mutex.Unlock()

	if connectClient == nil {
		return gstatus.Errorf(codes.FailedPrecondition, "client not initialized")
	}

	engine := connectClient.Engine()
	if engine == nil {
		return gstatus.Errorf(codes.FailedPrecondition, "engine not initialized")
	}

	if engine.IsBlockInbound() {
		return gstatus.Errorf(codes.FailedPrecondition, "expose requires inbound connections but 'block inbound' is enabled, disable it first")
	}

	mgr := engine.GetExposeManager()
	if mgr == nil {
		return gstatus.Errorf(codes.Internal, "expose manager not available")
	}

	ctx := srv.Context()

	exposeCtx, exposeCancel := context.WithTimeout(ctx, 30*time.Second)
	defer exposeCancel()

	mgmReq := expose.NewRequest(req)
	result, err := mgr.Expose(exposeCtx, *mgmReq)
	if err != nil {
		return err
	}

	if err := srv.Send(&proto.ExposeServiceEvent{
		Event: &proto.ExposeServiceEvent_Ready{
			Ready: &proto.ExposeServiceReady{
				ServiceName:      result.ServiceName,
				ServiceUrl:       result.ServiceURL,
				Domain:           result.Domain,
				PortAutoAssigned: result.PortAutoAssigned,
			},
		},
	}); err != nil {
		return err
	}

	err = mgr.KeepAlive(ctx, result.Domain)
	if err != nil {
		return err
	}
	return nil
}

// RespondApproval relays the user's accept/deny decision for a pending
// approval prompt to the engine's broker. Unknown or already-resolved
// request_ids are silently no-op'd so a slow UI cannot deny a prompt the
// user already handled (or that already timed out).
//
// The answer is the whole of the consent the prompt asks for, so a caller the
// daemon cannot name is refused: on a control channel that carries no identity
// (loopback TCP) anything that can open a socket could accept a session on the
// console user's behalf. An identified local caller is accepted and logged.
// Restricting it further, to the user who owns the console, needs an
// owner-gated IPC channel that does not exist yet, and on a multi-seat Linux
// host there is no single such user to check against.
func (s *Server) RespondApproval(ctx context.Context, msg *proto.RespondApprovalRequest) (*proto.RespondApprovalResponse, error) {
	if msg.GetRequestId() == "" {
		return nil, gstatus.Errorf(codes.InvalidArgument, "request_id is required")
	}
	id, ok := ipcauth.CallerIdentity(ctx)
	if !ok {
		log.Warnf("refusing approval response for %s: the caller's identity cannot be verified on this control channel", msg.GetRequestId())
		// Same envelope as the privileged-config refusals, so the CLI and the UI
		// present the guidance instead of a raw gRPC error: see ipcauth.PrivilegeError.
		return nil, ipcauth.PrivilegeError(unidentifiableCallerSummary(), reinstallCommand())
	}
	log.Infof("approval response for %s from caller %s: accept=%t view_only=%t",
		msg.GetRequestId(), id, msg.GetAccept(), msg.GetViewOnly())
	s.mutex.Lock()
	connectClient := s.connectClient
	s.mutex.Unlock()
	if connectClient == nil {
		return nil, gstatus.Errorf(codes.FailedPrecondition, "client not initialized")
	}
	engine := connectClient.Engine()
	if engine == nil {
		return nil, gstatus.Errorf(codes.FailedPrecondition, "engine not running")
	}
	matched := engine.RespondApproval(msg.GetRequestId(), msg.GetAccept(), msg.GetViewOnly())
	if !matched {
		log.Debugf("approval response for unknown request_id %s", msg.GetRequestId())
	}
	return &proto.RespondApprovalResponse{Matched: matched}, nil
}
func (s *Server) runProbes(ctx context.Context, waitForProbeResult bool) {
	if s.connectClient == nil {
		return
	}

	engine := s.connectClient.Engine()
	if engine == nil {
		return
	}

	s.probeThrottle.Run(ctx, engine, s.statusRecorder, waitForProbeResult)
}

// GetConfig of the daemon.
func (s *Server) GetConfig(ctx context.Context, req *proto.GetConfigRequest) (*proto.GetConfigResponse, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	resolved, err := s.targetProfile(ctx)
	if err != nil {
		return nil, err
	}
	cfgPath := resolved.Path
	if cfgPath == "" {
		cfgPath = profilemanager.DefaultConfigPath
	}

	cfg, err := profilemanager.GetExistingConfig(cfgPath)
	if err != nil {
		log.Errorf("failed to get active profile config: %v", err)
		return nil, fmt.Errorf("failed to get active profile config: %w", err)
	}
	// Overlay the active MDM policy so the response's MDMManagedFields
	// list reflects what the GUI / CLI must render as read-only.
	// profilemanager.GetConfig itself returns a Config without the
	// overlay (Loader lives outside profilemanager).
	cfg.ApplyMDMPolicy(s.mdmLoader.Load())

	return configResponseFromProfile(cfg), nil
}

func configResponseFromProfile(cfg *profilemanager.Config) *proto.GetConfigResponse {
	var managementURL string
	if cfg.ManagementURL != nil {
		managementURL = cfg.ManagementURL.String()
	}

	var preSharedKey = cfg.PreSharedKey
	if preSharedKey != "" {
		preSharedKey = "**********"
	}

	disableNotifications := true
	if cfg.DisableNotifications != nil {
		disableNotifications = *cfg.DisableNotifications
	}

	networkMonitor := false
	if cfg.NetworkMonitor != nil {
		networkMonitor = *cfg.NetworkMonitor
	}

	disableDNS := cfg.DisableDNS
	disableClientRoutes := cfg.DisableClientRoutes
	disableServerRoutes := cfg.DisableServerRoutes
	disableIPv6 := cfg.DisableIPv6
	blockLANAccess := cfg.BlockLANAccess

	enableSSHRoot := false
	if cfg.EnableSSHRoot != nil {
		enableSSHRoot = *cfg.EnableSSHRoot
	}

	enableSSHSFTP := false
	if cfg.EnableSSHSFTP != nil {
		enableSSHSFTP = *cfg.EnableSSHSFTP
	}

	enableSSHLocalPortForwarding := false
	if cfg.EnableSSHLocalPortForwarding != nil {
		enableSSHLocalPortForwarding = *cfg.EnableSSHLocalPortForwarding
	}

	enableSSHRemotePortForwarding := false
	if cfg.EnableSSHRemotePortForwarding != nil {
		enableSSHRemotePortForwarding = *cfg.EnableSSHRemotePortForwarding
	}

	disableSSHAuth := false
	if cfg.DisableSSHAuth != nil {
		disableSSHAuth = *cfg.DisableSSHAuth
	}

	sshJWTCacheTTL := int32(0)
	if cfg.SSHJWTCacheTTL != nil {
		sshJWTCacheTTL = int32(*cfg.SSHJWTCacheTTL)
	}

	return &proto.GetConfigResponse{
		ManagementUrl:                 managementURL,
		PreSharedKey:                  preSharedKey,
		InterfaceName:                 cfg.WgIface,
		WireguardPort:                 int64(cfg.WgPort),
		Mtu:                           int64(cfg.MTU),
		DisableAutoConnect:            cfg.DisableAutoConnect,
		ServerSSHAllowed:              util.ReturnBoolWithDefaultTrue(cfg.ServerSSHAllowed),
		RemoteJobsAllowed:             util.ReturnBoolWithDefaultFalse(cfg.RemoteJobsAllowed),
		ServerVNCAllowed:              cfg.ServerVNCAllowed != nil && *cfg.ServerVNCAllowed,
		DisableVNCApproval:            cfg.DisableVNCApproval != nil && *cfg.DisableVNCApproval,
		RosenpassEnabled:              cfg.RosenpassEnabled,
		RosenpassPermissive:           cfg.RosenpassPermissive,
		BlockInbound:                  cfg.BlockInbound,
		DisableNotifications:          disableNotifications,
		NetworkMonitor:                networkMonitor,
		DisableDns:                    disableDNS,
		DisableClientRoutes:           disableClientRoutes,
		DisableServerRoutes:           disableServerRoutes,
		DisableIpv6:                   disableIPv6,
		BlockLanAccess:                blockLANAccess,
		EnableSSHRoot:                 enableSSHRoot,
		EnableSSHSFTP:                 enableSSHSFTP,
		EnableSSHLocalPortForwarding:  enableSSHLocalPortForwarding,
		EnableSSHRemotePortForwarding: enableSSHRemotePortForwarding,
		DisableSSHAuth:                disableSSHAuth,
		SshJWTCacheTTL:                sshJWTCacheTTL,
		ForceRelay:                    cfg.ForceRelay,
		PqMlkemEnabled:                cfg.MLKEMEnabled,
		PqMlkemStrict:                 cfg.MLKEMStrict,
		MDMManagedFields:              cfg.Policy().ManagedKeys(),
	}
}

func runningConfigFromProfile(cfg *profilemanager.Config) *proto.RunningConfig {
	c := configResponseFromProfile(cfg)
	return &proto.RunningConfig{
		InterfaceName:                 c.GetInterfaceName(),
		WireguardPort:                 c.GetWireguardPort(),
		Mtu:                           c.GetMtu(),
		NetworkMonitor:                c.GetNetworkMonitor(),
		DisableDns:                    c.GetDisableDns(),
		DisableClientRoutes:           c.GetDisableClientRoutes(),
		DisableServerRoutes:           c.GetDisableServerRoutes(),
		DisableIpv6:                   c.GetDisableIpv6(),
		BlockInbound:                  c.GetBlockInbound(),
		BlockLanAccess:                c.GetBlockLanAccess(),
		RosenpassEnabled:              c.GetRosenpassEnabled(),
		RosenpassPermissive:           c.GetRosenpassPermissive(),
		ServerSSHAllowed:              c.GetServerSSHAllowed(),
		EnableSSHRoot:                 c.GetEnableSSHRoot(),
		EnableSSHSFTP:                 c.GetEnableSSHSFTP(),
		EnableSSHLocalPortForwarding:  c.GetEnableSSHLocalPortForwarding(),
		EnableSSHRemotePortForwarding: c.GetEnableSSHRemotePortForwarding(),
		DisableSSHAuth:                c.GetDisableSSHAuth(),
		ServerVNCAllowed:              c.GetServerVNCAllowed(),
		DisableVNCApproval:            c.GetDisableVNCApproval(),
	}
}

// AddProfile adds a new profile to the daemon.
func (s *Server) AddProfile(ctx context.Context, msg *proto.AddProfileRequest) (*proto.AddProfileResponse, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if s.checkProfilesDisabled() {
		return nil, gstatus.Errorf(codes.Unavailable, errProfilesDisabled)
	}

	if msg.ProfileName == "" {
		return nil, gstatus.Errorf(codes.InvalidArgument, "profile name must be provided")
	}

	callerID, err := callerIdentity(ctx)
	if err != nil {
		return nil, err
	}

	created, err := s.profileManager.AddProfile(msg.ProfileName, &callerID)
	if err != nil {
		log.Errorf("failed to create profile: %v", err)
		return nil, fmt.Errorf("failed to create profile: %w", err)
	}

	s.publishProfileListChanged(msg.ProfileName)

	return &proto.AddProfileResponse{Id: created.ID.String()}, nil
}

func (s *Server) RenameProfile(ctx context.Context, msg *proto.RenameProfileRequest) (*proto.RenameProfileResponse, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if s.checkProfilesDisabled() {
		return nil, gstatus.Errorf(codes.Unavailable, errProfilesDisabled)
	}

	if msg.Handle == "" || msg.NewProfileName == "" {
		return nil, gstatus.Errorf(codes.InvalidArgument, "profile name and new profile name must be provided")
	}

	resolved, err := s.targetProfile(ctx)
	if err != nil {
		return nil, err
	}

	err = s.profileManager.RenameProfile(resolved.ID, msg.NewProfileName)
	if err != nil {
		log.Errorf("failed to rename profile: %v", err)
		return nil, fmt.Errorf("failed to rename profile: %w", err)
	}

	s.publishProfileListChanged(msg.NewProfileName)

	return &proto.RenameProfileResponse{OldProfileName: resolved.Name}, nil
}

// RemoveProfile removes a profile from the daemon.
func (s *Server) RemoveProfile(ctx context.Context, msg *proto.RemoveProfileRequest) (*proto.RemoveProfileResponse, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if s.checkProfilesDisabled() {
		return nil, gstatus.Errorf(codes.Unavailable, errProfilesDisabled)
	}

	if msg.ProfileName == "" {
		return nil, gstatus.Errorf(codes.InvalidArgument, "profile name must be provided")
	}

	resolved, err := s.targetProfile(ctx)
	if err != nil {
		return nil, err
	}

	if err := s.logoutFromProfile(ctx, resolved); err != nil {
		// Deregistration is best-effort here: the local profile is removed
		// either way, so an unprivileged caller leaves the peer registered on
		// the management server rather than being blocked from removing it.
		log.Warnf("removing profile %s locally without deregistering it: %v", resolved.ID, err)
	}

	if err := s.profileManager.RemoveProfile(resolved.ID); err != nil {
		log.Errorf("failed to remove profile: %v", err)
		return nil, fmt.Errorf("failed to remove profile: %w", err)
	}

	s.publishProfileListChanged(msg.ProfileName)

	return &proto.RemoveProfileResponse{Id: resolved.ID.String()}, nil
}

// ClaimProfile records an owner on a profile.
//
// Root or administrator only, enforced by the gate. The owner is whoever the
// caller names rather than the caller's own identity, so it is validated
// before anything is written.
//
// Disabling profiles does not disable ownership, so a claim stays available
// then. It is the only way to give the default profile an owner on a machine
// where nobody sits at the console.
func (s *Server) ClaimProfile(ctx context.Context, msg *proto.ClaimProfileRequest) (*proto.ClaimProfileResponse, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if msg.Handle == "" {
		return nil, gstatus.Errorf(codes.InvalidArgument, "profile must be provided")
	}
	if msg.Owner == "" {
		return nil, gstatus.Errorf(codes.InvalidArgument, "owner must be provided")
	}

	principal, err := ipcauth.ValidatePrincipal(msg.Owner)
	if err != nil {
		return nil, gstatus.Errorf(codes.InvalidArgument, "%v", err)
	}

	resolved, err := s.targetProfile(ctx)
	if err != nil {
		return nil, err
	}

	if err := s.profileManager.ClaimProfile(resolved, principal); err != nil {
		return nil, fmt.Errorf("failed to claim profile: %w", err)
	}

	s.publishProfileListChanged(resolved.Name)

	return &proto.ClaimProfileResponse{
		Id:    resolved.ID.String(),
		Owner: principal.String(),
	}, nil
}

// publishProfileListChanged nudges the desktop UI to refresh its profile list
// after a CLI-driven add/remove. The daemon exposes no dedicated
// profile-changed RPC event, and a profile add/remove doesn't move the
// connection status, so the UI's SubscribeStatus path never fires for it (and
// the tray's status-string guard would swallow it anyway). Instead we publish
// a marked INFO/SYSTEM event over SubscribeEvents: the UI's dispatchSystemEvent
// recognises the metadata "kind" marker and translates it into its internal
// profile-changed signal that both the tray menu and the React profile views
// already subscribe to (see proto.MetadataKindProfileListChanged, recognised in
// client/ui/services/daemon_feed.go). userMessage is intentionally empty so this
// stays a silent refresh signal rather than a user-facing notification.
func (s *Server) publishProfileListChanged(profileName string) {
	s.statusRecorder.PublishEvent(
		proto.SystemEvent_INFO,
		proto.SystemEvent_SYSTEM,
		"Profile list changed",
		"",
		map[string]string{proto.MetadataKindKey: proto.MetadataKindProfileListChanged, proto.MetadataProfileKey: profileName},
	)
}

// publishLogLevelChanged signals the desktop UI that the daemon log level
// changed, so it can attach/detach its rotated gui-client.log. Like
// publishProfileListChanged, this rides the SubscribeEvents stream as a marked
// INFO/SYSTEM event (kind "log-level-changed", level the lowercase logrus
// name); the UI's dispatchSystemEvent recognises the marker and routes it to
// the logging toggle instead of an OS toast (userMessage is empty so it stays
// a silent control signal). The "level" value matches log.Level.String()
// (e.g. "debug", "info") so the UI can parse it directly. See
// proto.MetadataKindLogLevelChanged, recognised in client/ui/services/daemon_feed.go.
func (s *Server) publishLogLevelChanged(level string) {
	s.statusRecorder.PublishEvent(
		proto.SystemEvent_INFO,
		proto.SystemEvent_SYSTEM,
		"Log level changed",
		"",
		map[string]string{proto.MetadataKindKey: proto.MetadataKindLogLevelChanged, proto.MetadataLevelKey: level},
	)
}

// ListProfiles lists all profiles for the caller in the context.
func (s *Server) ListProfiles(ctx context.Context, msg *proto.ListProfilesRequest) (*proto.ListProfilesResponse, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	callerID, err := callerIdentity(ctx)
	if err != nil {
		return nil, err
	}

	profiles, err := s.profileManager.ListProfiles(callerID)
	if err != nil {
		log.Errorf("failed to list profiles: %v", err)
		return nil, fmt.Errorf("failed to list profiles: %w", err)
	}

	response := &proto.ListProfilesResponse{
		Profiles: make([]*proto.Profile, len(profiles)),
	}
	for i, profile := range profiles {
		owners := make([]string, 0, len(profile.Owners))
		for _, owner := range profile.Owners {
			owners = append(owners, owner.String())
		}
		response.Profiles[i] = &proto.Profile{
			Id:       profile.ID.String(),
			Name:     profile.Name,
			IsActive: profile.IsActive,
			Owners:   owners,
		}
	}

	return response, nil
}

// GetActiveProfile returns the active profile in the daemon. The ProfileName
// field carries the display name for backwards compatibility with UI clients,
// new callers should prefer Id.
func (s *Server) GetActiveProfile(ctx context.Context, msg *proto.GetActiveProfileRequest) (*proto.GetActiveProfileResponse, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	activeProfile, err := s.profileManager.GetActiveProfileState()
	if err != nil {
		log.Errorf("failed to get active profile state: %v", err)
		return nil, fmt.Errorf("failed to get active profile state: %w", err)
	}

	userID, ok := ipcauth.CallerIdentity(ctx)
	if !ok {
		return nil, gstatus.Error(codes.Unauthenticated, "caller identity could not be resolved")
	}

	return &proto.GetActiveProfileResponse{
		ProfileName: s.activeProfileNameFor(userID, activeProfile.ID),
		Username:    activeProfile.Username,
		Id:          activeProfile.ID.String(),
	}, nil
}

// activeProfileNameFor returns the display name of the active profile as this
// caller may read it, and empty when the profile is not theirs.
func (s *Server) activeProfileNameFor(caller ipcauth.Identity, activeID profilemanager.ID) string {
	profiles, err := s.profileManager.ListProfiles(caller)
	if err != nil {
		log.Debugf("failed to list profiles to name the active one: %v", err)
		return ""
	}
	for _, p := range profiles {
		if p.ID == activeID {
			return p.Name
		}
	}
	return ""
}

// GetFeatures returns the features supported by the daemon.
func (s *Server) GetFeatures(ctx context.Context, msg *proto.GetFeaturesRequest) (*proto.GetFeaturesResponse, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	features := &proto.GetFeaturesResponse{
		DisableProfiles:       s.checkProfilesDisabled(),
		DisableUpdateSettings: s.checkUpdateSettingsDisabled(),
		DisableNetworks:       s.checkNetworksDisabled(),
		DisableAdvancedView:   s.checkDisableAdvancedView(),
	}

	return features, nil
}

// WailsUIReady is a no-op the Wails UI probes at startup; merely answering it
// (rather than returning Unimplemented) tells the UI this daemon is new enough.
func (s *Server) WailsUIReady(context.Context, *proto.WailsUIReadyRequest) (*proto.WailsUIReadyResponse, error) {
	return &proto.WailsUIReadyResponse{}, nil
}

// checkDisableAdvancedView reports the MDM-policy directive for the
// upcoming UI's advanced-view section. Tristate: returns nil when no
// MDM directive is set so the UI applies its own default; returns
// &true / &false when MDM explicitly enforces. No CLI flag backs
// this feature — MDM is the sole source.
func (s *Server) checkDisableAdvancedView() *bool {
	if s.config == nil {
		return nil
	}
	if v, ok := s.config.Policy().GetBool(mdm.KeyDisableAdvancedView); ok {
		return &v
	}
	return nil
}

// profileOwnerOption names the owner of the profile being connected, whose certificate
// store answers user certificate posture checks.
func profileOwnerOption(config *profilemanager.Config) internal.ConnectClientOption {
	owner, known := profileOwner(config)
	if !known {
		return internal.WithUnknownProfileOwner()
	}
	return internal.WithProfileOwner(owner)
}

// profileOwner returns the owner principal's value, a numeric uid or a SID. An unowned
// profile yields an empty owner. An owner that names no account on this platform is
// not known.
func profileOwner(config *profilemanager.Config) (string, bool) {
	if len(config.Owners) == 0 {
		return "", true
	}
	principal, err := ipcauth.ValidatePrincipal(config.Owners[0])
	if err != nil {
		log.Warnf("no user certificate store is used for certificate posture: %v", err)
		return "", false
	}
	return principal.Value, true
}

func (s *Server) connect(ctx context.Context, config *profilemanager.Config, statusRecorder *peer.Status, runningChan chan struct{}) error {
	if s.connectFn != nil {
		return s.connectFn(ctx)
	}
	log.Tracef("running client connection")
	client := internal.NewConnectClient(ctx, config, statusRecorder, profileOwnerOption(config), internal.WithNetEventsWhenUsed(s.netEvents))
	client.SetUpdateManager(s.updateManager)
	client.SetSyncResponsePersistence(s.persistSyncResponse)

	s.mutex.Lock()
	s.connectClient = client
	s.mutex.Unlock()

	if err := client.Run(runningChan, s.logFile); err != nil {
		return err
	}
	return nil
}

// MDM authority: when the platform-native MDM source sets a kill switch
// key (regardless of true/false value), that value wins. The CLI flag
// supplied at service install time is the fallback used only when the
// MDM source is silent on the key. This honors the "MDM decides
// everything" semantic agreed for NET-1214 — an admin pushing
// disableX=false via MDM explicitly re-enables the feature even on a
// box installed with --disable-X.
func (s *Server) checkProfilesDisabled() bool {
	if s.config != nil {
		if v, ok := s.config.Policy().GetBool(mdm.KeyDisableProfiles); ok {
			return v
		}
	}
	return s.profilesDisabled
}

// checkNetworksDisabled reports whether the networks/exit-node feature
// is disabled on this daemon instance. Resolved MDM-first: when the
// active policy declares mdm.KeyDisableNetworks the policy value wins
// (regardless of true/false), so an admin can re-enable the feature
// via MDM even on a host that was installed with --disable-networks.
// Falls back to the s.networksDisabled CLI flag when the policy is
// silent on the key. Mirrors checkProfilesDisabled and
// checkUpdateSettingsDisabled.
func (s *Server) checkNetworksDisabled() bool {
	if s.config != nil {
		if v, ok := s.config.Policy().GetBool(mdm.KeyDisableNetworks); ok {
			return v
		}
	}
	return s.networksDisabled
}

func (s *Server) checkUpdateSettingsDisabled() bool {
	if s.config != nil {
		if v, ok := s.config.Policy().GetBool(mdm.KeyDisableUpdateSettings); ok {
			return v
		}
	}
	return s.updateSettingsDisabled
}

// SetUpdateNotificationsDisabled sets the install-time default for hiding
// new-version announcements. A value in the MDM policy overrides it, in either
// direction.
func (s *Server) SetUpdateNotificationsDisabled(disabled bool) {
	s.mutex.Lock()
	s.updateNotificationsDisabled = disabled
	s.mutex.Unlock()
}

// checkUpdateNotificationsDisabled reports whether new-version announcements
// are suppressed. The MDM policy wins when it carries the key, otherwise the
// install-time default applies. It reads the live policy on every call so a
// policy reload takes effect without restarting the update manager. It is
// called from the update manager's goroutine, so it takes s.mutex itself and
// must not be called with s.mutex held.
func (s *Server) checkUpdateNotificationsDisabled() bool {
	s.mutex.Lock()
	cfg := s.config
	def := s.updateNotificationsDisabled
	s.mutex.Unlock()

	if cfg == nil {
		return def
	}
	if disabled, ok := cfg.Policy().GetBool(mdm.KeyDisableUpdateNotifications); ok {
		return disabled
	}
	return def
}

func (s *Server) startUpdateManagerForGUI() {
	if s.updateManager == nil {
		return
	}
	s.updateManager.Start(s.rootCtx)
	s.updateManager.NotifyUI()
}

func (s *Server) onSessionExpire() {
	if runtime.GOOS != "windows" {
		isUIActive := internal.CheckUIApp()
		if !isUIActive && s.config.DisableNotifications != nil && !*s.config.DisableNotifications {
			if err := sendTerminalNotification(); err != nil {
				log.Errorf("send session expire terminal notification: %v", err)
			}
		}
	}
}

// getConnectWithBackoff returns a backoff with exponential backoff strategy for connection retries
func getConnectWithBackoff(ctx context.Context) backoff.BackOff {
	initialInterval := parseEnvDuration(retryInitialIntervalVar, defaultInitialRetryTime)
	maxInterval := parseEnvDuration(maxRetryIntervalVar, defaultMaxRetryInterval)
	maxElapsedTime := parseEnvDuration(maxRetryTimeVar, defaultMaxRetryTime)
	multiplier := defaultRetryMultiplier

	if envValue := os.Getenv(retryMultiplierVar); envValue != "" {
		// parse the multiplier from the environment variable string value to float64
		value, err := strconv.ParseFloat(envValue, 64)
		if err != nil {
			log.Warnf("unable to parse environment variable %s: %s. using default: %f", retryMultiplierVar, envValue, multiplier)
		} else {
			multiplier = value
		}
	}

	return backoff.WithContext(&backoff.ExponentialBackOff{
		InitialInterval:     initialInterval,
		RandomizationFactor: 1,
		Multiplier:          multiplier,
		MaxInterval:         maxInterval,
		MaxElapsedTime:      maxElapsedTime, // 14 days
		Stop:                backoff.Stop,
		Clock:               backoff.SystemClock,
	}, ctx)
}

// parseEnvDuration parses the environment variable and returns the duration
func parseEnvDuration(envVar string, defaultDuration time.Duration) time.Duration {
	if envValue := os.Getenv(envVar); envValue != "" {
		if duration, err := time.ParseDuration(envValue); err == nil {
			return duration
		}
		log.Warnf("unable to parse environment variable %s: %s. using default: %s", envVar, envValue, defaultDuration)
	}
	return defaultDuration
}

// sendTerminalNotification sends a terminal notification message
// to inform the user that the NetBird connection session has expired.
func sendTerminalNotification() error {
	message := "NetBird connection session expired\n\nPlease re-authenticate to connect to the network."
	wallCmd := exec.Command("wall")
	wallCmd.Stdin = bytes.NewReader([]byte(message + "\n"))

	if out, err := wallCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("run wall: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// afterLoginPreCheck is a seam for tests to run a concurrent config change
// between Login's first privilege check and the authoritative one.
var afterLoginPreCheck func()

// afterLoginPrepared is a seam for tests to run a concurrent profile switch
// between Login's active profile check and installing its config.
var afterLoginPrepared func()

// authorizeAndPrepareLogin makes the authoritative privilege decision for a login
// and, when it passes, carries out every state change that decision authorizes:
// cancelling an login already in progress, switching to the requested profile, and
// persisting the config overrides the request carries.
//
// All of it happens under guardedConfigMu, which SetConfig also holds across its
// own check and write. Login's earlier check refuses the ordinary case before any
// of this is reached; this one exists because that check is not synchronized
// against a concurrent privileged request that enables the SSH server, and a
// caller refused here must not have cancelled or switched anything either.
//
// The exception is a SwitchProfile or Up that moves the active profile off the
// target. That login is refused with codes.Aborted after the cancel and its own
// switch.
func (s *Server) authorizeAndPrepareLogin(callerCtx context.Context, msg *proto.LoginRequest) (context.Context, *profilemanager.ActiveProfileState, bool, error) {
	if afterLoginPreCheck != nil {
		afterLoginPreCheck()
	}

	s.guardedConfigMu.Lock()
	defer s.guardedConfigMu.Unlock()

	// The gate approved this profile, so the check and the write both use it.
	target, err := s.targetProfile(callerCtx)
	if err != nil {
		return nil, nil, false, err
	}
	stored, err := s.storedProfileConfig(target)
	if err != nil {
		return nil, nil, false, err
	}
	policy, err := s.loginGatePolicy(callerCtx, stored, msg)
	if err != nil {
		return nil, nil, false, err
	}
	if err := requirePrivilegeForConfigChange(callerCtx, stored, policy, privilegedChangeFromLogin(msg)); err != nil {
		return nil, nil, false, err
	}

	// The update-settings decision is re-taken here for the same reason as the
	// privilege one: Login's earlier check ran outside this lock, so the stored
	// config it compared against could have moved since. This one is the
	// authoritative check, and it is the last read before persistLoginOverrides
	// writes.
	if s.checkUpdateSettingsDisabled() && configChangeRequested(stored, loginOverridesInput(msg)) {
		return nil, nil, false, gstatus.Errorf(codes.FailedPrecondition, errUpdateSettingsDisabled)
	}

	if err := s.admitLoginSwitch(callerCtx, msg); err != nil {
		return nil, nil, false, err
	}

	s.mutex.Lock()
	if s.actCancel != nil {
		s.actCancel()
	}
	ctx, cancel := context.WithCancel(callerCtx)
	if md, ok := metadata.FromIncomingContext(callerCtx); ok {
		ctx = metadata.NewOutgoingContext(ctx, md)
	}
	s.actCancel = cancel
	s.mutex.Unlock()

	if err := RestoreResidualState(s.rootCtx, s.profileManager.GetStatePath()); err != nil {
		log.Warnf(errRestoreResidualState, err)
	}

	switched := false
	if msg.ProfileName != nil {
		s.mutex.Lock()
		switched, err = s.switchProfileIfNeeded(callerCtx, target)
		if switched {
			s.dropPendingAuthFlows()
		}
		s.mutex.Unlock()
		if err != nil {
			return nil, nil, false, fmt.Errorf("switch profile: %w", err)
		}
	}

	activeProf, err := s.profileManager.GetActiveProfileState()
	if err != nil {
		return nil, nil, false, fmt.Errorf("active profile state: %w", err)
	}
	// SwitchProfile and Up do not hold guardedConfigMu, so the active profile can
	// have moved off the target.
	if !s.isActiveProfile(activeProf, target) {
		return nil, nil, false, gstatus.Error(codes.Aborted, errActiveProfileChanged)
	}

	if err := s.persistLoginOverrides(activeProf, msg); err != nil {
		return nil, nil, false, fmt.Errorf("persist login overrides: %w", err)
	}

	// Provisioning under the same lock as the decision above, and next to the
	// write it guards. getConfig would otherwise mint the identity and persist
	// it once this returns: between its read and its write, a SetConfig that
	// had already answered its caller would be overwritten by the config this
	// login read before it landed.
	if _, _, err := provisionProfileIdentity(s.profileManager, activeProf); err != nil {
		return nil, nil, false, err
	}

	return ctx, activeProf, switched, nil
}

// admitLoginSwitch is admitSwitch for the profile a login names, checked
// before the login changes any daemon state.
func (s *Server) admitLoginSwitch(ctx context.Context, msg *proto.LoginRequest) error {
	if msg.ProfileName == nil {
		return nil
	}
	resolved, err := s.targetProfile(ctx)
	if err != nil {
		return err
	}
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.admitSwitch(resolved)
}

// SessionHolder returns the principal that owns the active profile while it is
// connected. The owner is a config value, so it stays a principal and is never
// turned into an identity.
//
// Only the first owner is read. The field is a list on disk so multiple owners
// can be added later without a format change, but multiple owners are not
// supported yet.
func (s *Server) SessionHolder() (ipcauth.Principal, bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	return s.sessionHolderLocked()
}

// sessionHolderLocked is SessionHolder for a caller that holds s.mutex.
func (s *Server) sessionHolderLocked() (ipcauth.Principal, bool) {
	if !s.clientRunning {
		return ipcauth.Principal{}, false
	}

	// A session with no ownership is held by the zero Principal, which matches
	// nobody and fail close.
	if len(s.config.Owners) == 0 {
		return ipcauth.Principal{}, true
	}

	// The zero Principal matches nobody, so an unparseable owner locks the
	// session rather than opening it.
	principal, ok := ipcauth.ParsePrincipal(s.config.Owners[0])
	if !ok {
		log.Warnf("active profile has an unparseable owner %q", s.config.Owners[0])
	}
	return principal, true
}

// ResolveTarget resolves the profile a request names to a concrete profile and
// reports whether this identity may address it.
//
// This triggers stamping of legacy and default profiles, and reloads the active
// profile's config so the stamp is visible to SessionHolder.
func (s *Server) ResolveTarget(id ipcauth.Identity, handle string) (ipcauth.Target, error) {
	s.profileManager.ClaimDefaultProfileIfNeeded(id)
	s.profileManager.ClaimLegacyProfiles(id)
	// The claims above stamp owners on profiles, so the daemon's copy of the
	// active profile's config might go stale.
	s.reloadActiveConfig()

	// Without the active profile there is nothing to fall back to and nothing
	// to refresh, so the gate gets a no rather than a guess. The handle is not
	// what went wrong here, so the gate is left to refuse in its own words.
	activeProfile, err := s.profileManager.GetActiveProfileState()
	if err != nil {
		log.Warnf("failed to get active profile: %v", err)
		return ipcauth.Target{}, nil
	}
	if activeProfile == nil {
		log.Warn("no active profile to authorize against")
		return ipcauth.Target{}, nil
	}
	if handle == "" {
		handle = activeProfile.ID.String()
	}

	match, matchErr := s.profileManager.MatchProfiles(handle)

	if matchErr != nil {
		log.Debugf("failed to match profile %q: %v", handle, matchErr)
		return ipcauth.Target{}, matchHandleError(handle, matchErr)
	}

	return targetFromMatch(id, handle, match)
}

// targetFromMatch picks the profile the caller meant out of everything the
// handle matched. Their own profile wins, only a handle matching two of the
// caller's own profiles is ambiguous.
func targetFromMatch(id ipcauth.Identity, handle string, match profilemanager.HandleMatch) (ipcauth.Target, error) {
	var owned []profilemanager.Profile
	for _, p := range match.Profiles {
		if p.AccessibleBy(id) {
			owned = append(owned, p)
		}
	}

	switch {
	case len(owned) == 1:
		return targetForProfile(owned[0], true), nil

	case len(owned) > 1:
		return ipcauth.Target{}, gstatus.Errorf(codes.InvalidArgument, "%v", &profilemanager.ErrAmbiguousHandle{
			Handle:     handle,
			Candidates: owned,
			Kind:       match.Kind,
		})

	case len(match.Profiles) > 0:
		// The handle names a profile that is real but not the caller's.
		return targetForProfile(match.Profiles[0], false), nil

	default:
		return ipcauth.Target{}, gstatus.Errorf(codes.NotFound, "profile %q not found", handle)
	}
}

// targetForProfile describes a resolved profile for the gate. UnOwned comes
// off the profile rather than from owned, since a privileged caller may address
// a profile nobody has claimed.
func targetForProfile(p profilemanager.Profile, owned bool) ipcauth.Target {
	return ipcauth.Target{
		Path:    p.Path,
		Owned:   owned,
		UnOwned: len(p.Owners) == 0,
		Handle:  p.ID.String(),
	}
}

// matchHandleError renders a failed match as something the caller can act on.
func matchHandleError(handle string, err error) error {
	if errors.Is(err, profilemanager.ErrProfileNotFound) {
		return gstatus.Errorf(codes.NotFound, "profile %q not found", handle)
	}
	return fmt.Errorf("match profile: %w", err)
}

// targetProfile returns the profile the gate resolved and authorized for this
// request.
func (s *Server) targetProfile(ctx context.Context) (*profilemanager.Profile, error) {
	path, ok := ipcauth.TargetFromContext(ctx)
	if !ok {
		return nil, gstatus.Error(codes.Internal, "no target profile was resolved for this request")
	}

	resolved, err := s.profileManager.ProfileByPath(path)
	if err != nil {
		log.Debugf("the profile the gate resolved at %q is gone: %v", path, err)
		return nil, gstatus.Error(codes.NotFound, "the profile this request names is no longer there")
	}
	return resolved, nil
}

// reloadActiveConfig refreshes the daemon's copy of the active profile's config
// from disk, which is where SessionHolder reads the owner of a live session.
//
// The active profile is read here and the whole reload runs under s.mutex.
// SwitchProfile, Up and Login change the active profile and install its config
// under that same lock.
func (s *Server) reloadActiveConfig() {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	// The handlers that start a session read their own config off disk, no need
	// for a reload.
	if !s.clientRunning {
		return
	}

	activeProfile, err := s.profileManager.GetActiveProfileState()
	if err != nil {
		log.Errorf("failed to reload the active profile state: %v", err)
		return
	}
	if activeProfile == nil {
		return
	}

	config, _, err := s.getConfig(activeProfile)
	if err != nil {
		log.Errorf("failed to reload active profile config: %v", err)
		return
	}
	s.config = config
	if activeProfile.ID == s.running.id {
		s.running.config = config
	}
}

// persistLoginOverrides writes the config fields a login request is allowed to
// carry into the active profile. It shares its input builder with the
// update-settings gate, so the gate judges exactly the fields this writes.
func (s *Server) persistLoginOverrides(activeProf *profilemanager.ActiveProfileState, msg *proto.LoginRequest) error {
	input := loginOverridesInput(msg)
	if input.ManagementURL == "" && input.PreSharedKey == nil {
		return nil
	}

	cfgPath, err := s.profileManager.ActiveProfilePath(activeProf)
	if err != nil {
		return fmt.Errorf("active profile file path: %w", err)
	}

	input.ConfigPath = cfgPath
	if _, err := profilemanager.UpdateOrCreateConfig(input); err != nil {
		return fmt.Errorf("update config: %w", err)
	}
	return nil
}

// logoutPeerGone reports whether a management Logout failed because the peer
// no longer exists server-side (gRPC NotFound), walking the wrap chain since
// the client wraps the gRPC status with fmt.Errorf.
func logoutPeerGone(err error) bool {
	for e := err; e != nil; e = errors.Unwrap(e) {
		if s, ok := gstatus.FromError(e); ok && s.Code() == codes.NotFound {
			return true
		}
	}
	return false
}

// innermostStatus walks the wrap chain and returns the deepest gRPC status,
// or nil when none is present. gstatus.FromError does not unwrap, so a status
// wrapped with fmt.Errorf %w would otherwise be missed.
func innermostStatus(err error) *gstatus.Status {
	var found *gstatus.Status
	for e := err; e != nil; e = errors.Unwrap(e) {
		if s, ok := gstatus.FromError(e); ok {
			found = s
		}
	}
	return found
}
