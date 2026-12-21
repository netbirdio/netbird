package auth

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/client/internal/pqkem"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/ssh"
	"github.com/netbirdio/netbird/client/system"
	mgm "github.com/netbirdio/netbird/shared/management/client"
	"github.com/netbirdio/netbird/shared/management/client/common"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

// peerLoginExpiredMsg is the exact phrase the management server returns
// when a previously SSO-enrolled peer's login has expired. Sourced from
// shared/management/status/error.go (NewPeerLoginExpiredError). Matched
// by substring so a future server-side rewording that keeps the phrase
// still triggers the friendly fallback in Login().
const peerLoginExpiredMsg = "peer login has expired"

// errSetupKeyOnSSOExpiredPeer replaces the raw management error when the
// user runs `netbird login -k <setup-key>` against a peer that was
// originally enrolled via SSO. Wrapped in a PermissionDenied gRPC status
// so callers' existing isPermissionDenied / isAuthError checks still
// classify it correctly (early-exit from retry backoff, StatusNeedsLogin
// in the server state machine).
var errSetupKeyOnSSOExpiredPeer = status.Error(
	codes.PermissionDenied,
	"this peer was originally enrolled via SSO and its session has expired. "+
		"Setup keys can only enrol new peers — run `netbird up` (interactive SSO) to re-login.",
)

// Auth manages authentication operations with the management server
// It maintains a long-lived connection and automatically handles reconnection with backoff
type Auth struct {
	mutex         sync.RWMutex
	client        *mgm.GrpcClient
	config        *profilemanager.Config
	privateKey    wgtypes.Key
	mgmURL        *url.URL
	mgmTLSEnabled bool

	// registered is how the peer is registered, as far as the last
	// successful Login could tell; empty when it could not.
	registered profilemanager.RegistrationKind
}

// NewAuth creates a new Auth instance that manages authentication flows
// It establishes a connection to the management server that will be reused for all operations
// The connection is automatically recreated with backoff if it becomes disconnected
func NewAuth(ctx context.Context, privateKey string, mgmURL *url.URL, config *profilemanager.Config) (*Auth, error) {
	// Validate WireGuard private key
	myPrivateKey, err := wgtypes.ParseKey(privateKey)
	if err != nil {
		return nil, err
	}

	// Determine TLS setting based on URL scheme
	mgmTLSEnabled := mgmURL.Scheme == "https"

	log.Debugf("connecting to Management Service %s", mgmURL.String())
	mgmClient, err := mgm.NewClient(ctx, mgmURL.Host, myPrivateKey, mgmTLSEnabled, config.ManagementAuthKeyOption())
	if err != nil {
		log.Errorf("failed connecting to Management Service %s: %v", mgmURL.String(), err)
		return nil, err
	}

	log.Debugf("connected to the Management service %s", mgmURL.String())

	return &Auth{
		client:        mgmClient,
		config:        config,
		privateKey:    myPrivateKey,
		mgmURL:        mgmURL,
		mgmTLSEnabled: mgmTLSEnabled,
	}, nil
}

// Close closes the management client connection
func (a *Auth) Close() error {
	a.mutex.Lock()
	defer a.mutex.Unlock()

	if a.client == nil {
		return nil
	}
	return a.client.Close()
}

// IsSSOSupported checks if the management server supports SSO by attempting to retrieve auth flow configurations.
// Returns true if either PKCE or Device authorization flow is supported, false otherwise.
// This function encapsulates the SSO detection logic to avoid exposing gRPC error codes to upper layers.
// Automatically retries with backoff and reconnection on connection errors.
func (a *Auth) IsSSOSupported(ctx context.Context) (bool, error) {
	var supportsSSO bool

	err := a.withRetry(ctx, func(client *mgm.GrpcClient) error {
		// Try PKCE flow first
		_, err := a.getPKCEFlow(client, false)
		if err == nil {
			supportsSSO = true
			return nil
		}

		// Check if PKCE is not supported
		if s, ok := status.FromError(err); ok && (s.Code() == codes.NotFound || s.Code() == codes.Unimplemented) {
			// PKCE not supported, try Device flow
			_, err = a.getDeviceFlow(client)
			if err == nil {
				supportsSSO = true
				return nil
			}

			// Check if Device flow is also not supported
			if s, ok := status.FromError(err); ok && (s.Code() == codes.NotFound || s.Code() == codes.Unimplemented) {
				// Neither PKCE nor Device flow is supported
				supportsSSO = false
				return nil
			}

			// Device flow check returned an error other than NotFound/Unimplemented
			return err
		}

		// PKCE flow check returned an error other than NotFound/Unimplemented
		return err
	})

	return supportsSSO, err
}

// GetOAuthFlow returns an OAuth flow (PKCE or Device) using the existing management connection.
// This avoids creating a new connection to the management server.
//
// sessionExtend marks the flow as renewing an existing peer's session rather than
// logging one in; the server needs it to rule out a silent authorization that the
// IdP could answer from another account. See PKCEAuthorizationFlowRequest.
func (a *Auth) GetOAuthFlow(ctx context.Context, forceDeviceAuth bool, sessionExtend bool, hint string) (OAuthFlow, error) {
	var flow OAuthFlow

	err := a.withRetry(ctx, func(client *mgm.GrpcClient) error {
		if forceDeviceAuth {
			deviceFlow, err := a.getDeviceFlow(client)
			if err != nil {
				return err
			}
			deviceFlow.SetLoginHint(hint)
			flow = deviceFlow
			return nil
		}

		// Try PKCE flow first
		pkceFlow, err := a.getPKCEFlow(client, sessionExtend)
		if err != nil {
			// If PKCE not supported, try Device flow
			if s, ok := status.FromError(err); ok && (s.Code() == codes.NotFound || s.Code() == codes.Unimplemented) {
				deviceFlow, err := a.getDeviceFlow(client)
				if err != nil {
					return err
				}
				deviceFlow.SetLoginHint(hint)
				flow = deviceFlow
				return nil
			}
			return err
		}
		pkceFlow.SetLoginHint(hint)
		flow = pkceFlow
		return nil
	})

	return flow, err
}

// IsLoginRequired checks if login is required by attempting to authenticate with the server
// Automatically retries with backoff and reconnection on connection errors.
func (a *Auth) IsLoginRequired(ctx context.Context) (bool, error) {
	pubSSHKey, err := ssh.GeneratePublicKey([]byte(a.config.SSHKey))
	if err != nil {
		return false, err
	}

	var needsLogin bool

	err = a.withRetry(ctx, func(client *mgm.GrpcClient) error {
		err := a.doMgmLogin(client, ctx, pubSSHKey)
		if isLoginNeeded(err) {
			needsLogin = true
			return nil
		}
		needsLogin = false
		return err
	})

	return needsLogin, err
}

// Login attempts to log in or register the client with the management server
// Returns error and a boolean indicating if it's an authentication error (permission denied) that should stop retries.
// Automatically retries with backoff and reconnection on connection errors.
func (a *Auth) Login(ctx context.Context, setupKey string, jwtToken string) (error, bool) {
	pubSSHKey, err := ssh.GeneratePublicKey([]byte(a.config.SSHKey))
	if err != nil {
		return err, false
	}

	var isAuthError bool

	err = a.withRetry(ctx, func(client *mgm.GrpcClient) error {
		err := a.doMgmLogin(client, ctx, pubSSHKey)
		if isRegistrationNeeded(err) {
			log.Debugf("peer registration required")
			_, err = a.registerPeer(client, ctx, setupKey, jwtToken, pubSSHKey)
			if err != nil {
				// The peer pub-key is already on file with the management
				// server (originally enrolled via SSO) and the session has
				// expired. The setup-key path can only enrol new peers, so
				// retrying with -k will keep failing. Replace the raw mgm
				// message with an actionable hint that tells the user to
				// re-authenticate via SSO instead.
				if setupKey != "" && jwtToken == "" && isPeerLoginExpired(err) {
					err = errSetupKeyOnSSOExpiredPeer
				}
				isAuthError = isPermissionDenied(err)
				return err
			}
		} else if err != nil {
			isAuthError = isPermissionDenied(err)
			return err
		}

		isAuthError = false
		return nil
	})

	return err, isAuthError
}

// getPKCEFlow retrieves PKCE authorization flow configuration and creates a flow instance
func (a *Auth) getPKCEFlow(client *mgm.GrpcClient, sessionExtend bool) (*PKCEAuthorizationFlow, error) {
	protoFlow, err := client.GetPKCEAuthorizationFlow(sessionExtend)
	if err != nil {
		if s, ok := status.FromError(err); ok && s.Code() == codes.NotFound {
			log.Warnf("server couldn't find pkce flow, contact admin: %v", err)
			return nil, err
		}
		log.Errorf("failed to retrieve pkce flow: %v", err)
		return nil, err
	}

	protoConfig := protoFlow.GetProviderConfig()
	config := &PKCEAuthProviderConfig{
		Audience:              protoConfig.GetAudience(),
		ClientID:              protoConfig.GetClientID(),
		ClientSecret:          protoConfig.GetClientSecret(), //nolint:staticcheck
		TokenEndpoint:         protoConfig.GetTokenEndpoint(),
		AuthorizationEndpoint: protoConfig.GetAuthorizationEndpoint(),
		Scope:                 protoConfig.GetScope(),
		RedirectURLs:          protoConfig.GetRedirectURLs(),
		UseIDToken:            protoConfig.GetUseIDToken(),
		ClientCertPair:        a.config.ClientCertKeyPair,
		DisablePromptLogin:    protoConfig.GetDisablePromptLogin(),
		LoginFlag:             common.LoginFlag(protoConfig.GetLoginFlag()),
		SelectAccount:         protoConfig.GetSelectAccount(),
	}

	if err := validatePKCEConfig(config); err != nil {
		return nil, err
	}

	flow, err := NewPKCEAuthorizationFlow(*config)
	if err != nil {
		return nil, err
	}

	return flow, nil
}

// getDeviceFlow retrieves device authorization flow configuration and creates a flow instance
func (a *Auth) getDeviceFlow(client *mgm.GrpcClient) (*DeviceAuthorizationFlow, error) {
	protoFlow, err := client.GetDeviceAuthorizationFlow()
	if err != nil {
		if s, ok := status.FromError(err); ok && s.Code() == codes.NotFound {
			log.Warnf("server couldn't find device flow, contact admin: %v", err)
			return nil, err
		}
		log.Errorf("failed to retrieve device flow: %v", err)
		return nil, err
	}

	protoConfig := protoFlow.GetProviderConfig()
	config := &DeviceAuthProviderConfig{
		Audience:           protoConfig.GetAudience(),
		ClientID:           protoConfig.GetClientID(),
		ClientSecret:       protoConfig.GetClientSecret(), //nolint:staticcheck
		Domain:             protoConfig.Domain,
		TokenEndpoint:      protoConfig.GetTokenEndpoint(),
		DeviceAuthEndpoint: protoConfig.GetDeviceAuthEndpoint(),
		Scope:              protoConfig.GetScope(),
		UseIDToken:         protoConfig.GetUseIDToken(),
	}

	// Keep compatibility with older management versions
	if config.Scope == "" {
		config.Scope = "openid"
	}

	if err := validateDeviceAuthConfig(config); err != nil {
		return nil, err
	}

	flow, err := NewDeviceAuthorizationFlow(*config)
	if err != nil {
		return nil, err
	}

	return flow, nil
}

// doMgmLogin performs the actual login operation with the management service
func (a *Auth) doMgmLogin(client *mgm.GrpcClient, ctx context.Context, pubSSHKey []byte) error {
	sysInfo := system.GetInfo(ctx)
	a.setSystemInfoFlags(sysInfo)
	resp, err := client.Login(sysInfo, pubSSHKey, a.config.DNSLabels)
	if err != nil {
		return err
	}
	if hasSessionDeadline(resp) {
		a.mutex.Lock()
		a.registered = profilemanager.RegistrationSSO
		a.mutex.Unlock()
	}
	return nil
}

// registerPeer checks whether setupKey was provided via cmd line and if not then it prompts user to enter a key.
// Otherwise tries to register with the provided setupKey via command line.
func (a *Auth) registerPeer(client *mgm.GrpcClient, ctx context.Context, setupKey string, jwtToken string, pubSSHKey []byte) (*mgmProto.LoginResponse, error) {
	validSetupKey, err := uuid.Parse(setupKey)
	if err != nil && jwtToken == "" {
		return nil, status.Errorf(codes.InvalidArgument, "invalid setup-key or no sso information provided, err: %v", err)
	}

	log.Debugf("sending peer registration request to Management Service")
	info := system.GetInfo(ctx)
	a.setSystemInfoFlags(info)
	loginResp, err := client.Register(validSetupKey.String(), jwtToken, info, pubSSHKey, a.config.DNSLabels)
	if err != nil {
		log.Errorf("failed registering peer %v", err)
		return nil, err
	}

	log.Infof("peer has been successfully registered on Management Service")

	// Management registers by user when a JWT is present, even alongside a
	// setup key.
	kind := profilemanager.RegistrationSetupKey
	if jwtToken != "" {
		kind = profilemanager.RegistrationSSO
	}
	a.mutex.Lock()
	a.registered = kind
	a.mutex.Unlock()

	return loginResp, nil
}

// Registered returns how the peer is registered, as learned by the last
// successful Login: the credential it registered with, or SSO when
// Management reports an SSO session deadline for an existing peer.
// RegistrationUnknown means Login could not tell.
func (a *Auth) Registered() profilemanager.RegistrationKind {
	a.mutex.RLock()
	defer a.mutex.RUnlock()
	return a.registered
}

// setSystemInfoFlags sets all configuration flags on the provided system info
func (a *Auth) setSystemInfoFlags(info *system.Info) {
	info.SetFlags(
		a.config.RosenpassEnabled,
		a.config.RosenpassPermissive,
		a.config.ServerSSHAllowed,
		a.config.ServerVNCAllowed,
		a.config.DisableClientRoutes,
		a.config.DisableServerRoutes,
		a.config.DisableDNS,
		a.config.DisableFirewall,
		a.config.BlockLANAccess,
		a.config.BlockInbound,
		a.config.DisableIPv6,
		a.config.SyncMessageVersion,
		a.config.EnableSSHRoot,
		a.config.EnableSSHSFTP,
		a.config.EnableSSHLocalPortForwarding,
		a.config.EnableSSHRemotePortForwarding,
		a.config.DisableSSHAuth,
		a.config.RemoteJobsAllowed,
	)
	local := pqkem.ModeOf(a.config.MLKEMInEffect())
	info.SetPQMLKEM(local.Enabled(), local.Strict())
}

// reconnect closes the current connection and creates a new one
// It checks if the brokenClient is still the current client before reconnecting
// to avoid multiple threads reconnecting unnecessarily
func (a *Auth) reconnect(ctx context.Context, brokenClient *mgm.GrpcClient) error {
	a.mutex.Lock()
	defer a.mutex.Unlock()

	// Double-check: if client has already been replaced by another thread, skip reconnection
	if a.client != brokenClient {
		log.Debugf("client already reconnected by another thread, skipping")
		return nil
	}

	// Create new connection FIRST, before closing the old one
	// This ensures a.client is never nil, preventing panics in other threads
	log.Debugf("reconnecting to Management Service %s", a.mgmURL.String())
	mgmClient, err := mgm.NewClient(ctx, a.mgmURL.Host, a.privateKey, a.mgmTLSEnabled, a.config.ManagementAuthKeyOption())
	if err != nil {
		log.Errorf("failed reconnecting to Management Service %s: %v", a.mgmURL.String(), err)
		// Keep the old client if reconnection fails
		return err
	}

	// Close old connection AFTER new one is successfully created
	oldClient := a.client
	a.client = mgmClient

	if oldClient != nil {
		if err := oldClient.Close(); err != nil {
			log.Debugf("error closing old connection: %v", err)
		}
	}

	log.Debugf("successfully reconnected to Management service %s", a.mgmURL.String())
	return nil
}

// isConnectionError checks if the error is a connection-related error that should trigger reconnection
func isConnectionError(err error) bool {
	if err == nil {
		return false
	}
	s, ok := status.FromError(err)
	if !ok {
		return false
	}
	// These error codes indicate connection issues
	return s.Code() == codes.Unavailable ||
		s.Code() == codes.DeadlineExceeded ||
		s.Code() == codes.Canceled ||
		s.Code() == codes.Internal
}

// withRetry wraps an operation with exponential backoff retry logic
// It automatically reconnects on connection errors
func (a *Auth) withRetry(ctx context.Context, operation func(client *mgm.GrpcClient) error) error {
	backoffSettings := &backoff.ExponentialBackOff{
		InitialInterval:     500 * time.Millisecond,
		RandomizationFactor: 0.5,
		Multiplier:          1.5,
		MaxInterval:         10 * time.Second,
		MaxElapsedTime:      2 * time.Minute,
		Stop:                backoff.Stop,
		Clock:               backoff.SystemClock,
	}
	backoffSettings.Reset()

	return backoff.RetryNotify(
		func() error {
			// Capture the client BEFORE the operation to ensure we track the correct client
			a.mutex.RLock()
			currentClient := a.client
			a.mutex.RUnlock()

			if currentClient == nil {
				return status.Errorf(codes.Unavailable, "client is not initialized")
			}

			// Execute operation with the captured client
			err := operation(currentClient)
			if err == nil {
				return nil
			}

			// If it's a connection error, attempt reconnection using the client that was actually used
			if isConnectionError(err) {
				log.Warnf("connection error detected, attempting reconnection: %v", err)

				if reconnectErr := a.reconnect(ctx, currentClient); reconnectErr != nil {
					log.Errorf("reconnection failed: %v", reconnectErr)
					return reconnectErr
				}
				// Return the original error to trigger retry with the new connection
				return err
			}

			// For authentication errors, don't retry
			if isAuthenticationError(err) {
				return backoff.Permanent(err)
			}

			return err
		},
		backoff.WithContext(backoffSettings, ctx),
		func(err error, duration time.Duration) {
			log.Warnf("operation failed, retrying in %v: %v", duration, err)
		},
	)
}

// isAuthenticationError checks if the error is an authentication-related error that should not be retried.
// Returns true if the error is InvalidArgument or PermissionDenied, indicating that retrying won't help.
func isAuthenticationError(err error) bool {
	if err == nil {
		return false
	}
	s, ok := status.FromError(err)
	if !ok {
		return false
	}
	return s.Code() == codes.InvalidArgument || s.Code() == codes.PermissionDenied
}

// isPermissionDenied checks if the error is a PermissionDenied error.
// This is used to determine if early exit from backoff is needed (e.g., when the server responded but denied access).
func isPermissionDenied(err error) bool {
	if err == nil {
		return false
	}
	s, ok := status.FromError(err)
	if !ok {
		return false
	}
	return s.Code() == codes.PermissionDenied
}

func isLoginNeeded(err error) bool {
	return isAuthenticationError(err)
}

// hasSessionDeadline reports whether Management sent a login expiry deadline,
// which it only does for a peer a user registered with SSO. A zero deadline
// is ambiguous: expiry disabled, or a setup-key peer.
func hasSessionDeadline(resp *mgmProto.LoginResponse) bool {
	deadline := resp.GetSessionExpiresAt()
	return deadline != nil && (deadline.GetSeconds() != 0 || deadline.GetNanos() != 0)
}

func isRegistrationNeeded(err error) bool {
	return isPermissionDenied(err)
}

// IsPeerLoginExpired reports whether Management refused a peer it knows
// because the peer's login has expired, including the setup-key login that
// Login rewrites into errSetupKeyOnSSOExpiredPeer.
func IsPeerLoginExpired(err error) bool {
	if isPeerLoginExpired(err) {
		return true
	}
	s, ok := status.FromError(err)
	return ok && s.Code() == codes.PermissionDenied && s.Message() == status.Convert(errSetupKeyOnSSOExpiredPeer).Message()
}

// isPeerLoginExpired reports whether err is the management server's
// "peer login has expired" PermissionDenied response. Used by Login to
// detect the case where the caller passed a setup-key but the peer is
// actually an SSO-enrolled record whose session needs refreshing — the
// setup-key path cannot help there.
func isPeerLoginExpired(err error) bool {
	if !isPermissionDenied(err) {
		return false
	}
	s, _ := status.FromError(err)
	return strings.Contains(s.Message(), peerLoginExpiredMsg)
}
