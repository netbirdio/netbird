package client

import (
	"context"
	"io"
	"time"

	"github.com/netbirdio/netbird/client/system"
	"github.com/netbirdio/netbird/shared/management/domain"
	"github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/management/securitykey/keyproof"
)

// Client is the interface for the management service client.
type Client interface {
	io.Closer
	Sync(ctx context.Context, getInfo func(ctx context.Context) *system.Info, msgHandler func(msg *proto.SyncResponse) error) error
	Job(ctx context.Context, msgHandler func(msg *proto.JobRequest) *proto.JobResponse) error
	Register(setupKey string, jwtToken string, sysInfo *system.Info, sshKey []byte, dnsLabels domain.List) (*proto.LoginResponse, error)
	Login(sysInfo *system.Info, sshKey []byte, dnsLabels domain.List) (*proto.LoginResponse, error)
	// ExtendAuthSession refreshes the peer's SSO session deadline using a fresh JWT.
	// Returns the new absolute deadline; zero time when the server reports the peer
	// is not eligible for session extension.
	ExtendAuthSession(sysInfo *system.Info, jwtToken string) (*proto.ExtendAuthSessionResponse, error)
	GetDeviceAuthorizationFlow() (*proto.DeviceAuthorizationFlow, error)
	// GetPKCEAuthorizationFlow returns the PKCE authorization flow information.
	//
	// sessionExtend marks the flow as renewing an existing peer's session rather
	// than logging one in. See PKCEAuthorizationFlowRequest.
	GetPKCEAuthorizationFlow(sessionExtend bool) (*proto.PKCEAuthorizationFlow, error)
	GetServerURL() string
	// IsHealthy returns the current connection status without blocking.
	// Used by the engine to monitor connectivity in the background.
	IsHealthy() bool
	// HealthCheck actively probes the management server and returns an error if unreachable.
	// Used to validate connectivity before committing configuration changes.
	HealthCheck() error
	SyncMeta(sysInfo *system.Info) error
	Logout() error
	CreateExpose(ctx context.Context, req ExposeRequest) (*ExposeResponse, error)
	RenewExpose(ctx context.Context, domain string) error
	StopExpose(ctx context.Context, domain string) error
	// GetSecurityKeyChallenge returns the nonce the peer signs with its security keys and
	// the credentials it may sign with. It returns ErrSecurityKeysUnsupported when the
	// server predates security keys.
	GetSecurityKeyChallenge(ctx context.Context) (*proto.SecurityKeyChallengeResponse, error)
	// ProveSecurityKeys sends one proof per security key present, none when no key is
	// present, and returns how long the server accepts them. It returns
	// ErrSecurityKeysUnsupported when the server predates security keys.
	ProveSecurityKeys(ctx context.Context, proofs []keyproof.Proof) (time.Duration, error)
}
