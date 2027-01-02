package auth

import (
	"context"
	"net"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/encryption"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

const testSetupKey = "a5e63a2e-2c3b-4d2a-9f41-0b6f4a1c2d3e"

// fakeManagement answers Login like management does for this purpose: an
// unknown peer without credentials is refused with PermissionDenied, a
// request carrying a setup key or a JWT registers the peer, and the response
// carries a session deadline only for an SSO peer with login expiry on.
type fakeManagement struct {
	mgmProto.UnimplementedManagementServiceServer
	key wgtypes.Key

	mu sync.Mutex
	// registered maps a peer key to whether a user registered it with SSO.
	registered map[string]bool
	expiry     bool
}

func (m *fakeManagement) GetServerKey(context.Context, *mgmProto.Empty) (*mgmProto.ServerKeyResponse, error) {
	return &mgmProto.ServerKeyResponse{Key: m.key.PublicKey().String()}, nil
}

func (m *fakeManagement) Login(_ context.Context, msg *mgmProto.EncryptedMessage) (*mgmProto.EncryptedMessage, error) {
	peerKey, err := wgtypes.ParseKey(msg.WgPubKey)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "bad peer key")
	}
	req := &mgmProto.LoginRequest{}
	if err := encryption.DecryptMessage(peerKey, m.key, msg.Body, req); err != nil {
		return nil, status.Error(codes.InvalidArgument, "bad body")
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	hasSetupKey := req.SetupKey != "" && req.SetupKey != "00000000-0000-0000-0000-000000000000"
	sso, known := m.registered[msg.WgPubKey]
	if !known {
		if !hasSetupKey && req.JwtToken == "" {
			return nil, status.Error(codes.PermissionDenied, "peer is not registered")
		}
		sso = req.JwtToken != ""
		m.registered[msg.WgPubKey] = sso
	}

	// Same encoding as management: an explicit zero when no deadline applies.
	deadline := &timestamppb.Timestamp{}
	if sso && m.expiry {
		deadline = timestamppb.New(time.Now().Add(time.Hour))
	}
	body, err := encryption.EncryptMessage(peerKey, m.key, &mgmProto.LoginResponse{SessionExpiresAt: deadline})
	if err != nil {
		return nil, status.Error(codes.Internal, "encrypt response")
	}
	return &mgmProto.EncryptedMessage{WgPubKey: m.key.PublicKey().String(), Body: body}, nil
}

func startFakeManagement(t *testing.T) (*fakeManagement, *url.URL) {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	mgm := &fakeManagement{key: key, registered: map[string]bool{}}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	mgmProto.RegisterManagementServiceServer(srv, mgm)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	return mgm, &url.URL{Scheme: "http", Host: lis.Addr().String()}
}

func newTestConfig(t *testing.T, mgmURL *url.URL) *profilemanager.Config {
	t.Helper()
	config, err := profilemanager.UpdateOrCreateConfig(profilemanager.ConfigInput{
		ConfigPath:    filepath.Join(t.TempDir(), "config.json"),
		ManagementURL: mgmURL.String(),
	})
	require.NoError(t, err)
	return config
}

func loginAndReport(t *testing.T, config *profilemanager.Config, mgmURL *url.URL, setupKey, jwt string) profilemanager.RegistrationKind {
	t.Helper()
	ctx := context.Background()
	a, err := NewAuth(ctx, config.PrivateKey, mgmURL, config)
	require.NoError(t, err)
	defer a.Close()

	err, _ = a.Login(ctx, setupKey, jwt)
	require.NoError(t, err)
	return a.Registered()
}

func TestRegisteredReportsCredential(t *testing.T) {
	_, mgmURL := startFakeManagement(t)

	tests := []struct {
		name     string
		setupKey string
		jwt      string
		want     profilemanager.RegistrationKind
	}{
		{name: "setup key", setupKey: testSetupKey, want: profilemanager.RegistrationSetupKey},
		{name: "sso", jwt: "token", want: profilemanager.RegistrationSSO},
		// Management registers by user when both are sent.
		{name: "setup key and sso", setupKey: testSetupKey, jwt: "token", want: profilemanager.RegistrationSSO},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := newTestConfig(t, mgmURL)
			got := loginAndReport(t, config, mgmURL, tt.setupKey, tt.jwt)
			assert.Equal(t, tt.want, got, "registration kind after registering a new peer")
		})
	}
}

func TestRegisteredUnknownForKnownPeer(t *testing.T) {
	_, mgmURL := startFakeManagement(t)
	config := newTestConfig(t, mgmURL)

	require.Equal(t, profilemanager.RegistrationSSO, loginAndReport(t, config, mgmURL, "", "token"))

	// The peer is now known: logging in again registers nothing, even with
	// a credential, so no kind is reported and a caller keeps the one it
	// recorded.
	assert.Equal(t, profilemanager.RegistrationUnknown, loginAndReport(t, config, mgmURL, testSetupKey, ""),
		"login of an already registered peer reports no registration")
}

func TestRegisteredAfterManagementForgetsPeer(t *testing.T) {
	mgm, mgmURL := startFakeManagement(t)
	config := newTestConfig(t, mgmURL)

	require.Equal(t, profilemanager.RegistrationSSO, loginAndReport(t, config, mgmURL, "", "token"))

	// Management deleted the peer; the same key registers again with a
	// setup key and the new credential is reported.
	mgm.mu.Lock()
	clear(mgm.registered)
	mgm.mu.Unlock()

	assert.Equal(t, profilemanager.RegistrationSetupKey, loginAndReport(t, config, mgmURL, testSetupKey, ""),
		"re-registration reports the credential it used")
}

func TestRegisteredLearnsSSOFromSessionDeadline(t *testing.T) {
	tests := []struct {
		name     string
		expiry   bool
		setupKey string
		jwt      string
		want     profilemanager.RegistrationKind
	}{
		// A deadline is only sent for an SSO peer, so it identifies one that
		// registered before the client kept a record.
		{name: "sso peer with expiry", expiry: true, jwt: "token", want: profilemanager.RegistrationSSO},
		// Expiry off: the zero deadline cannot tell SSO from a setup key.
		{name: "sso peer without expiry", expiry: false, jwt: "token", want: profilemanager.RegistrationUnknown},
		{name: "setup-key peer", expiry: true, setupKey: testSetupKey, want: profilemanager.RegistrationUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgm, mgmURL := startFakeManagement(t)
			mgm.mu.Lock()
			mgm.expiry = tt.expiry
			mgm.mu.Unlock()
			config := newTestConfig(t, mgmURL)
			loginAndReport(t, config, mgmURL, tt.setupKey, tt.jwt)

			// Log the existing peer in without credentials, as a reconnect does.
			got := loginAndReport(t, config, mgmURL, "", "")
			assert.Equal(t, tt.want, got, "registration learned from logging an existing peer in")
		})
	}
}
