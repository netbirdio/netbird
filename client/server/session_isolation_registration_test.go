package server

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/netbirdio/netbird/client/internal"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/proto"
	"github.com/netbirdio/netbird/encryption"
	mgmtProto "github.com/netbirdio/netbird/shared/management/proto"
)

// ssoManagement accepts every login and reports an SSO session deadline.
type ssoManagement struct {
	mgmtProto.UnimplementedManagementServiceServer
	key wgtypes.Key
}

func (m *ssoManagement) GetServerKey(context.Context, *mgmtProto.Empty) (*mgmtProto.ServerKeyResponse, error) {
	return &mgmtProto.ServerKeyResponse{Key: m.key.PublicKey().String()}, nil
}

func (m *ssoManagement) Login(_ context.Context, req *mgmtProto.EncryptedMessage) (*mgmtProto.EncryptedMessage, error) {
	peerKey, err := wgtypes.ParseKey(req.GetWgPubKey())
	if err != nil {
		return nil, err
	}
	body, err := encryption.EncryptMessage(peerKey, m.key, &mgmtProto.LoginResponse{
		SessionExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
	})
	if err != nil {
		return nil, err
	}
	return &mgmtProto.EncryptedMessage{WgPubKey: m.key.PublicKey().String(), Body: body}, nil
}

func startSSOManagement(t *testing.T) string {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	server := grpc.NewServer()
	mgmtProto.RegisterManagementServiceServer(server, &ssoManagement{key: key})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return "http://" + listener.Addr().String()
}

// Another profile may become active after a login read its config and before the
// login request goes out. The registration belongs to the profile that logged in.
func TestLogin_RegistrationStaysWithItsProfileAcrossAProfileSwitch(t *testing.T) {
	s, ctx, _, username, cfgPath := setupServerWithProfile(t)
	s.rootCtx = internal.CtxInitState(context.Background())

	management := startSSOManagement(t)
	_, err := profilemanager.UpdateConfig(profilemanager.ConfigInput{ConfigPath: cfgPath, ManagementURL: management})
	require.NoError(t, err)
	otherPath := addOtherUsersProfile(t, cfgPath, management)
	s.isLoginRequiredFn = func(context.Context) (bool, error) {
		activateOtherUsersProfile(t)
		return true, nil
	}

	_, err = s.Login(ctx, &proto.LoginRequest{Username: &username, SetupKey: testSetupKey})
	require.NoError(t, err)

	own, err := profilemanager.GetExistingConfig(filepath.Clean(cfgPath))
	require.NoError(t, err)
	other, err := profilemanager.GetExistingConfig(otherPath)
	require.NoError(t, err)
	assert.Equal(t, profilemanager.RegistrationSSO, own.Registration, "the profile that logged in has no registration")
	assert.Equal(t, profilemanager.RegistrationUnknown, other.Registration, "the registration was stored on the other profile")
}
