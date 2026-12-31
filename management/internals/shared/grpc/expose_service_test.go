package grpc

import (
	"context"
	"testing"

	pb "github.com/golang/protobuf/proto" //nolint:staticcheck
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/encryption"
	"github.com/netbirdio/netbird/management/server/account"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/shared/management/proto"
	internalStatus "github.com/netbirdio/netbird/shared/management/status"
)

type peerGateFixture struct {
	server    *Server
	serverKey wgtypes.Key
	peerKey   wgtypes.Key
}

func newPeerGateFixture(t *testing.T, mayUseErr error) *peerGateFixture {
	t.Helper()
	ctrl := gomock.NewController(t)

	serverKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	peerKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)

	secretsManager := NewMockSecretsManager(ctrl)
	secretsManager.EXPECT().GetWGKey().Return(serverKey, nil).AnyTimes()

	pubKey := peerKey.PublicKey().String()
	mockStore := store.NewMockStore(ctrl)
	mockStore.EXPECT().GetPeerByPeerPubKey(gomock.Any(), store.LockingStrengthNone, pubKey).
		Return(&nbpeer.Peer{ID: "peer-1", Key: pubKey, AccountID: "account-1", UserID: "user-1"}, nil).AnyTimes()

	manager := account.NewMockManager(ctrl)
	manager.EXPECT().GetAccountIDForPeerKey(gomock.Any(), pubKey).Return("account-1", nil).AnyTimes()
	manager.EXPECT().GetStore().Return(mockStore).AnyTimes()
	manager.EXPECT().CheckPeerMaySync(gomock.Any(), "account-1", pubKey, gomock.Nil()).Return(mayUseErr).Times(1)

	return &peerGateFixture{
		server:    &Server{accountManager: manager, secretsManager: secretsManager},
		serverKey: serverKey,
		peerKey:   peerKey,
	}
}

// request encrypts msg from the fixture peer to the server.
func (f *peerGateFixture) request(t *testing.T, msg pb.Message) *proto.EncryptedMessage {
	t.Helper()
	body, err := encryption.EncryptMessage(f.serverKey.PublicKey(), f.peerKey, msg)
	require.NoError(t, err)
	return &proto.EncryptedMessage{WgPubKey: f.peerKey.PublicKey().String(), Body: body}
}

func peerGateErrors() map[string]error {
	return map[string]error{
		"blocked owner": internalStatus.Errorf(internalStatus.PermissionDenied, "user is blocked"),
		"login expired": internalStatus.NewPeerLoginExpiredError(),
	}
}

func TestExposeRPCs_RejectBlockedOrExpiredPeer(t *testing.T) {
	tests := []struct {
		name string
		call func(context.Context, *Server, *proto.EncryptedMessage) error
		msg  pb.Message
	}{
		{
			name: "CreateExpose",
			call: func(ctx context.Context, s *Server, req *proto.EncryptedMessage) error {
				_, err := s.CreateExpose(ctx, req)
				return err
			},
			msg: &proto.ExposeServiceRequest{Port: 8080},
		},
		{
			name: "RenewExpose",
			call: func(ctx context.Context, s *Server, req *proto.EncryptedMessage) error {
				_, err := s.RenewExpose(ctx, req)
				return err
			},
			msg: &proto.RenewExposeRequest{Domain: "svc.example.test"},
		},
	}

	for _, tt := range tests {
		for reason, gateErr := range peerGateErrors() {
			t.Run(tt.name+"/"+reason, func(t *testing.T) {
				f := newPeerGateFixture(t, gateErr)

				err := tt.call(context.Background(), f.server, f.request(t, tt.msg))
				require.Error(t, err)
				assert.Equal(t, codes.PermissionDenied, status.Code(err))
			})
		}
	}
}

type jobStreamStub struct {
	grpc.ServerStream
	ctx   context.Context
	hello *proto.EncryptedMessage
}

func (s *jobStreamStub) Context() context.Context           { return s.ctx }
func (s *jobStreamStub) SetHeader(metadata.MD) error        { return nil }
func (s *jobStreamStub) Send(*proto.EncryptedMessage) error { return nil }
func (s *jobStreamStub) Recv() (*proto.EncryptedMessage, error) {
	if s.hello == nil {
		<-s.ctx.Done()
		return nil, s.ctx.Err()
	}
	hello := s.hello
	s.hello = nil
	return hello, nil
}

func TestJob_RejectsBlockedOrExpiredPeer(t *testing.T) {
	for reason, gateErr := range peerGateErrors() {
		t.Run(reason, func(t *testing.T) {
			f := newPeerGateFixture(t, gateErr)

			err := f.server.Job(&jobStreamStub{ctx: context.Background(), hello: f.request(t, &proto.JobRequest{})})
			require.Error(t, err)
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
		})
	}
}
