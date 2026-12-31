package grpc

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/encryption"
	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/modules"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/operations"
	"github.com/netbirdio/netbird/management/internals/server/config"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/activity"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	mgmtProto "github.com/netbirdio/netbird/shared/management/proto"
)

func TestServer_GetDeviceAuthorizationFlow(t *testing.T) {
	testingServerKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Errorf("unable to generate server wg key for testing GetDeviceAuthorizationFlow, error: %v", err)
	}

	testingClientKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Errorf("unable to generate client wg key for testing GetDeviceAuthorizationFlow, error: %v", err)
	}

	testCases := []struct {
		name                   string
		inputFlow              *config.DeviceAuthorizationFlow
		expectedFlow           *mgmtProto.DeviceAuthorizationFlow
		expectedErrFunc        require.ErrorAssertionFunc
		expectedErrMSG         string
		expectedComparisonFunc require.ComparisonAssertionFunc
		expectedComparisonMSG  string
	}{
		{
			name:            "Testing No Device Flow Config",
			inputFlow:       nil,
			expectedErrFunc: require.Error,
			expectedErrMSG:  "should return error",
		},
		{
			name: "Testing Invalid Device Flow Provider Config",
			inputFlow: &config.DeviceAuthorizationFlow{
				Provider: "NoNe",
				ProviderConfig: config.ProviderConfig{
					ClientID: "test",
				},
			},
			expectedErrFunc: require.Error,
			expectedErrMSG:  "should return error",
		},
		{
			name: "Testing Full Device Flow Config",
			inputFlow: &config.DeviceAuthorizationFlow{
				Provider: "hosted",
				ProviderConfig: config.ProviderConfig{
					ClientID: "test",
				},
			},
			expectedFlow: &mgmtProto.DeviceAuthorizationFlow{
				Provider: 0,
				ProviderConfig: &mgmtProto.ProviderConfig{
					ClientID: "test",
				},
			},
			expectedErrFunc:        require.NoError,
			expectedErrMSG:         "should not return error",
			expectedComparisonFunc: require.Equal,
			expectedComparisonMSG:  "should match",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			mgmtServer := &Server{
				secretsManager: &TimeBasedAuthSecretsManager{wgKey: testingServerKey},
				config: &config.Config{
					DeviceAuthorizationFlow: testCase.inputFlow,
				},
			}

			message := &mgmtProto.DeviceAuthorizationFlowRequest{}
			key, err := mgmtServer.secretsManager.GetWGKey()
			require.NoError(t, err, "should be able to get server key")

			encryptedMSG, err := encryption.EncryptMessage(testingClientKey.PublicKey(), key, message)
			require.NoError(t, err, "should be able to encrypt message")

			resp, err := mgmtServer.GetDeviceAuthorizationFlow(
				context.TODO(),
				&mgmtProto.EncryptedMessage{
					WgPubKey: testingClientKey.PublicKey().String(),
					Body:     encryptedMSG,
				},
			)
			testCase.expectedErrFunc(t, err, testCase.expectedErrMSG)
			if testCase.expectedComparisonFunc != nil {
				flowInfoResp := &mgmtProto.DeviceAuthorizationFlow{}

				err = encryption.DecryptMessage(key.PublicKey(), testingClientKey, resp.Body, flowInfoResp)
				require.NoError(t, err, "should be able to decrypt")

				testCase.expectedComparisonFunc(t, testCase.expectedFlow.Provider, flowInfoResp.Provider, testCase.expectedComparisonMSG)
				testCase.expectedComparisonFunc(t, testCase.expectedFlow.ProviderConfig.ClientID, flowInfoResp.ProviderConfig.ClientID, testCase.expectedComparisonMSG)
			}
		})
	}
}

func TestServer_LogoutRequiresPeersDelete(t *testing.T) {
	serverKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	peerKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)

	tests := []struct {
		name        string
		peerUserID  string
		wantUserID  string
		allowed     bool
		validateErr error
		wantCode    codes.Code
	}{
		{name: "user with peers delete logs the peer out", peerUserID: "user-1", wantUserID: "user-1", allowed: true, wantCode: codes.OK},
		{name: "user without peers delete is denied", peerUserID: "user-1", wantUserID: "user-1", wantCode: codes.PermissionDenied},
		{name: "failed validation is denied", peerUserID: "user-1", wantUserID: "user-1", validateErr: errors.New("user is blocked"), wantCode: codes.PermissionDenied},
		{name: "peer without user logs out as the system", wantUserID: activity.SystemInitiator, allowed: true, wantCode: codes.OK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			peer := &nbpeer.Peer{ID: "peer-1", AccountID: "account-1", UserID: tt.peerUserID, Key: peerKey.PublicKey().String()}

			ctrl := gomock.NewController(t)
			accountManager := account.NewMockManager(ctrl)
			mockStore := store.NewMockStore(ctrl)
			permissionsManager := permissions.NewMockManager(ctrl)

			accountManager.EXPECT().GetStore().Return(mockStore)
			mockStore.EXPECT().GetPeerByPeerPubKey(gomock.Any(), store.LockingStrengthNone, peer.Key).Return(peer, nil)
			permissionsManager.EXPECT().
				ValidateUserPermissions(gomock.Any(), peer.AccountID, tt.wantUserID, modules.Peers, operations.Delete).
				DoAndReturn(func(ctx context.Context, _, _ string, _ modules.Module, _ operations.Operation) (bool, context.Context, error) {
					return tt.allowed, ctx, tt.validateErr
				})
			if tt.wantCode == codes.OK {
				accountManager.EXPECT().DeletePeer(gomock.Any(), peer.AccountID, peer.ID, tt.wantUserID).Return(nil)
			}

			s := &Server{
				accountManager:     accountManager,
				permissionsManager: permissionsManager,
				secretsManager:     &TimeBasedAuthSecretsManager{wgKey: serverKey},
			}

			body, err := encryption.EncryptMessage(peerKey.PublicKey(), serverKey, &mgmtProto.Empty{})
			require.NoError(t, err)

			_, err = s.Logout(context.Background(), &mgmtProto.EncryptedMessage{WgPubKey: peerKey.PublicKey().String(), Body: body})
			require.Equal(t, tt.wantCode, status.Code(err))
		})
	}
}
