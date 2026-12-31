package grpc

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/encryption"
	"github.com/netbirdio/netbird/management/internals/modules/securitykeys"
	"github.com/netbirdio/netbird/management/server/account"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/management/securitykey"
	internalStatus "github.com/netbirdio/netbird/shared/management/status"
)

// The fixtures are the real YubiKey credential and assertion of shared/management/securitykey:
// the assertion answers the nonce a Verifier with secret "test-secret" issued to a peer key of
// 32 0x11 bytes.
const (
	securityKeyTestdata = "../../../../shared/management/securitykey/testdata/yubikey5_"
	fixtureKeyID        = "key-1"
	// attestedCredentialOffset is where the credential ID starts in registration authenticator data.
	attestedCredentialOffset = 55
	// fixtureSignCount is the signature counter of the fixture assertion.
	fixtureSignCount = 8
)

var fixtureTime = time.Unix(1767225600, 0)

func fixturePeerKey(b byte) wgtypes.Key {
	var key wgtypes.Key
	copy(key[:], bytes.Repeat([]byte{b}, len(key)))
	return key
}

func fixtureFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(securityKeyTestdata + name)
	require.NoError(t, err)
	return data
}

func fixtureSecurityKey(t *testing.T) *securitykeys.UserSecurityKey {
	t.Helper()
	credentialID := fixtureFile(t, "credential_id.bin")
	return &securitykeys.UserSecurityKey{
		ID:           fixtureKeyID,
		CredentialID: credentialID,
		PublicKey:    fixtureFile(t, "registration_auth_data.bin")[attestedCredentialOffset+len(credentialID):],
		RPID:         "app.cloud.localbird.sh",
		Approved:     true,
	}
}

func fixtureSecurityKeyProof(t *testing.T) *proto.SecurityKeyProof {
	t.Helper()
	return &proto.SecurityKeyProof{
		Nonce:             fixtureFile(t, "nonce.bin"),
		CredentialId:      fixtureFile(t, "credential_id.bin"),
		AuthenticatorData: fixtureFile(t, "assertion_auth_data.bin"),
		Signature:         fixtureFile(t, "assertion_signature.bin"),
	}
}

func expectPeerCredentials(manager *securitykeys.MockManager, keys ...*securitykeys.UserSecurityKey) {
	manager.EXPECT().PeerCredentials(gomock.Any(), "account-1", "peer-1").Return(keys, nil).MaxTimes(1)
}

func newSecurityKeyServer(t *testing.T, peerKey wgtypes.Key) (*Server, *securitykeys.MockManager) {
	t.Helper()
	ctrl := gomock.NewController(t)
	pubKey := peerKey.String()

	mockStore := store.NewMockStore(ctrl)
	mockStore.EXPECT().GetPeerByPeerPubKey(gomock.Any(), store.LockingStrengthNone, pubKey).
		Return(&nbpeer.Peer{ID: "peer-1", Key: pubKey, AccountID: "account-1", UserID: "user-1"}, nil).AnyTimes()
	accountManager := account.NewMockManager(ctrl)
	accountManager.EXPECT().GetAccountIDForPeerKey(gomock.Any(), pubKey).Return("account-1", nil).AnyTimes()
	accountManager.EXPECT().GetStore().Return(mockStore).AnyTimes()
	accountManager.EXPECT().CheckPeerMaySync(gomock.Any(), "account-1", pubKey, gomock.Nil()).Return(nil).AnyTimes()

	keysManager := securitykeys.NewMockManager(ctrl)
	return &Server{
		accountManager:      accountManager,
		securityKeyVerifier: securitykey.NewVerifier([]byte("test-secret")),
		securityKeysManager: keysManager,
	}, keysManager
}

func TestRecordSecurityKeyProofs_RecordsValidProof(t *testing.T) {
	peerKey := fixturePeerKey(0x11)
	srv, keysManager := newSecurityKeyServer(t, peerKey)
	expectPeerCredentials(keysManager, fixtureSecurityKey(t))
	keysManager.EXPECT().RecordProofs(gomock.Any(), "account-1", "peer-1", []securitykeys.Proven{{KeyID: fixtureKeyID, ProvenAt: fixtureTime, SignCount: fixtureSignCount}}).Return(nil)

	err := srv.recordSecurityKeyProofs(context.Background(), peerKey, []*proto.SecurityKeyProof{fixtureSecurityKeyProof(t)}, fixtureTime.Add(30*time.Second))
	require.NoError(t, err)
}

func TestRecordSecurityKeyProofs_DropsInvalidProofAndKeepsValid(t *testing.T) {
	peerKey := fixturePeerKey(0x11)
	srv, keysManager := newSecurityKeyServer(t, peerKey)
	expectPeerCredentials(keysManager, fixtureSecurityKey(t))
	keysManager.EXPECT().RecordProofs(gomock.Any(), "account-1", "peer-1", []securitykeys.Proven{{KeyID: fixtureKeyID, ProvenAt: fixtureTime, SignCount: fixtureSignCount}}).Return(nil)

	tampered := fixtureSecurityKeyProof(t)
	tampered.Signature[len(tampered.Signature)-1] ^= 0x01
	err := srv.recordSecurityKeyProofs(context.Background(), peerKey, []*proto.SecurityKeyProof{tampered, fixtureSecurityKeyProof(t)}, fixtureTime)
	require.NoError(t, err)
}

func TestRecordSecurityKeyProofs_RejectsWithoutChange(t *testing.T) {
	tampered := fixtureSecurityKeyProof(t)
	tampered.Signature[len(tampered.Signature)-1] ^= 0x01

	otherCredential := fixtureSecurityKey(t)
	otherCredential.CredentialID = []byte("another credential")

	tests := []struct {
		name    string
		peerKey wgtypes.Key
		keys    []*securitykeys.UserSecurityKey
		proofs  []*proto.SecurityKeyProof
	}{
		{name: "proof made for another peer", peerKey: fixturePeerKey(0x22), proofs: []*proto.SecurityKeyProof{fixtureSecurityKeyProof(t)}},
		{name: "all proofs invalid", peerKey: fixturePeerKey(0x11), proofs: []*proto.SecurityKeyProof{tampered, tampered}},
		{name: "no approved credential", peerKey: fixturePeerKey(0x11), keys: []*securitykeys.UserSecurityKey{}, proofs: []*proto.SecurityKeyProof{fixtureSecurityKeyProof(t)}},
		{name: "credential of another key", peerKey: fixturePeerKey(0x11), keys: []*securitykeys.UserSecurityKey{otherCredential}, proofs: []*proto.SecurityKeyProof{fixtureSecurityKeyProof(t)}},
		{name: "too many proofs", peerKey: fixturePeerKey(0x11), proofs: make([]*proto.SecurityKeyProof, maxSecurityKeyProofs+1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, keysManager := newSecurityKeyServer(t, tt.peerKey)
			keys := tt.keys
			if keys == nil {
				keys = []*securitykeys.UserSecurityKey{fixtureSecurityKey(t)}
			}
			expectPeerCredentials(keysManager, keys...)
			keysManager.EXPECT().RecordProofs(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Times(0)

			err := srv.recordSecurityKeyProofs(context.Background(), tt.peerKey, tt.proofs, fixtureTime)
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
		})
	}
}

func TestRecordSecurityKeyProofs_ReplayedCounterIsInvalidArgument(t *testing.T) {
	peerKey := fixturePeerKey(0x11)
	srv, keysManager := newSecurityKeyServer(t, peerKey)
	expectPeerCredentials(keysManager, fixtureSecurityKey(t))
	keysManager.EXPECT().RecordProofs(gomock.Any(), "account-1", "peer-1", gomock.Any()).
		Return(internalStatus.Errorf(internalStatus.InvalidArgument, "counter did not increase"))

	err := srv.recordSecurityKeyProofs(context.Background(), peerKey, []*proto.SecurityKeyProof{fixtureSecurityKeyProof(t)}, fixtureTime)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestRecordSecurityKeyProofs_EmptySetRemovesKeys(t *testing.T) {
	peerKey := fixturePeerKey(0x11)
	srv, keysManager := newSecurityKeyServer(t, peerKey)
	keysManager.EXPECT().RecordProofs(gomock.Any(), "account-1", "peer-1", []securitykeys.Proven{}).Return(nil)

	require.NoError(t, srv.recordSecurityKeyProofs(context.Background(), peerKey, nil, fixtureTime))
}

func TestProveSecurityKeys_RejectsBlockedOrExpiredPeer(t *testing.T) {
	for reason, gateErr := range peerGateErrors() {
		t.Run(reason, func(t *testing.T) {
			f := newPeerGateFixture(t, gateErr)
			keysManager := securitykeys.NewMockManager(gomock.NewController(t))
			keysManager.EXPECT().RecordProofs(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Times(0)
			f.server.securityKeysManager = keysManager
			f.server.securityKeyVerifier = securitykey.NewVerifier([]byte("test-secret"))

			_, err := f.server.ProveSecurityKeys(context.Background(), f.request(t, &proto.SecurityKeyProofRequest{}))
			require.Error(t, err)
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
		})
	}
}

func TestGetSecurityKeyChallenge_RejectsBlockedOrExpiredPeer(t *testing.T) {
	for reason, gateErr := range peerGateErrors() {
		t.Run(reason, func(t *testing.T) {
			f := newPeerGateFixture(t, gateErr)
			f.server.securityKeyVerifier = securitykey.NewVerifier([]byte("test-secret"))

			_, err := f.server.GetSecurityKeyChallenge(context.Background(), f.request(t, &proto.SecurityKeyChallengeRequest{}))
			require.Error(t, err)
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
		})
	}
}

func TestGetSecurityKeyChallenge_SendsPeerCredentials(t *testing.T) {
	f := newPeerGateFixture(t, nil)
	keysManager := securitykeys.NewMockManager(gomock.NewController(t))
	expectPeerCredentials(keysManager, &securitykeys.UserSecurityKey{CredentialID: []byte("cred"), RPID: "app.example.com"})
	f.server.securityKeysManager = keysManager
	f.server.securityKeyVerifier = securitykey.NewVerifier([]byte("test-secret"))

	resp, err := f.server.GetSecurityKeyChallenge(context.Background(), f.request(t, &proto.SecurityKeyChallengeRequest{}))
	require.NoError(t, err)

	challenge := &proto.SecurityKeyChallengeResponse{}
	require.NoError(t, encryption.DecryptMessage(f.serverKey.PublicKey(), f.peerKey, resp.GetBody(), challenge))
	assert.NotEmpty(t, challenge.GetNonce())
	require.Len(t, challenge.GetCredentials(), 1)
	assert.Equal(t, []byte("cred"), challenge.GetCredentials()[0].GetId())
	assert.Equal(t, "app.example.com", challenge.GetCredentials()[0].GetRpId())
}
