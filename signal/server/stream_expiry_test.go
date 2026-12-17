package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/shared/peerauth"
	"github.com/netbirdio/netbird/shared/signal/proto"
	"github.com/netbirdio/netbird/signal/peer"
)

// TestStreamExpiry pins which streams end with their token: only the ones that carry
// messages, since Send checks the token on every call.
func TestStreamExpiry(t *testing.T) {
	soon := time.Now().Add(time.Millisecond)
	tests := []struct {
		name    string
		version int
		expiry  time.Time
		fires   bool
	}{
		{name: "message stream", version: proto.StreamVersion, expiry: soon, fires: true},
		{name: "stream without messages", version: 0, expiry: soon},
		{name: "legacy stream", version: proto.StreamVersion},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := peer.NewPeer(testPeerKey(t), newSyncStream(), func() {})
			p.TokenExpiry = tt.expiry
			expired, stop := streamExpiry(p, tt.version)
			defer stop()
			if !tt.fires {
				assert.Nil(t, expired, "the stream must not end with a token")
				return
			}
			select {
			case <-expired:
			case <-time.After(5 * time.Second):
				t.Fatal("the stream must end when its token expires")
			}
		})
	}
}

// TestStreamReaderDropsMessagesAfterTokenExpiry covers the window between the expiry
// and the stream closing: the reader must not deliver in it.
func TestStreamReaderDropsMessagesAfterTokenExpiry(t *testing.T) {
	peerA, peerB := testPeerKey(t), testPeerKey(t)
	srv, _ := newFakeDispatcherServer(t)
	target := newSyncStream()
	registerSync(t, srv, peerB, target)
	sender := registerSync(t, srv, peerA, newSyncStream(&proto.EncryptedMessage{Key: peerA, RemoteKey: peerB, Body: []byte("offer")}))
	sender.TokenExpiry = time.Now().Add(-time.Second)

	runReader(t, srv, sender)

	assert.Empty(t, target.bodies(), "a stream past its token expiry must not deliver")
}

// TestConnectStreamEndsWhenItsTokenExpires opens a message stream with a token that
// expires shortly, and expects Signal to close it as unauthenticated.
func TestConnectStreamEndsWhenItsTokenExpires(t *testing.T) {
	srv := newPeerAuthTestSignal(t, PeerAuthConfig{Keys: signalAuthTestKeys(t)})
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	gs := grpc.NewServer()
	proto.RegisterSignalExchangeServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	wgKey, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	authPub, authKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	token, err := peerauth.IssueEd25519Token(signalTestMgmtKey("management"), peerauth.Token{
		Expiry:  time.Now().Add(2 * time.Second),
		WGPub:   wgKey.PublicKey(),
		AuthPub: authPub,
	})
	require.NoError(t, err)
	proof, err := peerauth.SignProof(authKey, peerauth.ServiceSignal, token, "signal.example.com", time.Now())
	require.NoError(t, err)
	md := metadata.Join(
		metadata.Pairs(proto.HeaderId, wgKey.PublicKey().String(), proto.HeaderStreamVersion, strconv.Itoa(proto.StreamVersion)),
		metadata.Pairs(peerauth.MetadataPairs(token, proof)...),
	)
	ctx, cancel := context.WithCancel(metadata.NewOutgoingContext(context.Background(), md))
	t.Cleanup(cancel)

	stream, err := proto.NewSignalExchangeClient(conn).ConnectStream(ctx)
	require.NoError(t, err)
	_, err = stream.Header()
	require.NoError(t, err, "the stream must register while its token is valid")

	errs := make(chan error, 1)
	go func() {
		for {
			if _, err := stream.Recv(); err != nil {
				errs <- err
				return
			}
		}
	}()
	select {
	case err := <-errs:
		assert.Equal(t, codes.Unauthenticated, status.Code(err), "the stream must end as unauthenticated")
	case <-time.After(10 * time.Second):
		t.Fatal("the stream must end when its token expires")
	}
}
