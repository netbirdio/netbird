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
	srv, conn := serveAuthTestSignal(t)
	client := newStreamAuthClient(t)

	stream := client.open(t, conn, nil, client.credentials(t, time.Now().Add(5*time.Second)))
	_, err := stream.Header()
	require.NoError(t, err, "the stream must register while its token is valid")
	require.True(t, registeredAuthenticated(srv, client.id()), "the probe credentials must authenticate the stream")

	select {
	case err := <-recvErrors(stream):
		assert.Equal(t, codes.Unauthenticated, status.Code(err), "the stream must end as unauthenticated")
	case <-time.After(15 * time.Second):
		t.Fatal("the stream must end when its token expires")
	}
}

// TestRenewalProbeKeepsTheStreamPastItsFirstToken renews the token with a probe before
// it expires, and expects the stream to stay open past the first expiry.
func TestRenewalProbeKeepsTheStreamPastItsFirstToken(t *testing.T) {
	_, conn := serveAuthTestSignal(t)
	client := newStreamAuthClient(t)
	firstExpiry := time.Now().Add(5 * time.Second)

	stream := client.open(t, conn, nil, client.credentials(t, firstExpiry))
	_, err := stream.Header()
	require.NoError(t, err)
	echo, err := stream.Recv()
	require.NoError(t, err, "the registration probe must be echoed")
	assert.Empty(t, echo.GetPeerAuth(), "an echo must not carry the credentials back")

	require.NoError(t, stream.Send(client.probe(client.credentials(t, time.Now().Add(time.Hour)))))
	echo, err = stream.Recv()
	require.NoError(t, err, "the renewal probe must be echoed")
	assert.Empty(t, echo.GetPeerAuth(), "an echo must not carry the credentials back")

	// Wait on the clock, not on a fixed sleep: the first token must be past its expiry.
	require.Eventually(t, func() bool { return time.Now().After(firstExpiry.Add(500 * time.Millisecond)) }, 10*time.Second, 50*time.Millisecond)
	require.NoError(t, stream.Send(client.probe(nil)))
	_, err = stream.Recv()
	assert.NoError(t, err, "a renewed stream must outlive its first token")
}

// TestRenewalProbeWithBadCredentialsKeepsTheExpiry sends a renewal whose proof does not
// verify, and expects the stream to close at its first expiry.
func TestRenewalProbeWithBadCredentialsKeepsTheExpiry(t *testing.T) {
	_, conn := serveAuthTestSignal(t)
	client := newStreamAuthClient(t)

	stream := client.open(t, conn, nil, client.credentials(t, time.Now().Add(5*time.Second)))
	_, err := stream.Header()
	require.NoError(t, err)
	bad := client.credentials(t, time.Now().Add(time.Hour))
	bad[peerauth.MetadataSignature] = make([]byte, ed25519.SignatureSize)
	require.NoError(t, stream.Send(client.probe(bad)))

	select {
	case err := <-recvErrors(stream):
		assert.Equal(t, codes.Unauthenticated, status.Code(err), "a failed renewal must leave the first expiry")
	case <-time.After(15 * time.Second):
		t.Fatal("the stream must end at its first token expiry")
	}
}

// TestConnectStreamAuthenticatesFromTheRegistrationProbe pins where Signal takes the
// credentials of a version 1 stream from: the probe wins over the metadata, and bad
// probe credentials refuse the stream.
func TestConnectStreamAuthenticatesFromTheRegistrationProbe(t *testing.T) {
	t.Run("probe credentials authenticate", func(t *testing.T) {
		srv, conn := serveAuthTestSignal(t)
		client := newStreamAuthClient(t)
		stream := client.open(t, conn, nil, client.credentials(t, time.Now().Add(time.Hour)))
		_, err := stream.Header()
		require.NoError(t, err)
		assert.True(t, registeredAuthenticated(srv, client.id()), "the stream must be authenticated")
	})
	t.Run("metadata credentials still authenticate", func(t *testing.T) {
		srv, conn := serveAuthTestSignal(t)
		client := newStreamAuthClient(t)
		stream := client.open(t, conn, client.credentials(t, time.Now().Add(time.Hour)), nil)
		_, err := stream.Header()
		require.NoError(t, err)
		assert.True(t, registeredAuthenticated(srv, client.id()), "the stream must be authenticated")
	})
	t.Run("no credentials register a legacy stream", func(t *testing.T) {
		srv, conn := serveAuthTestSignal(t)
		client := newStreamAuthClient(t)
		stream := client.open(t, conn, nil, nil)
		_, err := stream.Header()
		require.NoError(t, err)
		assert.False(t, registeredAuthenticated(srv, client.id()), "the stream must be legacy")
	})
	t.Run("bad probe credentials refuse the stream", func(t *testing.T) {
		_, conn := serveAuthTestSignal(t)
		client := newStreamAuthClient(t)
		bad := client.credentials(t, time.Now().Add(time.Hour))
		bad[peerauth.MetadataSignature] = make([]byte, ed25519.SignatureSize)
		stream := client.open(t, conn, client.credentials(t, time.Now().Add(time.Hour)), bad)
		_, err := stream.Recv()
		assert.Equal(t, codes.Unauthenticated, status.Code(err), "the probe credentials must be the ones checked")
	})
	t.Run("a first message other than the probe refuses the stream", func(t *testing.T) {
		_, conn := serveAuthTestSignal(t)
		client := newStreamAuthClient(t)
		stream := client.connect(t, conn, nil)
		other := testPeerKey(t)
		require.NoError(t, stream.Send(&proto.EncryptedMessage{Key: client.id(), RemoteKey: other, Body: []byte("offer")}))
		_, err := stream.Recv()
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "the stream must not register without its probe")
	})
}

// streamAuthClient is a peer with an auth key, opening version 1 streams.
type streamAuthClient struct {
	wgKey   wgtypes.Key
	authPub ed25519.PublicKey
	authKey ed25519.PrivateKey
}

func newStreamAuthClient(t *testing.T) *streamAuthClient {
	t.Helper()
	wgKey, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	authPub, authKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return &streamAuthClient{wgKey: wgKey, authPub: authPub, authKey: authKey}
}

func (c *streamAuthClient) id() string {
	return c.wgKey.PublicKey().String()
}

// credentials returns a token expiring at expiry and a fresh proof, keyed as the metadata.
func (c *streamAuthClient) credentials(t *testing.T, expiry time.Time) map[string][]byte {
	t.Helper()
	token, err := peerauth.IssueEd25519Token(signalTestMgmtKey("management"), peerauth.Token{
		Expiry:  expiry,
		WGPub:   c.wgKey.PublicKey(),
		AuthPub: c.authPub,
	})
	require.NoError(t, err)
	proof, err := peerauth.SignProof(c.authKey, peerauth.ServiceSignal, token, "signal.example.com", time.Now())
	require.NoError(t, err)
	pairs := peerauth.MetadataPairs(token, proof)
	creds := make(map[string][]byte, len(pairs)/2)
	for i := 0; i < len(pairs); i += 2 {
		creds[pairs[i]] = []byte(pairs[i+1])
	}
	return creds
}

func (c *streamAuthClient) probe(creds map[string][]byte) *proto.EncryptedMessage {
	return &proto.EncryptedMessage{Key: c.id(), RemoteKey: c.id(), Body: []byte("probe"), PeerAuth: creds}
}

// connect opens a version 1 stream with headerCreds in the metadata, writing nothing.
func (c *streamAuthClient) connect(t *testing.T, conn *grpc.ClientConn, headerCreds map[string][]byte) proto.SignalExchange_ConnectStreamClient {
	t.Helper()
	md := metadata.Pairs(proto.HeaderId, c.id(), proto.HeaderStreamVersion, strconv.Itoa(proto.StreamVersion))
	for k, v := range headerCreds {
		md.Set(k, string(v))
	}
	ctx, cancel := context.WithCancel(metadata.NewOutgoingContext(context.Background(), md))
	t.Cleanup(cancel)
	stream, err := proto.NewSignalExchangeClient(conn).ConnectStream(ctx)
	require.NoError(t, err)
	return stream
}

// open opens a version 1 stream and writes its registration probe with probeCreds.
func (c *streamAuthClient) open(t *testing.T, conn *grpc.ClientConn, headerCreds, probeCreds map[string][]byte) proto.SignalExchange_ConnectStreamClient {
	t.Helper()
	stream := c.connect(t, conn, headerCreds)
	require.NoError(t, stream.Send(c.probe(probeCreds)))
	return stream
}

// serveAuthTestSignal serves a Signal that verifies peer auth tokens over loopback.
func serveAuthTestSignal(t *testing.T) (*Server, *grpc.ClientConn) {
	t.Helper()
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
	return srv, conn
}

func registeredAuthenticated(srv *Server, id string) bool {
	p, found := srv.registry.Get(id)
	return found && p.Authenticated
}

// recvErrors reads stream until it fails and reports the error.
func recvErrors(stream proto.SignalExchange_ConnectStreamClient) <-chan error {
	errs := make(chan error, 1)
	go func() {
		for {
			if _, err := stream.Recv(); err != nil {
				errs <- err
				return
			}
		}
	}()
	return errs
}
