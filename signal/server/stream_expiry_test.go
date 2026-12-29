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
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/shared/peerauth"
	"github.com/netbirdio/netbird/shared/signal/proto"
	"github.com/netbirdio/netbird/signal/metrics/metricstest"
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
	requireProbeEchoes(t, stream, 2, "a failed renewal must leave the stream open until its first expiry")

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
	t.Run("metadata credentials are ignored", func(t *testing.T) {
		srv, conn := serveAuthTestSignal(t)
		client := newStreamAuthClient(t)
		stream := client.open(t, conn, client.credentials(t, time.Now().Add(time.Hour)), nil)
		_, err := stream.Header()
		require.NoError(t, err)
		assert.False(t, registeredAuthenticated(srv, client.id()), "a versioned stream must authenticate from its probe only")
	})
	t.Run("metadata credentials do not satisfy required peer auth", func(t *testing.T) {
		srv := newPeerAuthTestSignal(t, PeerAuthConfig{Keys: signalAuthTestKeys(t), Required: true})
		conn := serveTestSignal(t, srv)
		client := newStreamAuthClient(t)
		stream := client.open(t, conn, client.credentials(t, time.Now().Add(time.Hour)), nil)
		_, err := stream.Recv()
		assert.Equal(t, codes.Unauthenticated, status.Code(err), "only the probe credentials count on a versioned stream")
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
	return srv, serveTestSignal(t, srv)
}

// serveTestSignal serves srv over loopback and returns a client connection to it.
func serveTestSignal(t *testing.T, srv *Server) *grpc.ClientConn {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	gs := grpc.NewServer()
	proto.RegisterSignalExchangeServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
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

// stalledStream is a client that wrote its registration probe and stopped reading: every
// Send blocks until the stream ends, as a write does once the flow control window is full.
type stalledStream struct {
	proto.SignalExchange_ConnectStreamServer
	ctx   context.Context
	probe chan *proto.EncryptedMessage
}

func newStalledStream(t *testing.T, id string, probe *proto.EncryptedMessage) *stalledStream {
	t.Helper()
	md := metadata.Pairs(proto.HeaderId, id, proto.HeaderStreamVersion, strconv.Itoa(proto.StreamVersion))
	ctx, cancel := context.WithCancel(metadata.NewIncomingContext(context.Background(), md))
	t.Cleanup(cancel)
	s := &stalledStream{ctx: ctx, probe: make(chan *proto.EncryptedMessage, 1)}
	s.probe <- probe
	return s
}

func (s *stalledStream) Context() context.Context { return s.ctx }

func (s *stalledStream) SendHeader(metadata.MD) error { return nil }

func (s *stalledStream) Recv() (*proto.EncryptedMessage, error) {
	select {
	case msg := <-s.probe:
		return msg, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

func (s *stalledStream) Send(*proto.EncryptedMessage) error {
	<-s.ctx.Done()
	return s.ctx.Err()
}

// TestConnectStreamEndsAtTokenExpiryWhenTheProbeEchoIsStuck registers a stream whose
// client never reads, so the echo of its registration probe cannot be written. The
// registration must still end when its token expires.
func TestConnectStreamEndsAtTokenExpiryWhenTheProbeEchoIsStuck(t *testing.T) {
	srv := newPeerAuthTestSignal(t, PeerAuthConfig{Keys: signalAuthTestKeys(t)})
	client := newStreamAuthClient(t)
	stream := newStalledStream(t, client.id(), client.probe(client.credentials(t, time.Now().Add(2*time.Second))))

	done := make(chan error, 1)
	go func() { done <- srv.ConnectStream(stream) }()

	select {
	case err := <-done:
		assert.Equal(t, codes.Unauthenticated, status.Code(err), "the stream must end as unauthenticated")
	case <-time.After(10 * time.Second):
		t.Fatal("a stuck probe echo must not keep the registration past its token")
	}
	_, found := srv.registry.Get(client.id())
	assert.False(t, found, "the expired registration must be removed")
}

// TestConnectStreamRefusesAStreamWithoutItsRegistrationProbe opens a version 1 stream and
// writes nothing: Signal must give up on it after the probe timeout, without registering it.
func TestConnectStreamRefusesAStreamWithoutItsRegistrationProbe(t *testing.T) {
	srv, conn := serveAuthTestSignal(t)
	client := newStreamAuthClient(t)
	stream := client.connect(t, conn, nil)

	select {
	case err := <-recvErrors(stream):
		assert.Equal(t, codes.DeadlineExceeded, status.Code(err), "a stream without its probe must time out")
	case <-time.After(registrationProbeTimeout + 5*time.Second):
		t.Fatal("a stream without its probe must not be held past the probe timeout")
	}
	_, found := srv.registry.Get(client.id())
	assert.False(t, found, "a stream without its probe must not be registered")
}

// TestRenewalProbeWithAnotherPeersTokenKeepsTheExpiry renews with credentials that verify
// but belong to another peer: the stream must still close at its first expiry.
func TestRenewalProbeWithAnotherPeersTokenKeepsTheExpiry(t *testing.T) {
	_, conn := serveAuthTestSignal(t)
	client := newStreamAuthClient(t)
	other := newStreamAuthClient(t)

	stream := client.open(t, conn, nil, client.credentials(t, time.Now().Add(5*time.Second)))
	_, err := stream.Header()
	require.NoError(t, err)
	require.NoError(t, stream.Send(client.probe(other.credentials(t, time.Now().Add(time.Hour)))))
	requireProbeEchoes(t, stream, 2, "a rejected renewal must leave the stream open until its first expiry")

	select {
	case err := <-recvErrors(stream):
		assert.Equal(t, codes.Unauthenticated, status.Code(err), "another peer's token must not renew the stream")
	case <-time.After(15 * time.Second):
		t.Fatal("the stream must end at its first token expiry")
	}
}

// TestRenewalProbeOnALegacyStreamIsIgnored sends credentials on a stream registered
// without any: it stays legacy, and the token does not give it an expiry.
func TestRenewalProbeOnALegacyStreamIsIgnored(t *testing.T) {
	_, conn := serveAuthTestSignal(t)
	client := newStreamAuthClient(t)
	tokenExpiry := time.Now().Add(2 * time.Second)

	stream := client.open(t, conn, nil, nil)
	_, err := stream.Header()
	require.NoError(t, err)
	_, err = stream.Recv()
	require.NoError(t, err, "the registration probe must be echoed")
	require.NoError(t, stream.Send(client.probe(client.credentials(t, tokenExpiry))))
	_, err = stream.Recv()
	require.NoError(t, err, "the renewal probe must be echoed")

	// Wait on the clock, not on a fixed sleep: the ignored token must be past its expiry.
	require.Eventually(t, func() bool { return time.Now().After(tokenExpiry.Add(500 * time.Millisecond)) }, 10*time.Second, 50*time.Millisecond)
	require.NoError(t, stream.Send(client.probe(nil)))
	_, err = stream.Recv()
	assert.NoError(t, err, "a legacy stream must not end with a token it was never authenticated with")
}

// TestConnectStreamRefusesPartialProbeCredentials puts valid credentials in the metadata
// and only a token in the probe: the probe replaces the metadata credentials as a whole,
// so the stream is refused rather than authenticated from a mix of both.
func TestConnectStreamRefusesPartialProbeCredentials(t *testing.T) {
	_, conn := serveAuthTestSignal(t)
	client := newStreamAuthClient(t)
	header := client.credentials(t, time.Now().Add(time.Hour))
	partial := map[string][]byte{peerauth.MetadataToken: header[peerauth.MetadataToken]}

	stream := client.open(t, conn, header, partial)
	_, err := stream.Recv()
	assert.Equal(t, codes.Unauthenticated, status.Code(err), "partial probe credentials must refuse the stream")
}

// requireProbeEchoes reads the echoes of the registration probe and the probes sent after
// it, so a test fails if the stream closes before they all come back.
func requireProbeEchoes(t *testing.T, stream proto.SignalExchange_ConnectStreamClient, n int, msg string) {
	t.Helper()
	for i := 0; i < n; i++ {
		echo, err := stream.Recv()
		require.NoError(t, err, msg)
		assert.Empty(t, echo.GetPeerAuth(), "an echo must not carry the credentials back")
	}
}

// TestHoldStreamPrefersARenewalOverAnExpiryReadyAtTheSameTime puts a renewal and a fired
// expiry in front of holdStream together. A select picks between them at random, so
// without a preference for the renewal some runs would close a renewed stream.
func TestHoldStreamPrefersARenewalOverAnExpiryReadyAtTheSameTime(t *testing.T) {
	p := &peer.Peer{Id: "peer"}
	for i := 0; i < 50; i++ {
		renewed := make(chan time.Time, 1)
		renewed <- time.Now().Add(time.Hour)
		expired := make(chan time.Time, 1)
		expired <- time.Now()
		streamCtx, endStream := context.WithCancel(context.Background())

		done := make(chan error, 1)
		go func() { done <- holdStream(p, streamCtx, context.Background(), renewed, expired, func() {}) }()

		// holdStream returns early only if it closed the stream for the expiry.
		var closedErr error
		require.Eventually(t, func() bool {
			select {
			case closedErr = <-done:
				return true
			default:
				return len(renewed) == 0
			}
		}, 5*time.Second, time.Millisecond)
		require.NoError(t, closedErr, "run %d: a renewed stream must not close for the old expiry", i)
		endStream()
		if closedErr == nil {
			require.NoError(t, <-done, "run %d: the stream must end when its context ends", i)
		}
	}
}

// TestStreamTokenEventsAreCounted pins the stream_token_events_total counter: a renewal
// that moves the expiry, a renewal that fails, and a stream closed at its expiry each
// count once. A watchdog probe without credentials, and valid credentials that do not
// move the expiry, count nothing.
func TestStreamTokenEventsAreCounted(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test")
	srv, err := NewServerWithPeerAuth(context.Background(), meter, PeerAuthConfig{Keys: signalAuthTestKeys(t)})
	require.NoError(t, err)
	t.Cleanup(srv.Stop)
	conn := serveTestSignal(t, srv)

	renewing := newStreamAuthClient(t)
	stream := renewing.open(t, conn, nil, renewing.credentials(t, time.Now().Add(time.Minute)))
	renewedExpiry := time.Now().Add(time.Hour)
	bad := renewing.credentials(t, renewedExpiry)
	bad[peerauth.MetadataSignature] = make([]byte, ed25519.SignatureSize)
	require.NoError(t, stream.Send(renewing.probe(renewing.credentials(t, renewedExpiry))))
	require.NoError(t, stream.Send(renewing.probe(renewing.credentials(t, renewedExpiry))))
	require.NoError(t, stream.Send(renewing.probe(bad)))
	require.NoError(t, stream.Send(renewing.probe(nil)))
	// Signal counts a renewal before it echoes the probe that carried it.
	requireProbeEchoes(t, stream, 5, "every probe must be echoed")

	expiring := newStreamAuthClient(t)
	expired := expiring.open(t, conn, nil, expiring.credentials(t, time.Now().Add(2*time.Second)))
	select {
	case err := <-recvErrors(expired):
		require.Equal(t, codes.Unauthenticated, status.Code(err), "the stream must end at its expiry")
	case <-time.After(15 * time.Second):
		t.Fatal("the stream must end when its token expires")
	}

	tokenEvents := func() map[string]int64 {
		return metricstest.SumByAttribute(t, metricstest.Collect(t, reader), "stream_token_events_total", "event")
	}
	// The expiry is counted as the handler returns, which can trail the client's error.
	deadline := time.Now().Add(5 * time.Second)
	for tokenEvents()["expired"] == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	assert.Equal(t, map[string]int64{"renewed": 1, "renewal_rejected": 1, "expired": 1}, tokenEvents(), "stream token events must be counted once each")
}
