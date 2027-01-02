package client

import (
	"context"
	"encoding/base64"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/shared/peerauth"
	sigProto "github.com/netbirdio/netbird/shared/signal/proto"
	"github.com/netbirdio/netbird/signal/server"
)

// recordingSignalServer is a real Signal that also records the metadata of every call, as a
// verifier in front of it would see it.
type recordingSignalServer struct {
	*server.Server
	mu        sync.Mutex
	streamMD  metadata.MD
	streams   int
	probeAuth map[string][]byte
	sendMD    []metadata.MD
	sendCount chan struct{}
	// gate, when set, holds every stream before Signal sees it.
	gate chan struct{}
}

func (s *recordingSignalServer) ConnectStream(stream sigProto.SignalExchange_ConnectStreamServer) error {
	md, _ := metadata.FromIncomingContext(stream.Context())
	s.mu.Lock()
	s.streamMD = md
	s.streams++
	gate := s.gate
	s.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
	}
	return s.Server.ConnectStream(&probeRecordingStream{SignalExchange_ConnectStreamServer: stream, server: s})
}

// probeRecordingStream records the credentials of the first message read from it, the
// registration probe.
type probeRecordingStream struct {
	sigProto.SignalExchange_ConnectStreamServer
	server *recordingSignalServer
	read   bool
}

func (s *probeRecordingStream) Recv() (*sigProto.EncryptedMessage, error) {
	msg, err := s.SignalExchange_ConnectStreamServer.Recv()
	if err == nil && !s.read {
		s.read = true
		s.server.mu.Lock()
		s.server.probeAuth = msg.GetPeerAuth()
		s.server.mu.Unlock()
	}
	return msg, err
}

func (s *recordingSignalServer) Send(ctx context.Context, msg *sigProto.EncryptedMessage) (*sigProto.EncryptedMessage, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	s.mu.Lock()
	s.sendMD = append(s.sendMD, md)
	s.mu.Unlock()
	s.sendCount <- struct{}{}
	return s.Server.Send(ctx, msg)
}

func TestAuthCredentials_NoTokenSendsNothing(t *testing.T) {
	priv, err := peerauth.GenerateKey()
	require.NoError(t, err)
	a := authCredentials{key: priv, hostname: "signal.netbird.io"}

	pairs, err := a.metadataPairs(time.Now())
	require.NoError(t, err)
	assert.Nil(t, pairs, "without the auth token the client must call Signal as today")
}

func TestAuthCredentials_ProofIsReusedWithinTheWindow(t *testing.T) {
	priv, err := peerauth.GenerateKey()
	require.NoError(t, err)
	a := authCredentials{key: priv, hostname: "signal.netbird.io"}
	a.update([]byte("token-1"))
	now := time.Now()

	first, err := a.metadataPairs(now)
	require.NoError(t, err)
	again, err := a.metadataPairs(now.Add(proofRefreshInterval - time.Second))
	require.NoError(t, err)
	assert.Equal(t, first, again, "a proof must be reused within the window so Signal can cache it")

	later, err := a.metadataPairs(now.Add(proofRefreshInterval))
	require.NoError(t, err)
	assert.NotEqual(t, first, later, "a proof must be renewed once the window is over")

	// NTP steps a fast clock back by an hour: the cached proof now looks signed in the future.
	steppedBack, err := a.metadataPairs(now.Add(proofRefreshInterval - time.Hour))
	require.NoError(t, err)
	assert.NotEqual(t, later, steppedBack, "a proof must be renewed when the clock steps back")

	a.update([]byte("token-1"))
	resent, err := a.metadataPairs(now.Add(proofRefreshInterval - time.Hour + time.Second))
	require.NoError(t, err)
	assert.Equal(t, steppedBack, resent, "the same token sent again must keep its proof")

	a.update([]byte("token-2"))
	renewed, err := a.metadataPairs(now)
	require.NoError(t, err)
	assert.NotEqual(t, first, renewed, "a new token must get its own proof")
}

func TestAuthCredentials_EmptyTokenStopsPresenting(t *testing.T) {
	priv, err := peerauth.GenerateKey()
	require.NoError(t, err)
	a := authCredentials{key: priv, hostname: "signal.netbird.io"}
	a.update([]byte("token"))

	// Management stops issuing the auth token: the client goes back to calling Signal as today.
	a.update(nil)
	pairs, err := a.metadataPairs(time.Now())
	require.NoError(t, err)
	assert.Nil(t, pairs, "no auth token must mean no credentials, never stale ones")
}

func TestAuthCredentials_TokenWithoutKeyFails(t *testing.T) {
	var a authCredentials
	a.update([]byte("token"))
	_, err := a.metadataPairs(time.Now())
	assert.Error(t, err, "an auth token cannot be presented without the key that signs its proof")
}

func TestSignalHostname(t *testing.T) {
	for addr, want := range map[string]string{
		"signal.netbird.io:443":         "signal.netbird.io",
		"https://signal.netbird.io:443": "signal.netbird.io",
		"signal.netbird.io":             "signal.netbird.io",
		"[2001:db8::1]:10000":           "2001:db8::1",
	} {
		assert.Equal(t, want, signalHostname(addr), "hostname of %q", addr)
	}
}

// The registration probe and every Send must carry credentials a Signal verifier accepts,
// for the hostname the client dialed. The stream metadata must not: Signal reads them
// from the probe, and gRPC metadata cannot renew them on an open stream.
func TestClient_PresentsAuthTokenOnStreamAndSend(t *testing.T) {
	realServer, err := server.NewServer(context.Background(), otel.Meter(""))
	require.NoError(t, err)
	t.Cleanup(realServer.Stop)
	recorder := &recordingSignalServer{Server: realServer, sendCount: make(chan struct{}, 8)}
	addr := serveTestSignalExchange(t, recorder)

	priv, err := peerauth.GenerateKey()
	require.NoError(t, err)
	pub := priv.Public()
	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	client, err := NewClient(ctx, addr, key, false, WithAuthKey(priv))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	token := []byte("opaque auth token")
	client.UpdateAuthToken(token)

	receiveDone := make(chan struct{})
	go func() {
		defer close(receiveDone)
		_ = client.Receive(ctx, func(*sigProto.Message) error { return nil })
	}()
	t.Cleanup(func() {
		cancel()
		<-receiveDone
	})

	waitCtx, waitCancel := context.WithTimeout(ctx, 5*time.Second)
	defer waitCancel()
	client.WaitStreamConnected(waitCtx)
	require.True(t, client.StreamConnected(), "client must register its stream")

	self := key.PublicKey().String()
	// The unary path, which a Signal that does not confirm the stream version gets.
	require.NoError(t, client.sendUnary(ctx, &sigProto.Message{Key: self, RemoteKey: self, Body: &sigProto.Body{Type: sigProto.Body_HEARTBEAT}}))
	select {
	case <-recorder.sendCount:
	case <-time.After(5 * time.Second):
		t.Fatal("Send never reached Signal")
	}

	recorder.mu.Lock()
	streamMD, probeAuth, sendMD := recorder.streamMD, recorder.probeAuth, recorder.sendMD[0]
	recorder.mu.Unlock()

	_, _, err = peerauth.FromMetadata(streamMD)
	assert.ErrorIs(t, err, peerauth.ErrMissingCredentials, "the stream metadata must not carry the credentials")
	probeMD := metadata.MD{}
	for k, v := range probeAuth {
		probeMD.Set(k, string(v))
	}
	for name, md := range map[string]metadata.MD{"registration probe": probeMD, "send": sendMD} {
		gotToken, proof, err := peerauth.FromMetadata(md)
		require.NoError(t, err, "%s must carry the credentials", name)
		assert.Equal(t, token, gotToken, "%s must carry the auth token unchanged", name)
		assert.NoError(t, peerauth.VerifyProof(pub, peerauth.ServiceSignal, gotToken, proof, []string{"127.0.0.1"}, time.Now(), peerauth.DefaultSkew),
			"%s proof must verify for the dialed hostname", name)
	}
}

// A real Signal verifier must accept the credentials the client presents on the stream and on
// every Send, even when it refuses legacy peers.
func TestClient_AuthenticatesToSignalVerifier(t *testing.T) {
	mgmtKey, err := peerauth.GenerateKey()
	require.NoError(t, err)
	keys, err := peerauth.NewTokenKeys([]*peerauth.PublicKey{mgmtKey.Public()})
	require.NoError(t, err)
	signal, err := server.NewServerWithPeerAuth(context.Background(), otel.Meter(""), server.PeerAuthConfig{
		Keys:      keys,
		Hostnames: []string{"127.0.0.1"},
		Required:  true,
	})
	require.NoError(t, err)
	t.Cleanup(signal.Stop)
	addr := serveTestSignalExchange(t, signal)

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	authKey, err := peerauth.GenerateKey()
	require.NoError(t, err)
	token, err := peerauth.IssueToken(mgmtKey, peerauth.Token{
		Expiry:  time.Now().Add(time.Hour),
		WGPub:   key.PublicKey(),
		AuthPub: authKey.Public(),
	})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	client, err := NewClient(ctx, addr, key, false, WithAuthKey(authKey))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	client.UpdateAuthToken(token)

	received := make(chan struct{}, 1)
	receiveDone := make(chan struct{})
	go func() {
		defer close(receiveDone)
		_ = client.Receive(ctx, func(*sigProto.Message) error {
			select {
			case received <- struct{}{}:
			default:
			}
			return nil
		})
	}()
	t.Cleanup(func() {
		cancel()
		<-receiveDone
	})

	waitCtx, waitCancel := context.WithTimeout(ctx, 5*time.Second)
	defer waitCancel()
	client.WaitStreamConnected(waitCtx)
	require.True(t, client.StreamConnected(), "the authenticated stream must register")

	self := key.PublicKey().String()
	require.NoError(t, client.Send(&sigProto.Message{Key: self, RemoteKey: self, Body: &sigProto.Body{Type: sigProto.Body_OFFER}}),
		"the authenticated send must be accepted")
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("the message never came back through the authenticated stream")
	}
}

// Bound credentials put about 9 KB of headers on every Signal call. They must pass a gRPC server
// with default limits, which grpc-go plans to lower to 8 KB.
func TestClient_CredentialsFitDefaultHeaderLimit(t *testing.T) {
	mgmtKey, err := peerauth.GenerateKey()
	require.NoError(t, err)
	keys, err := peerauth.NewTokenKeys([]*peerauth.PublicKey{mgmtKey.Public()})
	require.NoError(t, err)
	signal, err := server.NewServerWithPeerAuth(context.Background(), otel.Meter(""), server.PeerAuthConfig{
		Keys:      keys,
		Hostnames: []string{"127.0.0.1"},
		Required:  true,
	})
	require.NoError(t, err)
	t.Cleanup(signal.Stop)
	addr := serveTestSignalExchange(t, signal)

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	authKey, err := peerauth.GenerateKey()
	require.NoError(t, err)
	token, err := peerauth.IssueToken(mgmtKey, peerauth.Token{
		Expiry:  time.Now().Add(time.Hour),
		WGPub:   key.PublicKey(),
		AuthPub: authKey.Public(),
	})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	client, err := NewClient(ctx, addr, key, false, WithAuthKey(authKey))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	client.UpdateAuthToken(token)
	pairs, err := client.auth.metadataPairs(time.Now())
	require.NoError(t, err)
	size := headerListSize(pairs)

	receiveDone := make(chan struct{})
	go func() {
		defer close(receiveDone)
		_ = client.Receive(ctx, func(*sigProto.Message) error { return nil })
	}()
	t.Cleanup(func() {
		cancel()
		<-receiveDone
	})

	waitCtx, waitCancel := context.WithTimeout(ctx, 5*time.Second)
	defer waitCancel()
	client.WaitStreamConnected(waitCtx)
	assert.True(t, client.StreamConnected(), "Signal must register a stream with %d bytes of credential headers", size)

	self := key.PublicKey().String()
	err = client.Send(&sigProto.Message{Key: self, RemoteKey: self, Body: &sigProto.Body{Type: sigProto.Body_OFFER}})
	assert.NoError(t, err, "Signal must accept a Send with %d bytes of credential headers", size)
}

// headerListSize is the HTTP/2 header list size (RFC 9113 section 6.5.2) of gRPC metadata, with
// binary values base64 encoded as gRPC sends them.
func headerListSize(pairs []string) int {
	size := 0
	for i := 0; i+1 < len(pairs); i += 2 {
		value := len(pairs[i+1])
		if strings.HasSuffix(pairs[i], "-bin") {
			value = base64.RawStdEncoding.EncodedLen(value)
		}
		size += len(pairs[i]) + value + 32
	}
	return size
}

// Signal refuses legacy calls from a peer whose stream registered authenticated, so when Management
// stops issuing the token (a rolling change of its signing key) the client must re-register its
// stream as legacy, or every Send is refused until the stream happens to reconnect.
func TestClient_WithdrawnTokenReRegistersStream(t *testing.T) {
	mgmtKey, err := peerauth.GenerateKey()
	require.NoError(t, err)
	keys, err := peerauth.NewTokenKeys([]*peerauth.PublicKey{mgmtKey.Public()})
	require.NoError(t, err)
	signal, err := server.NewServerWithPeerAuth(context.Background(), otel.Meter(""), server.PeerAuthConfig{
		Keys:      keys,
		Hostnames: []string{"127.0.0.1"},
	})
	require.NoError(t, err)
	t.Cleanup(signal.Stop)
	addr := serveTestSignalExchange(t, signal)

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	authKey, err := peerauth.GenerateKey()
	require.NoError(t, err)
	token, err := peerauth.IssueToken(mgmtKey, peerauth.Token{
		Expiry:  time.Now().Add(time.Hour),
		WGPub:   key.PublicKey(),
		AuthPub: authKey.Public(),
	})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	client, err := NewClient(ctx, addr, key, false, WithAuthKey(authKey))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	client.UpdateAuthToken(token)

	receiveDone := make(chan struct{})
	go func() {
		defer close(receiveDone)
		_ = client.Receive(ctx, func(*sigProto.Message) error { return nil })
	}()
	t.Cleanup(func() {
		cancel()
		<-receiveDone
	})

	waitCtx, waitCancel := context.WithTimeout(ctx, 5*time.Second)
	defer waitCancel()
	client.WaitStreamConnected(waitCtx)
	require.True(t, client.StreamConnected(), "the authenticated stream must register")

	client.UpdateAuthToken(nil)

	self := key.PublicKey().String()
	msg := &sigProto.Message{Key: self, RemoteKey: self, Body: &sigProto.Body{Type: sigProto.Body_HEARTBEAT}}
	require.Eventually(t, func() bool { return client.Send(msg) == nil }, 10*time.Second, 100*time.Millisecond,
		"legacy sends must be accepted once the stream re-registered without the token")
}

// Signal records at registration whether a peer authenticated, so when Management starts issuing
// the token (a signing key set at runtime) the stream must re-register, or the peer ID stays open
// to a legacy caller claiming it.
func TestClient_IssuedTokenReRegistersStream(t *testing.T) {
	mgmtKey, err := peerauth.GenerateKey()
	require.NoError(t, err)
	keys, err := peerauth.NewTokenKeys([]*peerauth.PublicKey{mgmtKey.Public()})
	require.NoError(t, err)
	signal, err := server.NewServerWithPeerAuth(context.Background(), otel.Meter(""), server.PeerAuthConfig{
		Keys:      keys,
		Hostnames: []string{"127.0.0.1"},
	})
	require.NoError(t, err)
	t.Cleanup(signal.Stop)
	addr := serveTestSignalExchange(t, signal)

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	authKey, err := peerauth.GenerateKey()
	require.NoError(t, err)
	token, err := peerauth.IssueToken(mgmtKey, peerauth.Token{
		Expiry:  time.Now().Add(time.Hour),
		WGPub:   key.PublicKey(),
		AuthPub: authKey.Public(),
	})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	client, err := NewClient(ctx, addr, key, false, WithAuthKey(authKey))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	receiveDone := make(chan struct{})
	go func() {
		defer close(receiveDone)
		_ = client.Receive(ctx, func(*sigProto.Message) error { return nil })
	}()
	t.Cleanup(func() {
		cancel()
		<-receiveDone
	})

	waitCtx, waitCancel := context.WithTimeout(ctx, 5*time.Second)
	defer waitCancel()
	client.WaitStreamConnected(waitCtx)
	require.True(t, client.StreamConnected(), "the legacy stream must register")

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	legacy := sigProto.NewSignalExchangeClient(conn)
	self := key.PublicKey().String()
	_, err = legacy.Send(ctx, &sigProto.EncryptedMessage{Key: self, RemoteKey: self})
	require.NoError(t, err, "a legacy caller is accepted while the peer is registered as legacy")

	client.UpdateAuthToken(token)

	require.Eventually(t, func() bool {
		_, err := legacy.Send(ctx, &sigProto.EncryptedMessage{Key: self, RemoteKey: self})
		return status.Code(err) == codes.PermissionDenied
	}, 10*time.Second, 100*time.Millisecond, "the stream must re-register authenticated once the token is issued")
}

// A rotated token must renew the open stream: Signal closes a message stream when the
// token it registered with expires, so without the renewal the stream would reconnect.
func TestClient_RotatedTokenRenewsTheOpenStream(t *testing.T) {
	mgmtKey, err := peerauth.GenerateKey()
	require.NoError(t, err)
	keys, err := peerauth.NewTokenKeys([]*peerauth.PublicKey{mgmtKey.Public()})
	require.NoError(t, err)
	signal, err := server.NewServerWithPeerAuth(context.Background(), otel.Meter(""), server.PeerAuthConfig{
		Keys:      keys,
		Hostnames: []string{"127.0.0.1"},
		Required:  true,
	})
	require.NoError(t, err)
	t.Cleanup(signal.Stop)
	recorder := &recordingSignalServer{Server: signal, sendCount: make(chan struct{}, 8)}
	addr := serveTestSignalExchange(t, recorder)

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	authKey, err := peerauth.GenerateKey()
	require.NoError(t, err)
	issue := func(expiry time.Time) []byte {
		token, err := peerauth.IssueToken(mgmtKey, peerauth.Token{Expiry: expiry, WGPub: key.PublicKey(), AuthPub: authKey.Public()})
		require.NoError(t, err)
		return token
	}
	firstExpiry := time.Now().Add(2 * time.Second)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	client, err := NewClient(ctx, addr, key, false, WithAuthKey(authKey))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	client.UpdateAuthToken(issue(firstExpiry))

	receiveDone := make(chan struct{})
	go func() {
		defer close(receiveDone)
		_ = client.Receive(ctx, func(*sigProto.Message) error { return nil })
	}()
	t.Cleanup(func() {
		cancel()
		<-receiveDone
	})

	waitCtx, waitCancel := context.WithTimeout(ctx, 5*time.Second)
	defer waitCancel()
	client.WaitStreamConnected(waitCtx)
	require.True(t, client.StreamConnected(), "the authenticated stream must register")
	require.Eventually(t, func() bool { return client.currentMessageStream() != nil }, 5*time.Second, 10*time.Millisecond,
		"Signal must confirm the stream version")
	client.UpdateAuthToken(issue(time.Now().Add(time.Hour)))

	// Wait on the clock, not on a fixed sleep: past the first token's expiry plus the
	// first retry backoff, so a stream Signal closed at that expiry has reconnected.
	require.Eventually(t, func() bool { return time.Now().After(firstExpiry.Add(3 * time.Second)) }, 10*time.Second, 50*time.Millisecond)
	recorder.mu.Lock()
	streams := recorder.streams
	recorder.mu.Unlock()
	assert.Equal(t, 1, streams, "the stream must not reconnect")
	assert.True(t, client.StreamConnected(), "the renewed stream must outlive its first token")
}

// A token rotated while the stream is still registering must renew that stream once it
// is up: the stream registered with the old token, and Signal would close it at that
// token's expiry.
func TestClient_TokenRotatedDuringRegistrationRenewsTheStream(t *testing.T) {
	mgmtKey, err := peerauth.GenerateKey()
	require.NoError(t, err)
	keys, err := peerauth.NewTokenKeys([]*peerauth.PublicKey{mgmtKey.Public()})
	require.NoError(t, err)
	signal, err := server.NewServerWithPeerAuth(context.Background(), otel.Meter(""), server.PeerAuthConfig{
		Keys:      keys,
		Hostnames: []string{"127.0.0.1"},
		Required:  true,
	})
	require.NoError(t, err)
	t.Cleanup(signal.Stop)
	gate := make(chan struct{})
	recorder := &recordingSignalServer{Server: signal, sendCount: make(chan struct{}, 8), gate: gate}
	addr := serveTestSignalExchange(t, recorder)

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	authKey, err := peerauth.GenerateKey()
	require.NoError(t, err)
	issue := func(expiry time.Time) []byte {
		token, err := peerauth.IssueToken(mgmtKey, peerauth.Token{Expiry: expiry, WGPub: key.PublicKey(), AuthPub: authKey.Public()})
		require.NoError(t, err)
		return token
	}
	firstExpiry := time.Now().Add(3 * time.Second)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	client, err := NewClient(ctx, addr, key, false, WithAuthKey(authKey))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	client.UpdateAuthToken(issue(firstExpiry))

	receiveDone := make(chan struct{})
	go func() {
		defer close(receiveDone)
		_ = client.Receive(ctx, func(*sigProto.Message) error { return nil })
	}()
	t.Cleanup(func() {
		cancel()
		<-receiveDone
	})

	// The stream is open and its credentials are taken, but Signal has not registered it.
	require.Eventually(t, func() bool {
		recorder.mu.Lock()
		defer recorder.mu.Unlock()
		return recorder.streams == 1
	}, 5*time.Second, 10*time.Millisecond, "the client must open the stream")
	client.UpdateAuthToken(issue(time.Now().Add(time.Hour)))
	close(gate)

	require.Eventually(t, func() bool { return client.currentMessageStream() != nil }, 5*time.Second, 10*time.Millisecond,
		"Signal must confirm the stream version")
	// Wait on the clock, not on a fixed sleep: past the first token's expiry plus the
	// first retry backoff, so a stream Signal closed at that expiry has reconnected.
	require.Eventually(t, func() bool { return time.Now().After(firstExpiry.Add(3 * time.Second)) }, 10*time.Second, 50*time.Millisecond)
	recorder.mu.Lock()
	streams := recorder.streams
	recorder.mu.Unlock()
	assert.Equal(t, 1, streams, "the stream must not reconnect at the first token's expiry")
	assert.True(t, client.StreamConnected(), "the stream must outlive the token it registered with")
}
