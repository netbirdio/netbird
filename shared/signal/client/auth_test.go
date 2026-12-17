package client

import (
	"context"
	"encoding/base64"
	"errors"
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
	sendMD    []metadata.MD
	sendCount chan struct{}
	// refuseDigests refuses that many calls presenting a digest, as a Signal that does not hold it.
	refuseDigests int
}

func (s *recordingSignalServer) ConnectStream(stream sigProto.SignalExchange_ConnectStreamServer) error {
	md, _ := metadata.FromIncomingContext(stream.Context())
	s.mu.Lock()
	s.streamMD = md
	s.mu.Unlock()
	return s.Server.ConnectStream(stream)
}

func (s *recordingSignalServer) Send(ctx context.Context, msg *sigProto.EncryptedMessage) (*sigProto.EncryptedMessage, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	_, digestErr := peerauth.DigestFromMetadata(md)
	s.mu.Lock()
	s.sendMD = append(s.sendMD, md)
	refuse := digestErr == nil && s.refuseDigests > 0
	if refuse {
		s.refuseDigests--
	}
	s.mu.Unlock()
	s.sendCount <- struct{}{}
	if refuse {
		return nil, status.Error(codes.Unauthenticated, "credentials digest not verified")
	}
	return s.Server.Send(ctx, msg)
}

func TestAuthCredentials_NoTokenSendsNothing(t *testing.T) {
	priv, err := peerauth.GenerateKey()
	require.NoError(t, err)
	a := authCredentials{key: priv, hostname: "signal.netbird.io"}

	for _, digestOK := range []bool{false, true} {
		creds, err := a.credentials(time.Now(), digestOK)
		require.NoError(t, err)
		assert.Nil(t, creds.pairs, "without the auth token the client must call Signal as today")
	}
}

func TestAuthCredentials_ProofIsReusedWithinTheWindow(t *testing.T) {
	priv, err := peerauth.GenerateKey()
	require.NoError(t, err)
	a := authCredentials{key: priv, hostname: "signal.netbird.io"}
	a.update([]byte("token-1"))
	now := time.Now()

	first, err := a.credentials(now, false)
	require.NoError(t, err)
	again, err := a.credentials(now.Add(proofRefreshInterval-time.Second), false)
	require.NoError(t, err)
	assert.Equal(t, first, again, "a proof must be reused within the window so Signal can cache it")

	later, err := a.credentials(now.Add(proofRefreshInterval), false)
	require.NoError(t, err)
	assert.NotEqual(t, first, later, "a proof must be renewed once the window is over")

	// NTP steps a fast clock back by an hour: the cached proof now looks signed in the future.
	steppedBack, err := a.credentials(now.Add(proofRefreshInterval-time.Hour), false)
	require.NoError(t, err)
	assert.NotEqual(t, later, steppedBack, "a proof must be renewed when the clock steps back")

	a.update([]byte("token-1"))
	resent, err := a.credentials(now.Add(proofRefreshInterval-time.Hour+time.Second), false)
	require.NoError(t, err)
	assert.Equal(t, steppedBack, resent, "the same token sent again must keep its proof")

	a.update([]byte("token-2"))
	renewed, err := a.credentials(now, false)
	require.NoError(t, err)
	assert.NotEqual(t, first, renewed, "a new token must get its own proof")
}

func TestAuthCredentials_DigestOnceAccepted(t *testing.T) {
	priv, err := peerauth.GenerateKey()
	require.NoError(t, err)
	a := authCredentials{key: priv, hostname: "signal.netbird.io"}
	a.update([]byte("token-1"))
	now := time.Now()
	call := func(digestOK bool) callCredentials {
		t.Helper()
		c, err := a.credentials(now, digestOK)
		require.NoError(t, err)
		return c
	}

	full := call(true)
	require.True(t, full.full, "credentials Signal has not accepted must be presented in full")
	token, proof, err := peerauth.FromMetadata(metadata.Pairs(full.pairs...))
	require.NoError(t, err)

	a.answered(full, status.Error(codes.Unavailable, "down"))
	assert.True(t, call(true).full, "credentials Signal never answered must stay in full")

	a.answered(full, nil)
	digest := call(true)
	assert.False(t, digest.full, "accepted credentials must be presented as their digest")
	assert.Equal(t, peerauth.DigestMetadataPairs(peerauth.CredentialsDigest(token, proof)), digest.pairs,
		"the digest must be the one Signal computes from the accepted credentials")
	assert.True(t, call(false).full, "a stream must always present the credentials in full")

	a.answered(digest, status.Error(codes.Unavailable, "down"))
	assert.False(t, call(true).full, "a digest that failed for another reason must be kept")
	a.answered(digest, status.Error(codes.Unauthenticated, "unknown digest"))
	assert.True(t, call(true).full, "a refused digest must be followed by the credentials in full")

	a.answered(full, nil)
	now = now.Add(proofRefreshInterval)
	assert.True(t, call(true).full, "a new proof must be presented in full")

	stale := call(true)
	a.update([]byte("token-2"))
	a.answered(stale, nil)
	assert.True(t, call(true).full, "an answer about a replaced token must not mark the new one accepted")
}

func TestAuthCredentials_EmptyTokenStopsPresenting(t *testing.T) {
	priv, err := peerauth.GenerateKey()
	require.NoError(t, err)
	a := authCredentials{key: priv, hostname: "signal.netbird.io"}
	a.update([]byte("token"))

	// Management stops issuing the auth token: the client goes back to calling Signal as today.
	a.update(nil)
	creds, err := a.credentials(time.Now(), true)
	require.NoError(t, err)
	assert.Nil(t, creds.pairs, "no auth token must mean no credentials, never stale ones")
}

func TestAuthCredentials_TokenWithoutKeyFails(t *testing.T) {
	var a authCredentials
	a.update([]byte("token"))
	_, err := a.credentials(time.Now(), false)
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

// The stream presents the credentials, and once Signal accepted them Send presents their digest.
// Send names the peer as the stream does, so a load balancer can keep the peer on one instance.
func TestClient_PresentsCredentialsOnStreamAndDigestOnSend(t *testing.T) {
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
	require.NoError(t, client.Send(&sigProto.Message{Key: self, RemoteKey: self, Body: &sigProto.Body{Type: sigProto.Body_HEARTBEAT}}))
	select {
	case <-recorder.sendCount:
	case <-time.After(5 * time.Second):
		t.Fatal("Send never reached Signal")
	}

	recorder.mu.Lock()
	streamMD, sendMD := recorder.streamMD, recorder.sendMD[0]
	recorder.mu.Unlock()

	gotToken, proof, err := peerauth.FromMetadata(streamMD)
	require.NoError(t, err, "the stream must carry the credentials")
	assert.Equal(t, token, gotToken, "the stream must carry the auth token unchanged")
	assert.NoError(t, peerauth.VerifyProof(pub, peerauth.ServiceSignal, gotToken, proof, []string{"127.0.0.1"}, time.Now(), peerauth.DefaultSkew),
		"the stream proof must verify for the dialed hostname")

	_, _, err = peerauth.FromMetadata(sendMD)
	assert.ErrorIs(t, err, peerauth.ErrMissingCredentials, "Send must not repeat the credentials Signal accepted")
	digest, err := peerauth.DigestFromMetadata(sendMD)
	require.NoError(t, err, "Send must carry the digest of the accepted credentials")
	assert.Equal(t, peerauth.CredentialsDigest(gotToken, proof), digest, "the Send digest must be the stream credentials'")

	assert.Equal(t, streamMD.Get(sigProto.HeaderId), sendMD.Get(sigProto.HeaderId), "Send must carry the peer ID header of the stream")
	assert.Equal(t, []string{self}, sendMD.Get(sigProto.HeaderId), "the peer ID header must be the peer's public key")
}

// A real Signal verifier that refuses legacy peers must accept the credentials the client presents
// on the stream and their digest on Send. A Send reaching a Signal that does not hold the digest,
// as another instance behind a balancer, is repeated with the credentials.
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
	recorder := &recordingSignalServer{Server: signal, sendCount: make(chan struct{}, 8), refuseDigests: 1}
	addr := serveTestSignalExchange(t, recorder)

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
	for i := 0; i < 2; i++ {
		require.NoError(t, client.Send(&sigProto.Message{Key: self, RemoteKey: self, Body: &sigProto.Body{Type: sigProto.Body_OFFER}}),
			"the authenticated send must be accepted")
		select {
		case <-received:
		case <-time.After(5 * time.Second):
			t.Fatal("the message never came back through the authenticated stream")
		}
	}

	recorder.mu.Lock()
	sendMD := recorder.sendMD
	recorder.mu.Unlock()
	presented := make([]string, 0, len(sendMD))
	for _, md := range sendMD {
		_, _, credsErr := peerauth.FromMetadata(md)
		_, digestErr := peerauth.DigestFromMetadata(md)
		switch {
		case credsErr == nil && digestErr != nil:
			presented = append(presented, "credentials")
		case digestErr == nil && errors.Is(credsErr, peerauth.ErrMissingCredentials):
			presented = append(presented, "digest")
		default:
			presented = append(presented, "other")
		}
	}
	assert.Equal(t, []string{"digest", "credentials", "digest"}, presented,
		"a refused digest must be repeated with the credentials, and Signal must accept the digest after")
}

// Bound credentials put about 9 KB of headers on the stream and on a Send whose digest Signal does
// not hold. They must pass a gRPC server with default limits, which grpc-go plans to lower to 8 KB.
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
	// The refused digest makes the Send fall back to the credentials.
	recorder := &recordingSignalServer{Server: signal, sendCount: make(chan struct{}, 8), refuseDigests: 1}
	addr := serveTestSignalExchange(t, recorder)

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
	creds, err := client.auth.credentials(time.Now(), false)
	require.NoError(t, err)
	size := headerListSize(creds.pairs)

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
	require.NoError(t, err, "Signal must accept a Send with %d bytes of credential headers", size)

	recorder.mu.Lock()
	sendMD := recorder.sendMD
	recorder.mu.Unlock()
	require.NotEmpty(t, sendMD, "Signal must have received the Send")
	_, _, err = peerauth.FromMetadata(sendMD[len(sendMD)-1])
	assert.NoError(t, err, "the accepted Send must carry the credentials")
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
