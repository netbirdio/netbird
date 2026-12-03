package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/iface"
	"github.com/netbirdio/netbird/relay/server"
	"github.com/netbirdio/netbird/shared/relay"
	"github.com/netbirdio/netbird/shared/relay/auth/hmac"
	"github.com/netbirdio/netbird/shared/relay/messages"
)

type stubMode int

const (
	// stubPreV2 closes the connection on any version above v1, like a Relay older than 0.82.
	stubPreV2 stubMode = iota
	// stubRefuseAll closes on every version, like a Relay that refuses the token itself.
	stubRefuseAll
	// stubSelectV1 answers any version with v1, like a 0.82 or 0.83 Relay that reads the
	// envelope but supports only v1.
	stubSelectV1
)

// stubRelay answers the auth message the way its mode describes and records the version each
// handshake advertised.
type stubRelay struct {
	url  string
	mode stubMode

	mu       sync.Mutex
	versions []messages.ProtocolVersion
}

func newStubRelay(t *testing.T, mode stubMode) *stubRelay {
	t.Helper()
	stub := &stubRelay{mode: mode}
	mux := http.NewServeMux()
	mux.HandleFunc(relay.WebSocketURLPath, stub.serve)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	stub.url = "rel://" + strings.TrimPrefix(srv.URL, "http://")
	return stub
}

func (s *stubRelay) serve(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = conn.CloseNow() }()

	ctx := r.Context()
	_, msg, err := conn.Read(ctx)
	if err != nil || len(msg) == 0 {
		return
	}
	version := messages.ProtocolVersion(msg[0])
	s.mu.Lock()
	s.versions = append(s.versions, version)
	s.mu.Unlock()
	switch {
	case s.mode == stubRefuseAll:
		return
	case s.mode == stubPreV2 && version != messages.ProtocolV1:
		return
	}

	resp, err := messages.MarshalAuthResponse(s.url)
	if err != nil {
		return
	}
	if err := conn.Write(ctx, websocket.MessageBinary, resp); err != nil {
		return
	}
	for {
		if _, _, err := conn.Read(ctx); err != nil {
			return
		}
	}
}

// takeVersions returns the versions advertised since the last call.
func (s *stubRelay) takeVersions() []messages.ProtocolVersion {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.versions
	s.versions = nil
	return v
}

func legacyTokenStore(t *testing.T) *hmac.TokenStore {
	t.Helper()
	store := &hmac.TokenStore{}
	require.NoError(t, store.UpdateToken(&hmac.Token{Payload: "payload", Signature: "c2ln"}))
	return store
}

// connect uses the test context: the session lives on the context it was connected with, and
// the dial and handshake timeouts bound the call.
func connect(t *testing.T, c *Client) error {
	t.Helper()
	return c.Connect(t.Context())
}

func TestClient_FallsBackToV1AgainstPreV2Relay(t *testing.T) {
	t.Setenv(EnvRelayTransport, string(TransportModeWS))
	stub := newStubRelay(t, stubPreV2)
	c := NewClient(stub.url, legacyTokenStore(t), "alice", iface.DefaultMTU)

	require.NoError(t, connect(t, c), "the client must reach a pre-v2 relay through the v1 fallback")
	assert.Equal(t, []messages.ProtocolVersion{messages.ProtocolV2, messages.ProtocolV1}, stub.takeVersions(),
		"the client must try v2 first, then retry once with v1")
	assert.Equal(t, messages.ProtocolV1, c.CurrentSession().encoder.Version(), "the session must run on v1")

	require.NoError(t, c.Close())
	require.NoError(t, connect(t, c), "the reconnect must succeed")
	t.Cleanup(func() { _ = c.Close() })
	assert.Equal(t, []messages.ProtocolVersion{messages.ProtocolV1}, stub.takeVersions(),
		"the client must remember that this relay accepts only v1")
}

func TestClient_V1MemoryExpires(t *testing.T) {
	t.Setenv(EnvRelayTransport, string(TransportModeWS))
	stub := newStubRelay(t, stubPreV2)
	c := NewClient(stub.url, legacyTokenStore(t), "alice", iface.DefaultMTU)

	require.NoError(t, connect(t, c), "the client must reach a pre-v2 relay through the v1 fallback")
	require.Equal(t, []messages.ProtocolVersion{messages.ProtocolV2, messages.ProtocolV1}, stub.takeVersions())
	require.NoError(t, c.Close())

	// Age the memory past its TTL, as if the relay had been on v1 for longer than legacyRelayTTL.
	c.connectMu.Lock()
	c.legacyRelayUntil = time.Now().Add(-time.Second)
	c.connectMu.Unlock()

	require.NoError(t, connect(t, c), "the reconnect must succeed")
	t.Cleanup(func() { _ = c.Close() })
	assert.Equal(t, []messages.ProtocolVersion{messages.ProtocolV2, messages.ProtocolV1}, stub.takeVersions(),
		"an expired v1 memory must make the client try v2 again")
}

func TestClient_DoesNotRememberV1WhenRelayRefusesToken(t *testing.T) {
	t.Setenv(EnvRelayTransport, string(TransportModeWS))
	stub := newStubRelay(t, stubRefuseAll)
	c := NewClient(stub.url, legacyTokenStore(t), "alice", iface.DefaultMTU)

	assert.Error(t, connect(t, c), "a relay refusing the token must fail the connect")
	assert.Equal(t, []messages.ProtocolVersion{messages.ProtocolV2, messages.ProtocolV1}, stub.takeVersions(),
		"the client must try v2, then v1")

	assert.Error(t, connect(t, c), "a relay refusing the token must fail the reconnect")
	assert.Equal(t, []messages.ProtocolVersion{messages.ProtocolV2, messages.ProtocolV1}, stub.takeVersions(),
		"a failed v1 retry must not make the client skip v2 next time")
}

func TestClient_BoundTokenIsNotRetriedWithV1(t *testing.T) {
	t.Setenv(EnvRelayTransport, string(TransportModeWS))
	stub := newStubRelay(t, stubPreV2)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	store := &hmac.TokenStore{}
	require.NoError(t, store.UpdateAuthToken([]byte("opaque auth token")))
	c := NewClient(stub.url, store, "alice", iface.DefaultMTU)
	c.authKey = priv

	assert.Error(t, connect(t, c), "a pre-v2 relay cannot accept a bound token")
	assert.Equal(t, []messages.ProtocolVersion{messages.ProtocolV2}, stub.takeVersions(),
		"a bound token must not be retried with v1")
}

func TestClient_V2EnvelopeAnsweredWithV1IsNotRetried(t *testing.T) {
	t.Setenv(EnvRelayTransport, string(TransportModeWS))
	stub := newStubRelay(t, stubSelectV1)
	c := NewClient(stub.url, legacyTokenStore(t), "alice", iface.DefaultMTU)

	require.NoError(t, connect(t, c), "a relay selecting v1 for the envelope must accept the client")
	t.Cleanup(func() { _ = c.Close() })
	assert.Equal(t, []messages.ProtocolVersion{messages.ProtocolV2}, stub.takeVersions(),
		"a relay answering the v2 envelope must not trigger the v1 retry")
	assert.Equal(t, messages.ProtocolV1, c.CurrentSession().encoder.Version(), "the session must run on the selected v1")
	assert.True(t, c.legacyRelayUntil.IsZero(), "a relay that answered must not be remembered as v1-only")
}

func TestCanRetryWithV1(t *testing.T) {
	closed := errors.New("connection closed")
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	for name, tc := range map[string]struct {
		ctx        context.Context
		advertised messages.ProtocolVersion
		bound      bool
		err        error
		want       bool
	}{
		"legacy token closed on v2": {context.Background(), messages.ProtocolV2, false, closed, true},
		"read timeout":              {context.Background(), messages.ProtocolV2, false, fmt.Errorf("read: %w", errReadTimeout), false},
		"context cancelled":         {cancelled, messages.ProtocolV2, false, closed, false},
		"bound token":               {context.Background(), messages.ProtocolV2, true, closed, false},
		"already on v1":             {context.Background(), messages.ProtocolV1, false, closed, false},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, canRetryWithV1(tc.ctx, tc.advertised, tc.bound, tc.err), "retry decision")
		})
	}
}

func TestClient_LegacyTokenSelectsV2OnCurrentRelay(t *testing.T) {
	ctx := context.Background()
	serverListenAddr := "127.0.0.1:51201"
	serverCfg := newClientTestServerConfig(serverListenAddr)
	srv, err := server.NewServer(serverCfg)
	require.NoError(t, err)
	listenErr := make(chan error, 1)
	go func() {
		listenErr <- srv.Listen(server.ListenerConfig{Address: serverListenAddr})
	}()
	t.Cleanup(func() {
		assert.NoError(t, srv.Shutdown(ctx), "relay shutdown")
	})

	// Eventually runs the condition on another goroutine, where require must not fail the test.
	var listenFailure error
	require.Eventually(t, func() bool {
		select {
		case listenFailure = <-listenErr:
			return true
		default:
		}
		conn, err := net.Dial("tcp", serverListenAddr)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	}, 5*time.Second, 20*time.Millisecond, "relay must start listening")
	require.NoError(t, listenFailure, "relay listen")

	c := NewClient(serverCfg.ExposedAddress, legacyTokenStore(t), "alice", iface.DefaultMTU)
	require.NoError(t, connect(t, c))
	t.Cleanup(func() { _ = c.Close() })

	assert.Equal(t, messages.ProtocolV2, c.CurrentSession().encoder.Version(),
		"a current relay must select v2 for a legacy token")
	assert.True(t, c.legacyRelayUntil.IsZero(), "a current relay must not be remembered as v1-only")
}
