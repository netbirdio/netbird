//go:build devcert

package client

import (
	"context"
	"encoding/base64"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/iface"
	"github.com/netbirdio/netbird/relay/server"
	"github.com/netbirdio/netbird/shared/peerauth"
	nbRelay "github.com/netbirdio/netbird/shared/relay"
	"github.com/netbirdio/netbird/shared/relay/auth/hmac"
	"github.com/netbirdio/netbird/shared/relay/ctrlstream"
	"github.com/netbirdio/netbird/shared/relay/messages"
	quictls "github.com/netbirdio/netbird/shared/relay/tls"
)

// Two clients talk through a relay over QUIC. The relay either offers the
// control stream or has it disabled, as a relay from before the control stream
// would behave. Which of the two a connection uses is asserted in the dialer tests.
func TestClient_QUICWithAndWithoutControlStream(t *testing.T) {
	cases := []struct {
		name          string
		addr          string
		disableStream bool
	}{
		{"relay with the control stream", "127.0.0.1:52501", false},
		{"relay without the control stream", "127.0.0.1:52502", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvRelayTransport, string(TransportModeQUIC))
			t.Setenv(quictls.EnvDisableQUICCtrlStream, strconv.FormatBool(tc.disableStream))
			relayURL := startTestRelay(t, tc.addr)
			ctx := context.Background()

			alice := NewClient(relayURL, hmacTokenStore, "alice", iface.DefaultMTU)
			require.NoError(t, alice.Connect(ctx))
			t.Cleanup(func() { _ = alice.Close() })
			bob := NewClient(relayURL, hmacTokenStore, "bob", iface.DefaultMTU)
			require.NoError(t, bob.Connect(ctx))
			t.Cleanup(func() { _ = bob.Close() })

			// Opening a connection subscribes to the state of the other peer, so
			// control messages travel in both directions before any payload.
			aliceToBob, err := alice.OpenConn(ctx, "bob")
			require.NoError(t, err)
			bobToAlice, err := bob.OpenConn(ctx, "alice")
			require.NoError(t, err)

			buf := make([]byte, 65535)
			_, err = aliceToBob.Write([]byte("hello bob"))
			require.NoError(t, err)
			n := readWithin(t, bobToAlice, buf, 5*time.Second)
			assert.Equal(t, []byte("hello bob"), buf[:n], "bob must receive alice's data")

			_, err = bobToAlice.Write([]byte("hello alice"))
			require.NoError(t, err)
			n = readWithin(t, aliceToBob, buf, 5*time.Second)
			assert.Equal(t, []byte("hello alice"), buf[:n], "alice must receive bob's data")

			start := time.Now()
			require.NoError(t, bob.Close())
			assert.Less(t, time.Since(start), ctrlstream.GracefulCloseTimeout, "the relay must answer a graceful close at once")
		})
	}
}

// A client whose auth message is several times what a datagram holds connects
// to a relay over QUIC, with the auth message on the control stream.
func TestClient_AuthLargerThanADatagramOverControlStream(t *testing.T) {
	t.Setenv(EnvRelayTransport, string(TransportModeQUIC))
	t.Setenv(quictls.EnvDisableQUICCtrlStream, "false")
	relayURL := startTestRelay(t, "127.0.0.1:52503")

	alice := NewClient(relayURL, largeAuthStore(t), "alice", iface.DefaultMTU)
	auth, _, err := alice.authMsg()
	require.NoError(t, err)
	require.Greater(t, len(auth), nbRelay.QUICMaxDatagramSize, "the auth message must not fit a datagram")

	require.NoError(t, alice.Connect(context.Background()), "the relay must accept the auth message from the stream")
	t.Cleanup(func() { _ = alice.Close() })
	assert.Equal(t, "quic", alice.CurrentSession().transport, "the connection must use QUIC")
}

// A relay without the control stream cannot take an auth message larger than a
// datagram. The client must not connect to it over QUIC.
func TestClient_AuthLargerThanADatagramWithoutControlStream(t *testing.T) {
	t.Setenv(quictls.EnvDisableQUICCtrlStream, "true")
	relayURL := startTestRelay(t, "127.0.0.1:52504")

	cases := []struct {
		mode          TransportMode
		wantTransport string
	}{
		{TransportModeAuto, "ws"},
		{TransportModePreferQUIC, "ws"},
		{TransportModeQUIC, ""},
	}
	for _, tc := range cases {
		t.Run(string(tc.mode), func(t *testing.T) {
			t.Setenv(EnvRelayTransport, string(tc.mode))
			c := NewClient(relayURL, largeAuthStore(t), "peer-"+string(tc.mode), iface.DefaultMTU)
			err := c.Connect(context.Background())
			if tc.wantTransport == "" {
				assert.ErrorContains(t, err, "no application protocol", "the QUIC dial must fail")
				return
			}
			require.NoError(t, err)
			t.Cleanup(func() { _ = c.Close() })
			assert.Equal(t, tc.wantTransport, c.CurrentSession().transport, "transport of the connection")
		})
	}
}

// A peer with a token bound to its ML-DSA-44 + Ed25519 key authenticates to a relay that requires
// it, over the control stream and over WebSocket.
func TestClient_BoundTokenHandshake(t *testing.T) {
	mgmtKey, err := peerauth.GenerateKey()
	require.NoError(t, err)
	keys, err := peerauth.NewTokenKeys([]*peerauth.PublicKey{mgmtKey.Public()})
	require.NoError(t, err)
	requirePeerAuth := func(cfg *server.Config) {
		cfg.PeerAuth = server.PeerAuthConfig{Keys: keys, Required: true}
		cfg.AuthValidator = nil
	}

	cases := []struct {
		mode TransportMode
		addr string
	}{
		{TransportModeQUIC, "127.0.0.1:52505"},
		{TransportModeWS, "127.0.0.1:52506"},
	}
	for _, tc := range cases {
		t.Run(string(tc.mode), func(t *testing.T) {
			t.Setenv(EnvRelayTransport, string(tc.mode))
			t.Setenv(quictls.EnvDisableQUICCtrlStream, "false")
			relayURL := startTestRelay(t, tc.addr, requirePeerAuth)

			wgKey, err := wgtypes.GenerateKey()
			require.NoError(t, err)
			authKey, err := peerauth.GenerateKey()
			require.NoError(t, err)
			token, err := peerauth.IssueToken(mgmtKey, peerauth.Token{
				Expiry:  time.Now().Add(time.Hour),
				WGPub:   wgKey.PublicKey(),
				AuthPub: authKey.Public(),
			})
			require.NoError(t, err)
			store := &hmac.TokenStore{}
			require.NoError(t, store.UpdateAuthToken(token))

			c := NewClient(relayURL, store, wgKey.PublicKey().String(), iface.DefaultMTU)
			c.authKey = authKey
			require.NoError(t, c.Connect(context.Background()), "the relay must accept the bound token")
			t.Cleanup(func() { _ = c.Close() })
			assert.Equal(t, string(tc.mode), c.CurrentSession().transport, "transport of the connection")
			assert.Equal(t, messages.ProtocolV2, c.CurrentSession().encoder.Version(), "the relay must select v2 for the authenticated client")
		})
	}
}

// largeAuthStore holds a token that makes the auth message several times what a
// datagram holds.
func largeAuthStore(t *testing.T) *hmac.TokenStore {
	t.Helper()
	store := &hmac.TokenStore{}
	require.NoError(t, store.UpdateToken(&hmac.Token{
		Payload:   strings.Repeat("p", 6300),
		Signature: base64.StdEncoding.EncodeToString(make([]byte, 32)),
	}))
	return store
}

// A client that leaves tells the relay with a close message. The relay must be
// able to read it from the control stream before the connection goes away.
func TestClient_CloseDeliversCloseMessageOnControlStream(t *testing.T) {
	t.Setenv(EnvRelayTransport, string(TransportModeQUIC))
	t.Setenv(quictls.EnvDisableQUICCtrlStream, "false")

	tlsConf, err := quictls.ServerQUICTLSConfig(nil)
	require.NoError(t, err)
	ln, err := quic.ListenAddr("127.0.0.1:0", tlsConf, &quic.Config{
		EnableDatagrams:   true,
		InitialPacketSize: nbRelay.QUICInitialPacketSize,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	relayURL := "rel://" + ln.Addr().String()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	type relayView struct {
		afterAuth [][]byte
		endErr    error
	}
	seen := make(chan relayView, 1)
	authenticated := make(chan struct{})
	go func() {
		var view relayView
		defer func() { seen <- view }()

		session, err := ln.Accept(ctx)
		if err != nil {
			view.endErr = err
			return
		}
		defer func() { _ = session.CloseWithError(0, "bye") }()

		stream, err := session.AcceptStream(ctx)
		if err != nil {
			view.endErr = err
			return
		}
		auth, err := readRelayStreamMsg(stream)
		if err != nil {
			view.endErr = err
			return
		}
		// The relay answers in the protocol version the client asked for.
		version, err := messages.ReadVersion(auth)
		if err != nil {
			view.endErr = err
			return
		}
		authResp, err := messages.NewEncoder(version, messages.MaxMessageSize).AuthResponse(relayURL)
		if err != nil {
			view.endErr = err
			return
		}
		out, err := nbRelay.MarshalStreamMsg(authResp, nbRelay.QUICMaxStreamMsgSize)
		if err != nil {
			view.endErr = err
			return
		}
		if _, err := stream.Write(out); err != nil {
			view.endErr = err
			return
		}

		// A busy relay: it gets to the stream only after the client has left.
		select {
		case <-authenticated:
		case <-ctx.Done():
			view.endErr = ctx.Err()
			return
		}
		time.Sleep(200 * time.Millisecond)
		for {
			msg, err := readRelayStreamMsg(stream)
			if err != nil {
				view.endErr = err
				return
			}
			view.afterAuth = append(view.afterAuth, msg)
		}
	}()

	client := NewClient(relayURL, hmacTokenStore, "alice", iface.DefaultMTU)
	require.NoError(t, client.Connect(ctx))
	close(authenticated)

	start := time.Now()
	require.NoError(t, client.Close())
	assert.Less(t, time.Since(start), ctrlstream.GracefulCloseTimeout, "the close must end when the relay has closed the connection")

	select {
	case view := <-seen:
		assert.Equal(t, [][]byte{messages.MarshalCloseMsg()}, view.afterAuth, "the relay must read the close message")
		assert.ErrorIs(t, view.endErr, io.EOF, "the stream must end cleanly after the close message")
	case <-ctx.Done():
		t.Fatal("the relay did not see the end of the stream")
	}
}

func startTestRelay(t *testing.T, addr string, opts ...func(*server.Config)) string {
	t.Helper()
	cfg := newClientTestServerConfig(addr)
	for _, opt := range opts {
		opt(&cfg)
	}
	srv, err := server.NewServer(cfg)
	require.NoError(t, err)

	errChan := make(chan error, 1)
	go func() {
		if err := srv.Listen(server.ListenerConfig{Address: addr}); err != nil {
			errChan <- err
		}
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		assert.NoError(t, srv.Shutdown(ctx))
	})
	require.NoError(t, waitForServerToStart(errChan))
	return cfg.ExposedAddress
}

// readRelayStreamMsg reads one message the client sent on the control stream.
func readRelayStreamMsg(stream *quic.Stream) ([]byte, error) {
	header := make([]byte, nbRelay.StreamMsgHeaderSize)
	if _, err := io.ReadFull(stream, header); err != nil {
		return nil, err
	}
	length, err := nbRelay.UnmarshalStreamMsgHeader(header, nbRelay.QUICMaxStreamMsgSize)
	if err != nil {
		return nil, err
	}
	msg := make([]byte, length)
	if _, err := io.ReadFull(stream, msg); err != nil {
		return nil, err
	}
	return msg, nil
}
