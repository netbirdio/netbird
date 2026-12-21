package server

import (
	"context"
	"crypto/tls"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	relaylistener "github.com/netbirdio/netbird/relay/server/listener"
	"github.com/netbirdio/netbird/relay/server/listener/quic"
	"github.com/netbirdio/netbird/relay/server/listener/ws"
	relaytls "github.com/netbirdio/netbird/shared/relay/tls"
)

func TestNewListeners_TLS13(t *testing.T) {
	tests := []struct {
		name          string
		env           string
		tls12Accepted bool
	}{
		{name: "enforced", env: "true", tls12Accepted: false},
		{name: "not set", env: "", tls12Accepted: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(relaytls.EnvForceTLS13, tt.env)
			if tt.env == "" {
				_ = os.Unsetenv(relaytls.EnvForceTLS13)
			}

			origin := testTLSConfig(t)
			listeners := newListeners(ListenerConfig{Address: freeAddress(t), TLSConfig: origin})
			assert.Zero(t, origin.MinVersion, "the caller's TLS config must not be mutated")

			var wsListener *ws.Listener
			for _, l := range listeners {
				switch v := l.(type) {
				case *ws.Listener:
					wsListener = v
				case *quic.Listener:
					// quic-go refuses anything below TLS 1.3 on its own, so only the
					// enforced case sets MinVersion explicitly.
					if tt.env != "" {
						assert.Equal(t, uint16(tls.VersionTLS13), v.TLSConfig.MinVersion, "QUIC MinVersion")
					}
				}
			}
			require.NotNil(t, wsListener, "a WS listener must be created")

			addr := serveWS(t, wsListener)

			assert.NoError(t, tlsHandshake(addr, tls.VersionTLS13), "a TLS 1.3 client must always connect")
			err := tlsHandshake(addr, tls.VersionTLS12)
			if tt.tls12Accepted {
				assert.NoError(t, err, "a TLS 1.2 client must connect when TLS 1.3 is not enforced")
			} else {
				assert.Error(t, err, "a TLS 1.2 client must be refused when TLS 1.3 is enforced")
			}
		})
	}
}

func serveWS(t *testing.T, l *ws.Listener) string {
	t.Helper()
	require.NoError(t, l.Bind())

	errChan := make(chan error, 1)
	go func() {
		errChan <- l.Serve(func(conn relaylistener.Conn) { _ = conn.Close() })
	}()
	t.Cleanup(func() {
		assert.NoError(t, l.Shutdown(context.Background()))
		assert.NoError(t, <-errChan, "Serve must return cleanly after Shutdown")
	})

	// The listener is bound to the configured address, so a TLS 1.3 handshake
	// succeeding is the signal that the accept loop is serving.
	require.Eventually(t, func() bool {
		return tlsHandshake(l.Address, tls.VersionTLS13) == nil
	}, 5*time.Second, 10*time.Millisecond, "WS listener did not start serving TLS")
	return l.Address
}

func tlsHandshake(addr string, maxVersion uint16) error {
	conn, err := tls.Dial("tcp", addr, &tls.Config{
		InsecureSkipVerify: true, // self-signed test certificate
		MaxVersion:         maxVersion,
	})
	if err != nil {
		return err
	}
	return conn.Close()
}

func TestNewListeners_PQ(t *testing.T) {
	classical := []tls.CurveID{tls.X25519, tls.CurveP256}
	tests := []struct {
		name              string
		env               string
		classicalAccepted bool
	}{
		{name: "enforced", env: "true", classicalAccepted: false},
		{name: "not set", env: "", classicalAccepted: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(relaytls.EnvForcePQ, tt.env)
			if tt.env == "" {
				_ = os.Unsetenv(relaytls.EnvForcePQ)
			}

			origin := testTLSConfig(t)
			listeners := newListeners(ListenerConfig{Address: freeAddress(t), TLSConfig: origin})
			assert.Nil(t, origin.CurvePreferences, "the caller's TLS config must not be mutated")

			var wsListener *ws.Listener
			for _, l := range listeners {
				switch v := l.(type) {
				case *ws.Listener:
					wsListener = v
				case *quic.Listener:
					if tt.env != "" {
						assert.NotEmpty(t, v.TLSConfig.CurvePreferences, "QUIC curves must be restricted")
					}
				}
			}
			require.NotNil(t, wsListener, "a WS listener must be created")
			addr := serveWS(t, wsListener)

			// A client on Go's default curves offers the ML-KEM hybrids first.
			state, err := tlsHandshakeCurves(addr, nil)
			require.NoError(t, err, "a client with default curves must always connect")
			assert.Equal(t, tls.X25519MLKEM768, state.CurveID, "a default client must negotiate the post-quantum hybrid")

			_, err = tlsHandshakeCurves(addr, classical)
			if tt.classicalAccepted {
				assert.NoError(t, err, "a classical-only client must connect when post-quantum is not enforced")
			} else {
				assert.Error(t, err, "a classical-only client must be refused when post-quantum is enforced")
			}
		})
	}
}

func tlsHandshakeCurves(addr string, curves []tls.CurveID) (tls.ConnectionState, error) {
	conn, err := tls.Dial("tcp", addr, &tls.Config{
		InsecureSkipVerify: true, // self-signed test certificate
		CurvePreferences:   curves,
	})
	if err != nil {
		return tls.ConnectionState{}, err
	}
	state := conn.ConnectionState()
	return state, conn.Close()
}
