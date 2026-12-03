package encryption

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/acme"
)

func selfSignedServerConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

func handshake(t *testing.T, serverCfg, clientCfg *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() {
		_ = serverConn.Close()
		_ = clientConn.Close()
	})

	server := tls.Server(serverConn, serverCfg)
	serverErr := make(chan error, 1)
	go func() {
		serverErr <- server.Handshake()
		_ = serverConn.Close()
	}()

	client := tls.Client(clientConn, clientCfg)
	clientErr := client.Handshake()
	_ = clientConn.Close()
	if err := <-serverErr; err != nil {
		return tls.ConnectionState{}, err
	}
	return server.ConnectionState(), clientErr
}

func TestRequirePostQuantum(t *testing.T) {
	base := selfSignedServerConfig(t)
	base.NextProtos = []string{"h2", "http/1.1", acme.ALPNProto}
	strict := RequirePostQuantum(base)
	classical := []tls.CurveID{tls.X25519}

	tests := []struct {
		name      string
		client    *tls.Config
		wantCurve tls.CurveID
		wantProto string
		wantErr   bool
	}{
		{
			name:      "default Go client negotiates the hybrid key exchange",
			client:    &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}},
			wantCurve: tls.X25519MLKEM768,
			wantProto: "h2",
		},
		{
			name:    "client offering only X25519 is rejected",
			client:  &tls.Config{InsecureSkipVerify: true, CurvePreferences: classical},
			wantErr: true,
		},
		{
			name:      "classical ACME TLS-ALPN-01 validation is accepted for the challenge protocol only",
			client:    &tls.Config{InsecureSkipVerify: true, CurvePreferences: classical, NextProtos: []string{acme.ALPNProto}},
			wantCurve: tls.X25519,
			wantProto: acme.ALPNProto,
		},
		{
			name:    "classical client offering acme-tls/1 next to h2 is rejected",
			client:  &tls.Config{InsecureSkipVerify: true, CurvePreferences: classical, NextProtos: []string{acme.ALPNProto, "h2"}},
			wantErr: true,
		},
		{
			name:    "TLS 1.2 client is rejected",
			client:  &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state, err := handshake(t, strict, tt.client)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantCurve, state.CurveID)
			assert.Equal(t, tt.wantProto, state.NegotiatedProtocol)
		})
	}

	assert.Nil(t, base.CurvePreferences, "the source config must stay unrestricted")
	assert.Zero(t, base.MinVersion, "the source config must stay unrestricted")
}
