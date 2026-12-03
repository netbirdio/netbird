package encryption

import (
	"crypto/tls"
	"slices"

	"golang.org/x/crypto/acme"
)

func LoadTLSConfig(certFile, keyFile string) (*tls.Config, error) {
	serverCert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}

	config := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.NoClientCert,
		NextProtos: []string{
			"h2", "http/1.1", // enable HTTP/2
		},
	}
	return config, nil
}

// RequirePostQuantum returns a copy of cfg that accepts only TLS 1.3 handshakes with the hybrid
// X25519MLKEM768 key exchange, so clients offering only classical key exchange fail the handshake.
// When cfg answers ACME TLS-ALPN-01 challenges, handshakes offering acme-tls/1 as their only protocol
// keep cfg's key exchange and can negotiate nothing else, so certificate validation keeps working.
func RequirePostQuantum(cfg *tls.Config) *tls.Config {
	strict := cfg.Clone()
	strict.MinVersion = tls.VersionTLS13
	strict.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	if slices.Contains(cfg.NextProtos, acme.ALPNProto) {
		strict.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if !slices.Equal(hello.SupportedProtos, []string{acme.ALPNProto}) {
				return nil, nil //nolint:nilnil
			}
			challenge := cfg.Clone()
			challenge.NextProtos = []string{acme.ALPNProto}
			return challenge, nil
		}
	}
	return strict
}
