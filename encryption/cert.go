package encryption

import (
	"crypto/tls"

	"github.com/netbirdio/netbird/encryption/certwatch"
)

// LoadTLSConfig loads the certificate pair from certFile and keyFile and
// returns a server TLS config that serves it through the returned watcher.
// It fails when the files are missing or invalid. Run the watcher's Watch for
// the server's lifetime so new handshakes pick up a renewed pair; the config
// can be shared by gRPC credentials and TLS listeners, which clone it.
func LoadTLSConfig(certFile, keyFile string) (*tls.Config, *certwatch.Watcher, error) {
	watcher, err := certwatch.NewWatcher(certFile, keyFile, nil)
	if err != nil {
		return nil, nil, err
	}

	config := &tls.Config{
		GetCertificate: watcher.GetCertificate,
		ClientAuth:     tls.NoClientCert,
		NextProtos: []string{
			"h2", "http/1.1", // enable HTTP/2
		},
	}
	return config, watcher, nil
}
