package proxy

import (
	"crypto/tls"
	"fmt"
	"strings"
)

// TLSOptions restricts what the proxy's listener negotiates with clients.
// The zero value keeps Go's defaults.
type TLSOptions struct {
	// MinVersion is "1.2" or "1.3". Empty keeps Go's default.
	MinVersion string
	// CipherSuites is a comma-separated list of TLS 1.2 suite names as
	// reported by crypto/tls (for example TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256).
	// Go does not allow configuring TLS 1.3 suites. Empty keeps Go's default.
	CipherSuites string
	// DisableSessionTickets turns off TLS session tickets.
	DisableSessionTickets bool
}

// apply sets the options on cfg.
func (o TLSOptions) apply(cfg *tls.Config) error {
	switch o.MinVersion {
	case "":
	case "1.2":
		cfg.MinVersion = tls.VersionTLS12
	case "1.3":
		cfg.MinVersion = tls.VersionTLS13
	default:
		return fmt.Errorf("unsupported TLS minimum version %q (use 1.2 or 1.3)", o.MinVersion)
	}

	if o.CipherSuites != "" {
		known := make(map[string]uint16)
		for _, s := range tls.CipherSuites() {
			known[s.Name] = s.ID
		}
		var ids []uint16
		for _, name := range strings.Split(o.CipherSuites, ",") {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			id, ok := known[name]
			if !ok {
				return fmt.Errorf("unknown or insecure TLS cipher suite %q", name)
			}
			ids = append(ids, id)
		}
		cfg.CipherSuites = ids
	}

	if o.DisableSessionTickets {
		cfg.SessionTicketsDisabled = true
	}
	return nil
}
