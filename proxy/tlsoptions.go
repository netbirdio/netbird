package proxy

import (
	"crypto/tls"
	"fmt"
	"slices"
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
		ids, err := parseCipherSuites(o.CipherSuites)
		if err != nil {
			return err
		}
		cfg.CipherSuites = ids
	}

	if o.DisableSessionTickets {
		cfg.SessionTicketsDisabled = true
	}
	return nil
}

// parseCipherSuites resolves a comma-separated list of TLS 1.2 suite names.
// It fails on a list without any name, because a nil Config.CipherSuites
// would silently select Go's defaults.
func parseCipherSuites(list string) ([]uint16, error) {
	known := make(map[string]*tls.CipherSuite)
	for _, s := range tls.CipherSuites() {
		known[s.Name] = s
	}

	var ids []uint16
	for _, name := range strings.Split(list, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		suite, ok := known[name]
		if !ok {
			return nil, fmt.Errorf("unknown or insecure TLS cipher suite %q", name)
		}
		// Config.CipherSuites has no effect on TLS 1.3.
		if !slices.Contains(suite.SupportedVersions, tls.VersionTLS12) {
			return nil, fmt.Errorf("TLS cipher suite %q is a TLS 1.3 suite, which cannot be configured", name)
		}
		ids = append(ids, suite.ID)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("no TLS cipher suite in %q", list)
	}
	return ids, nil
}
