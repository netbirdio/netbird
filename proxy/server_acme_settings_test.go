package proxy

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func warningMessages(hook *logtest.Hook) []string {
	var out []string
	for _, e := range hook.AllEntries() {
		if e.Level == log.WarnLevel {
			out = append(out, e.Message)
		}
	}
	return out
}

func TestConfigureTLS_StaticCertificatesWarnAboutDNS01Settings(t *testing.T) {
	tests := []struct {
		name  string
		apply func(*Server)
		warn  bool
	}{
		{name: "no DNS-01 settings", apply: func(*Server) {}},
		{name: "wildcard alone is the default", apply: func(s *Server) { s.ACMEDNSWildcard = true }},
		{name: "dns-01 challenge type", apply: func(s *Server) { s.ACMEChallengeType = challengeTypeDNS01 }, warn: true},
		{name: "DNS provider", apply: func(s *Server) { s.ACMEDNSProvider = "cloudflare" }, warn: true},
		{name: "resolvers", apply: func(s *Server) { s.ACMEDNSResolvers = []string{"1.1.1.1"} }, warn: true},
		{name: "follow CNAME", apply: func(s *Server) { s.ACMEDNSFollowCNAME = true }, warn: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			certPEM, keyPEM := generateCertWithSANs(t, []string{"proxy.example.com"})
			require.NoError(t, os.WriteFile(filepath.Join(dir, "tls.crt"), certPEM, 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "tls.key"), keyPEM, 0o600))

			logger, hook := logtest.NewNullLogger()
			s := &Server{
				Logger:               logger,
				CertificateDirectory: dir,
				CertificateFile:      "tls.crt",
				CertificateKeyFile:   "tls.key",
			}
			tc.apply(s)

			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			_, err := s.configureTLS(ctx)
			require.NoError(t, err)

			warnings := warningMessages(hook)
			if !tc.warn {
				assert.Empty(t, warnings, "no warning expected without DNS-01 settings")
				return
			}
			require.Len(t, warnings, 1, "one warning expected for ignored DNS-01 settings")
			assert.Contains(t, warnings[0], "ACME certificates are disabled", "the warning must state the reason")
		})
	}
}

func TestWarnIgnoredDNS01Settings_OtherChallengeType(t *testing.T) {
	logger, hook := logtest.NewNullLogger()
	s := &Server{Logger: logger, ACMEChallengeType: challengeTypeHTTP01, ACMEDNSProvider: "route53"}

	s.warnIgnoredDNS01Settings("ACME challenge type is \"http-01\"")

	warnings := warningMessages(hook)
	require.Len(t, warnings, 1, "a DNS provider with another challenge type must be reported")
	assert.Contains(t, warnings[0], `ACME challenge type is "http-01"`, "the warning must state the reason")
}

func TestWarnUnknownChallengeType(t *testing.T) {
	tests := []struct {
		challenge string
		warn      bool
	}{
		{challenge: challengeTypeHTTP01},
		{challenge: challengeTypeTLSALPN01},
		{challenge: challengeTypeDNS01},
		{challenge: "dns01", warn: true},
		{challenge: "DNS-01", warn: true},
	}
	for _, tc := range tests {
		t.Run(tc.challenge, func(t *testing.T) {
			logger, hook := logtest.NewNullLogger()
			s := &Server{Logger: logger, ACMEChallengeType: tc.challenge}

			s.warnUnknownChallengeType()

			warnings := warningMessages(hook)
			if !tc.warn {
				assert.Empty(t, warnings, "a supported challenge type must not be reported")
				return
			}
			require.Len(t, warnings, 1, "an unknown challenge type must be reported once")
			assert.Contains(t, warnings[0], tc.challenge, "the warning must name the value")
			assert.Contains(t, warnings[0], challengeTypeDNS01, "the warning must list the supported types")
			assert.Equal(t, tc.challenge, s.ACMEChallengeType, "the configured value must be kept")
		})
	}
}
