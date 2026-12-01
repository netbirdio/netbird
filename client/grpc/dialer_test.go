package grpc

import "testing"

func TestGrpcAuthority(t *testing.T) {
	tests := []struct {
		name       string
		addr       string
		tlsEnabled bool
		want       string
	}{
		{"tls default port is dropped", "nb-api.example.com:443", true, "nb-api.example.com"},
		{"tls non-default port is kept", "nb-api.example.com:8443", true, "nb-api.example.com:8443"},
		{"tls port kept without tls", "nb-api.example.com:443", false, "nb-api.example.com:443"},
		{"plaintext default port is dropped", "signal.example.com:80", false, "signal.example.com"},
		{"non-default port is kept", "signal.example.com:10000", true, "signal.example.com:10000"},
		{"addr without port is unchanged", "nb-api.example.com", true, "nb-api.example.com"},
		{"ipv6 default port keeps brackets", "[2001:db8::1]:443", true, "[2001:db8::1]"},
		{"ipv6 non-default port is kept", "[2001:db8::1]:8443", true, "[2001:db8::1]:8443"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := grpcAuthority(tt.addr, tt.tlsEnabled); got != tt.want {
				t.Errorf("grpcAuthority(%q, %v) = %q, want %q", tt.addr, tt.tlsEnabled, got, tt.want)
			}
		})
	}
}
