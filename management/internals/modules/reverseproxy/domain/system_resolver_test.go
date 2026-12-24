package domain

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// startRecursor serves a small zone the way a recursive resolver does: a
// CNAME query returns only the record at the name, and an A query returns the
// whole chain.
func startRecursor(t *testing.T, cnames map[string]string, addrs map[string]string) *SystemResolver {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveZone(t, pc, cnames, addrs)
	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	return newTestResolver(t, port, "127.0.0.1")
}

func newTestResolver(t *testing.T, port string, servers ...string) *SystemResolver {
	t.Helper()
	conf := filepath.Join(t.TempDir(), "resolv.conf")
	var b strings.Builder
	for _, s := range servers {
		b.WriteString("nameserver " + s + "\n")
	}
	b.WriteString("search example.org\noptions ndots:5\n")
	if err := os.WriteFile(conf, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return &SystemResolver{Resolver: net.DefaultResolver, configPath: conf, port: port, timeout: 2 * time.Second}
}

func serveZone(t *testing.T, pc net.PacketConn, cnames map[string]string, addrs map[string]string) {
	t.Helper()
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		q := req.Question[0]
		name := strings.ToLower(q.Name)
		known := false
		for {
			target, ok := cnames[name]
			if !ok {
				break
			}
			known = true
			resp.Answer = append(resp.Answer, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
				Target: target,
			})
			if q.Qtype == dns.TypeCNAME {
				break
			}
			name = target
		}
		if ip, ok := addrs[name]; ok {
			known = true
			if q.Qtype == dns.TypeA {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP(ip),
				})
			}
		}
		if !known {
			resp.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(resp)
	})

	srv := &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
}

func TestSystemResolver_LookupCNAMERecord(t *testing.T) {
	r := startRecursor(t,
		map[string]string{"validation.foo.example.com.": "token.proxy.example.com.", "token.proxy.example.com.": "proxy.example.com."},
		map[string]string{"proxy.example.com.": "192.0.2.1"},
	)
	ctx := context.Background()

	got, err := r.LookupCNAMERecord(ctx, "validation.foo.example.com.")
	if err != nil || got != "token.proxy.example.com" {
		t.Fatalf("first hop: got %q, %v", got, err)
	}
	got, err = r.LookupCNAMERecord(ctx, "proxy.example.com.")
	if err != nil || got != "" {
		t.Fatalf("name with only an A record: got %q, %v", got, err)
	}
	_, err = r.LookupCNAMERecord(ctx, "missing.example.com.")
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
		t.Fatalf("missing name: expected a not-found DNSError, got %v", err)
	}
}

func TestSystemResolver_Unavailable(t *testing.T) {
	r := &SystemResolver{Resolver: net.DefaultResolver, configPath: filepath.Join(t.TempDir(), "missing"), timeout: time.Second}
	if _, err := r.LookupCNAMERecord(context.Background(), "example.com."); !errors.Is(err, errRecordLookupUnavailable) {
		t.Fatalf("expected errRecordLookupUnavailable, got %v", err)
	}
}

func TestValidate_SystemResolverChain(t *testing.T) {
	tests := map[string]struct {
		cnames map[string]string
		addrs  map[string]string
		accept string
		valid  bool
	}{
		"cluster at the end of the chain": {
			cnames: map[string]string{"validation.foo.example.com.": "token.proxy.example.com.", "token.proxy.example.com.": "proxy.example.com."},
			addrs:  map[string]string{"proxy.example.com.": "192.0.2.1"},
			accept: "proxy.example.com",
			valid:  true,
		},
		"cluster is itself a CNAME to dynamic DNS": {
			cnames: map[string]string{"validation.foo.example.com.": "proxy.example.com.", "proxy.example.com.": "home.dyndns.example.net."},
			addrs:  map[string]string{"home.dyndns.example.net.": "192.0.2.1"},
			accept: "proxy.example.com",
			valid:  true,
		},
		"chain never reaches the cluster": {
			cnames: map[string]string{"validation.foo.example.com.": "other.example.net."},
			addrs:  map[string]string{"other.example.net.": "192.0.2.1", "proxy.example.com.": "192.0.2.2"},
			accept: "proxy.example.com",
			valid:  false,
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			r := startRecursor(t, test.cnames, test.addrs)
			_, err := NewValidator(r).Validate(context.Background(), "foo.example.com", []string{test.accept})
			if (err == nil) != test.valid {
				t.Fatalf("expect valid=%v, got err %v", test.valid, err)
			}
		})
	}
}

func TestSystemResolver_SkipsUnresponsiveNameserver(t *testing.T) {
	healthy, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(healthy.LocalAddr().String())
	// Bound but never answers, like a nameserver that drops queries.
	dead, err := net.ListenPacket("udp", net.JoinHostPort("::1", port))
	if err != nil {
		t.Skipf("cannot bind [::1]:%s: %v", port, err)
	}
	t.Cleanup(func() { _ = dead.Close() })

	serveZone(t, healthy,
		map[string]string{
			"validation.foo.example.com.": "a.example.net.",
			"a.example.net.":              "b.example.net.",
			"b.example.net.":              "proxy.example.com.",
		},
		map[string]string{"proxy.example.com.": "192.0.2.1"},
	)
	r := newTestResolver(t, port, "::1", "127.0.0.1")
	r.timeout = time.Second

	// Three hops at one second each on the dead nameserver would exceed this.
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	if _, err := NewValidator(r).Validate(ctx, "foo.example.com", []string{"proxy.example.com"}); err != nil {
		t.Fatalf("expected the chain to validate through the second nameserver, got %v", err)
	}
}
