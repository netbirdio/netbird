package domain

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

var errRecordLookupUnavailable = errors.New("CNAME record lookup unavailable")

const defaultResolvConf = "/etc/resolv.conf"

// SystemResolver is a net.Resolver that can also query a single CNAME record
// from the nameservers in resolv.conf, so the validator can follow a CNAME
// chain one hop at a time.
type SystemResolver struct {
	*net.Resolver

	configPath string
	port       string
	timeout    time.Duration
	// preferred is the index of the nameserver that answered last, so a chain
	// of lookups does not wait on an unreachable first nameserver at every hop.
	preferred atomic.Int32
}

// NewSystemResolver returns a SystemResolver that uses net.DefaultResolver and
// the nameservers in /etc/resolv.conf.
func NewSystemResolver() *SystemResolver {
	return &SystemResolver{Resolver: net.DefaultResolver, configPath: defaultResolvConf, timeout: 2 * time.Second}
}

// LookupCNAMERecord returns the target of the CNAME record at name without
// following the chain, or "" when name has no CNAME record.
func (r *SystemResolver) LookupCNAMERecord(ctx context.Context, name string) (string, error) {
	cfg, err := dns.ClientConfigFromFile(r.configPath)
	if err != nil || len(cfg.Servers) == 0 {
		return "", errRecordLookupUnavailable
	}
	port := cfg.Port
	if r.port != "" {
		port = r.port
	}

	query := new(dns.Msg)
	query.SetQuestion(dns.Fqdn(name), dns.TypeCNAME)

	var lastErr error
	start := int(r.preferred.Load())
	for n := range cfg.Servers {
		idx := (start + n) % len(cfg.Servers)
		server := cfg.Servers[idx]
		resp, err := r.exchange(ctx, query, net.JoinHostPort(server, port))
		if err != nil {
			lastErr = err
			continue
		}
		r.preferred.Store(int32(idx))
		for _, rr := range resp.Answer {
			if cname, ok := rr.(*dns.CNAME); ok && strings.EqualFold(cname.Hdr.Name, query.Question[0].Name) {
				return strings.TrimSuffix(cname.Target, "."), nil
			}
		}
		switch resp.Rcode {
		case dns.RcodeSuccess:
			return "", nil
		case dns.RcodeNameError:
			return "", &net.DNSError{Err: "no such host", Name: name, Server: server, IsNotFound: true}
		default:
			lastErr = fmt.Errorf("lookup %s on %s: %s", name, server, dns.RcodeToString[resp.Rcode])
		}
	}
	return "", lastErr
}

func (r *SystemResolver) exchange(ctx context.Context, query *dns.Msg, addr string) (*dns.Msg, error) {
	client := &dns.Client{Net: "udp", Timeout: r.timeout}
	resp, _, err := client.ExchangeContext(ctx, query, addr)
	if err == nil && resp.Truncated {
		client.Net = "tcp"
		resp, _, err = client.ExchangeContext(ctx, query, addr)
	}
	return resp, err
}
