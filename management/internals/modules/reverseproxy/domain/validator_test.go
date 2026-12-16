package domain_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/domain"
)

type resolver struct {
	CNAME string
}

func (r resolver) LookupCNAME(_ context.Context, _ string) (string, error) {
	return r.CNAME, nil
}

func TestIsValid(t *testing.T) {
	tests := map[string]struct {
		resolver interface {
			LookupCNAME(context.Context, string) (string, error)
		}
		domain string
		accept []string
		expect bool
	}{
		"match": {
			resolver: resolver{"bar.example.com."}, // Including trailing "." in response.
			domain:   "foo.example.com",
			accept:   []string{"bar.example.com"},
			expect:   true,
		},
		"no match": {
			resolver: resolver{"invalid"},
			domain:   "foo.example.com",
			accept:   []string{"bar.example.com"},
			expect:   false,
		},
		"match in other case": {
			resolver: resolver{"Bar.Example.COM."},
			domain:   "foo.example.com",
			accept:   []string{"bar.example.com"},
			expect:   true,
		},
		"accept trailing dot": {
			resolver: resolver{"bar.example.com."},
			domain:   "foo.example.com",
			accept:   []string{"bar.example.com."}, // Including trailing "." in accept.
			expect:   true,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			validator := domain.NewValidator(test.resolver)
			actual := validator.IsValid(t.Context(), test.domain, test.accept)
			if test.expect != actual {
				t.Errorf("Incorrect return value:\nexpect: %v\nactual: %v", test.expect, actual)
			}
		})
	}
}

type errResolver struct {
	err error
}

func (r errResolver) LookupCNAME(context.Context, string) (string, error) {
	return "", r.err
}

func TestValidate_Reason(t *testing.T) {
	const notFound = "no CNAME record found for validation.foo.example.com; point it to eu.proxy.example.com"
	tests := map[string]struct {
		resolver interface {
			LookupCNAME(context.Context, string) (string, error)
		}
		reason  domain.ValidationReason
		message string
	}{
		"mismatch": {
			resolver: resolver{"other.example.net."},
			reason:   domain.ValidationReasonCNAMEMismatch,
			message:  "CNAME record validation.foo.example.com points to other.example.net; point it to eu.proxy.example.com",
		},
		"no cname resolves to itself": {
			resolver: resolver{"validation.foo.example.com."},
			reason:   domain.ValidationReasonCNAMENotFound,
			message:  notFound,
		},
		"no cname resolves to itself in other case": {
			resolver: resolver{"Validation.Foo.example.com."},
			reason:   domain.ValidationReasonCNAMENotFound,
			message:  notFound,
		},
		"not found": {
			resolver: errResolver{&net.DNSError{Err: "no such host", Name: "validation.foo.example.com", Server: "10.0.0.2:53", IsNotFound: true}},
			reason:   domain.ValidationReasonCNAMENotFound,
			message:  notFound,
		},
		"other error is not forwarded": {
			resolver: errResolver{errors.New("dial udp 10.0.0.2:53: connect: network is unreachable")},
			reason:   domain.ValidationReasonLookupFailed,
			message:  "DNS lookup for validation.foo.example.com failed; retry the validation",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := domain.NewValidator(test.resolver).Validate(t.Context(), "foo.example.com", []string{"eu.proxy.example.com"})
			var vErr *domain.ValidationError
			if !errors.As(err, &vErr) {
				t.Fatalf("expected a *domain.ValidationError, got %v", err)
			}
			if vErr.Reason != test.reason || vErr.Message != test.message {
				t.Errorf("expect %q %q, actual %q %q", test.reason, test.message, vErr.Reason, vErr.Message)
			}
		})
	}
}

// chainResolver answers each name from a fixed map. A name missing from the map
// resolves to itself, as a name with no CNAME record does.
type chainResolver map[string]string

func (r chainResolver) LookupCNAME(_ context.Context, name string) (string, error) {
	name = strings.TrimSuffix(name, ".")
	if cname, ok := r[name]; ok {
		return cname, nil
	}
	return name + ".", nil
}

type chainErrResolver struct {
	chainResolver
	failOn string
	err    error
}

func (r chainErrResolver) LookupCNAME(ctx context.Context, name string) (string, error) {
	if strings.TrimSuffix(name, ".") == r.failOn {
		return "", r.err
	}
	return r.chainResolver.LookupCNAME(ctx, name)
}

func TestValidate_CNAMEChain(t *testing.T) {
	accept := []string{"eu.proxy.example.com"}
	tests := map[string]struct {
		resolver interface {
			LookupCNAME(context.Context, string) (string, error)
		}
		cluster string
		reason  domain.ValidationReason
		message string
	}{
		"first hop only, cluster one hop further": {
			resolver: chainResolver{
				"validation.foo.example.com": "token.eu.proxy.example.com.",
				"token.eu.proxy.example.com": "eu.proxy.example.com.",
			},
			cluster: "eu.proxy.example.com",
		},
		"canonical name returned directly": {
			resolver: chainResolver{"validation.foo.example.com": "eu.proxy.example.com."},
			cluster:  "eu.proxy.example.com",
		},
		"cluster three hops away": {
			resolver: chainResolver{
				"validation.foo.example.com": "a.example.net.",
				"a.example.net":              "b.example.net.",
				"b.example.net":              "eu.proxy.example.com.",
			},
			cluster: "eu.proxy.example.com",
		},
		"chain never reaches the cluster": {
			resolver: chainResolver{
				"validation.foo.example.com": "a.example.net.",
				"a.example.net":              "b.example.net.",
			},
			reason:  domain.ValidationReasonCNAMEMismatch,
			message: "CNAME record validation.foo.example.com points to a.example.net; point it to eu.proxy.example.com",
		},
		"loop": {
			resolver: chainResolver{
				"validation.foo.example.com": "a.example.net.",
				"a.example.net":              "b.example.net.",
				"b.example.net":              "a.example.net.",
			},
			reason:  domain.ValidationReasonCNAMEMismatch,
			message: "CNAME record validation.foo.example.com points to a.example.net; point it to eu.proxy.example.com",
		},
		"lookup error after the first hop": {
			resolver: chainErrResolver{
				chainResolver: chainResolver{
					"validation.foo.example.com": "a.example.net.",
					"a.example.net":              "eu.proxy.example.com.",
				},
				failOn: "a.example.net",
				err:    errors.New("read udp 10.0.0.2:53: i/o timeout"),
			},
			reason:  domain.ValidationReasonLookupFailed,
			message: "DNS lookup for validation.foo.example.com failed; retry the validation",
		},
		"later hop does not exist": {
			resolver: chainErrResolver{
				chainResolver: chainResolver{"validation.foo.example.com": "a.example.net."},
				failOn:        "a.example.net",
				err:           &net.DNSError{Err: "no such host", Name: "a.example.net", IsNotFound: true},
			},
			reason:  domain.ValidationReasonCNAMEMismatch,
			message: "CNAME record validation.foo.example.com points to a.example.net; point it to eu.proxy.example.com",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			cluster, err := domain.NewValidator(test.resolver).Validate(t.Context(), "foo.example.com", accept)
			if test.cluster != "" {
				if err != nil || cluster != test.cluster {
					t.Fatalf("expect cluster %q, actual %q (err %v)", test.cluster, cluster, err)
				}
				return
			}
			var vErr *domain.ValidationError
			if !errors.As(err, &vErr) {
				t.Fatalf("expected a *domain.ValidationError, got %v", err)
			}
			if vErr.Reason != test.reason || vErr.Message != test.message {
				t.Errorf("expect %q %q, actual %q %q", test.reason, test.message, vErr.Reason, vErr.Message)
			}
		})
	}
}

func TestValidate_CNAMEChainHopLimit(t *testing.T) {
	r := chainResolver{"validation.foo.example.com": "h0.example.net."}
	for i := 0; i < 20; i++ {
		r[fmt.Sprintf("h%d.example.net", i)] = fmt.Sprintf("h%d.example.net.", i+1)
	}
	r["h20.example.net"] = "eu.proxy.example.com."

	_, err := domain.NewValidator(r).Validate(t.Context(), "foo.example.com", []string{"eu.proxy.example.com"})
	var vErr *domain.ValidationError
	if !errors.As(err, &vErr) || vErr.Reason != domain.ValidationReasonCNAMEMismatch {
		t.Fatalf("expected cname_mismatch past the hop limit, got %v", err)
	}
}
