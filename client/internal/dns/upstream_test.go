package dns

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/iface/device"
	"github.com/netbirdio/netbird/client/iface/wgaddr"
	"github.com/netbirdio/netbird/client/iface/wgbackend"
	"github.com/netbirdio/netbird/client/internal/dns/test"
)

func TestUpstreamResolver_ServeDNS(t *testing.T) {

	testCases := []struct {
		name                string
		inputMSG            *dns.Msg
		responseShouldBeNil bool
		InputServers        []string
		timeout             time.Duration
		cancelCTX           bool
		expectedAnswer      string
		acceptNXDomain      bool
	}{
		{
			name:           "Should Resolve A Record",
			inputMSG:       new(dns.Msg).SetQuestion("one.one.one.one.", dns.TypeA),
			InputServers:   []string{"8.8.8.8:53", "8.8.4.4:53"},
			timeout:        UpstreamTimeout,
			expectedAnswer: "1.1.1.1",
		},
		{
			name:           "Should Resolve If First Upstream Times Out",
			inputMSG:       new(dns.Msg).SetQuestion("one.one.one.one.", dns.TypeA),
			InputServers:   []string{"8.0.0.0:53", "8.8.4.4:53"},
			timeout:        2 * time.Second,
			expectedAnswer: "1.1.1.1",
		},
		{
			name:           "Should Not Resolve If Can't Connect To Both Servers",
			inputMSG:       new(dns.Msg).SetQuestion("one.one.one.one.", dns.TypeA),
			InputServers:   []string{"8.0.0.0:53", "8.0.0.1:53"},
			timeout:        200 * time.Millisecond,
			acceptNXDomain: true,
		},
		{
			name:                "Should Not Resolve If Parent Context Is Canceled",
			inputMSG:            new(dns.Msg).SetQuestion("one.one.one.one.", dns.TypeA),
			InputServers:        []string{"8.0.0.0:53", "8.8.4.4:53"},
			cancelCTX:           true,
			timeout:             UpstreamTimeout,
			responseShouldBeNil: true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.TODO())
			resolver, _ := newUpstreamResolver(ctx, &mockNetstackProvider{}, nil, nil, ".", false)
			// Convert test servers to netip.AddrPort
			var servers []netip.AddrPort
			for _, server := range testCase.InputServers {
				if addrPort, err := netip.ParseAddrPort(server); err == nil {
					servers = append(servers, netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port()))
				}
			}
			resolver.addRace(servers)
			resolver.upstreamTimeout = testCase.timeout
			if testCase.cancelCTX {
				cancel()
			} else {
				defer cancel()
			}

			var responseMSG *dns.Msg
			responseWriter := &test.MockResponseWriter{
				WriteMsgFunc: func(m *dns.Msg) error {
					responseMSG = m
					return nil
				},
			}

			resolver.ServeDNS(responseWriter, testCase.inputMSG)

			if responseMSG == nil {
				if testCase.responseShouldBeNil {
					return
				}
				t.Fatalf("should write a response message")
			}

			if testCase.acceptNXDomain && responseMSG.Rcode == dns.RcodeNameError {
				return
			}

			if testCase.expectedAnswer != "" {
				foundAnswer := false
				for _, answer := range responseMSG.Answer {
					if strings.Contains(answer.String(), testCase.expectedAnswer) {
						foundAnswer = true
						break
					}
				}

				if !foundAnswer {
					t.Errorf("couldn't find the required answer, %s, in the dns response", testCase.expectedAnswer)
				}
			}
		})
	}
}

type mockNetstackProvider struct{}

func (m *mockNetstackProvider) Name() string                      { return "mock" }
func (m *mockNetstackProvider) Address() wgaddr.Address           { return wgaddr.Address{} }
func (m *mockNetstackProvider) ToInterface() *net.Interface       { return nil }
func (m *mockNetstackProvider) IsUserspaceBind() bool             { return false }
func (m *mockNetstackProvider) GetFilter() device.PacketFilter    { return nil }
func (m *mockNetstackProvider) GetDevice() *device.FilteredDevice { return nil }
func (m *mockNetstackProvider) GetNet() *wgbackend.NetstackNet    { return nil }
func (m *mockNetstackProvider) GetInterfaceGUIDString() (string, error) {
	return "", nil
}

type mockUpstreamResponse struct {
	msg   *dns.Msg
	err   error
	delay time.Duration
}

type mockUpstreamResolverPerServer struct {
	responses map[string]mockUpstreamResponse
	rtt       time.Duration
}

func (c mockUpstreamResolverPerServer) exchange(ctx context.Context, upstream string, _ *dns.Msg) (*dns.Msg, time.Duration, error) {
	r, ok := c.responses[upstream]
	if !ok {
		return nil, c.rtt, fmt.Errorf("no mock response for %s", upstream)
	}
	if r.delay > 0 {
		select {
		case <-time.After(r.delay):
		case <-ctx.Done():
			return nil, c.rtt, ctx.Err()
		}
	}
	return r.msg, c.rtt, r.err
}

func TestUpstreamResolver_Failover(t *testing.T) {
	upstream1 := netip.MustParseAddrPort("192.0.2.1:53")
	upstream2 := netip.MustParseAddrPort("192.0.2.2:53")

	successAnswer := "192.0.2.100"
	timeoutErr := &net.OpError{Op: "read", Err: fmt.Errorf("i/o timeout")}

	testCases := []struct {
		name            string
		upstream1       mockUpstreamResponse
		upstream2       mockUpstreamResponse
		expectedRcode   int
		expectAnswer    bool
		expectTrySecond bool
	}{
		{
			name:            "success on first upstream",
			upstream1:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeSuccess, successAnswer)},
			upstream2:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeSuccess, successAnswer)},
			expectedRcode:   dns.RcodeSuccess,
			expectAnswer:    true,
			expectTrySecond: false,
		},
		{
			name:            "SERVFAIL from first should try second",
			upstream1:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeServerFailure, "")},
			upstream2:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeSuccess, successAnswer)},
			expectedRcode:   dns.RcodeSuccess,
			expectAnswer:    true,
			expectTrySecond: true,
		},
		{
			name:            "REFUSED from first should try second",
			upstream1:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeRefused, "")},
			upstream2:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeSuccess, successAnswer)},
			expectedRcode:   dns.RcodeSuccess,
			expectAnswer:    true,
			expectTrySecond: true,
		},
		{
			name:            "NXDOMAIN from first should NOT try second",
			upstream1:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeNameError, "")},
			upstream2:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeSuccess, successAnswer)},
			expectedRcode:   dns.RcodeNameError,
			expectAnswer:    false,
			expectTrySecond: false,
		},
		{
			name:            "timeout from first should try second",
			upstream1:       mockUpstreamResponse{err: timeoutErr},
			upstream2:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeSuccess, successAnswer)},
			expectedRcode:   dns.RcodeSuccess,
			expectAnswer:    true,
			expectTrySecond: true,
		},
		{
			name:            "no response from first should try second",
			upstream1:       mockUpstreamResponse{msg: nil},
			upstream2:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeSuccess, successAnswer)},
			expectedRcode:   dns.RcodeSuccess,
			expectAnswer:    true,
			expectTrySecond: true,
		},
		{
			name:            "both upstreams return SERVFAIL",
			upstream1:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeServerFailure, "")},
			upstream2:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeServerFailure, "")},
			expectedRcode:   dns.RcodeServerFailure,
			expectAnswer:    false,
			expectTrySecond: true,
		},
		{
			name:            "both upstreams timeout",
			upstream1:       mockUpstreamResponse{err: timeoutErr},
			upstream2:       mockUpstreamResponse{err: timeoutErr},
			expectedRcode:   dns.RcodeServerFailure,
			expectAnswer:    false,
			expectTrySecond: true,
		},
		{
			name:            "first SERVFAIL then timeout",
			upstream1:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeServerFailure, "")},
			upstream2:       mockUpstreamResponse{err: timeoutErr},
			expectedRcode:   dns.RcodeServerFailure,
			expectAnswer:    false,
			expectTrySecond: true,
		},
		{
			name:            "first timeout then SERVFAIL",
			upstream1:       mockUpstreamResponse{err: timeoutErr},
			upstream2:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeServerFailure, "")},
			expectedRcode:   dns.RcodeServerFailure,
			expectAnswer:    false,
			expectTrySecond: true,
		},
		{
			name:            "first REFUSED then SERVFAIL",
			upstream1:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeRefused, "")},
			upstream2:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeServerFailure, "")},
			expectedRcode:   dns.RcodeServerFailure,
			expectAnswer:    false,
			expectTrySecond: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var queriedUpstreams []string
			mockClient := &mockUpstreamResolverPerServer{
				responses: map[string]mockUpstreamResponse{
					upstream1.String(): tc.upstream1,
					upstream2.String(): tc.upstream2,
				},
				rtt: time.Millisecond,
			}

			trackingClient := &trackingMockClient{
				inner:            mockClient,
				queriedUpstreams: &queriedUpstreams,
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			resolver := &upstreamResolverBase{
				ctx:             ctx,
				upstreamClient:  trackingClient,
				upstreamTimeout: UpstreamTimeout,
			}
			resolver.addRace([]netip.AddrPort{upstream1, upstream2})

			var responseMSG *dns.Msg
			responseWriter := &test.MockResponseWriter{
				WriteMsgFunc: func(m *dns.Msg) error {
					responseMSG = m
					return nil
				},
			}

			inputMSG := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
			resolver.ServeDNS(responseWriter, inputMSG)

			require.NotNil(t, responseMSG, "should write a response")
			assert.Equal(t, tc.expectedRcode, responseMSG.Rcode, "unexpected rcode")

			if tc.expectAnswer {
				require.NotEmpty(t, responseMSG.Answer, "expected answer records")
				assert.Contains(t, responseMSG.Answer[0].String(), successAnswer)
			}

			if tc.expectTrySecond {
				assert.Len(t, queriedUpstreams, 2, "should have tried both upstreams")
				assert.Equal(t, upstream1.String(), queriedUpstreams[0])
				assert.Equal(t, upstream2.String(), queriedUpstreams[1])
			} else {
				assert.Len(t, queriedUpstreams, 1, "should have only tried first upstream")
				assert.Equal(t, upstream1.String(), queriedUpstreams[0])
			}
		})
	}
}

type trackingMockClient struct {
	inner            *mockUpstreamResolverPerServer
	queriedUpstreams *[]string
}

func (t *trackingMockClient) exchange(ctx context.Context, upstream string, r *dns.Msg) (*dns.Msg, time.Duration, error) {
	*t.queriedUpstreams = append(*t.queriedUpstreams, upstream)
	return t.inner.exchange(ctx, upstream, r)
}

func buildMockResponse(rcode int, answer string) *dns.Msg {
	m := new(dns.Msg)
	m.Response = true
	m.Rcode = rcode

	if rcode == dns.RcodeSuccess && answer != "" {
		m.Answer = []dns.RR{
			&dns.A{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				A: net.ParseIP(answer),
			},
		}
	}
	return m
}

func TestUpstreamResolver_SingleUpstreamFailure(t *testing.T) {
	upstream := netip.MustParseAddrPort("192.0.2.1:53")

	mockClient := &mockUpstreamResolverPerServer{
		responses: map[string]mockUpstreamResponse{
			upstream.String(): {msg: buildMockResponse(dns.RcodeServerFailure, "")},
		},
		rtt: time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	resolver := &upstreamResolverBase{
		ctx:             ctx,
		upstreamClient:  mockClient,
		upstreamTimeout: UpstreamTimeout,
	}
	resolver.addRace([]netip.AddrPort{upstream})

	var responseMSG *dns.Msg
	responseWriter := &test.MockResponseWriter{
		WriteMsgFunc: func(m *dns.Msg) error {
			responseMSG = m
			return nil
		},
	}

	inputMSG := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	resolver.ServeDNS(responseWriter, inputMSG)

	require.NotNil(t, responseMSG, "should write a response")
	assert.Equal(t, dns.RcodeServerFailure, responseMSG.Rcode, "single upstream SERVFAIL should return SERVFAIL")
}

// TestUpstreamResolver_RaceAcrossGroups covers two nameserver groups
// configured for the same domain, with one broken group. The merge+race
// path should answer as fast as the working group and not pay the timeout
// of the broken one on every query.
func TestUpstreamResolver_RaceAcrossGroups(t *testing.T) {
	broken := netip.MustParseAddrPort("192.0.2.1:53")
	working := netip.MustParseAddrPort("192.0.2.2:53")
	successAnswer := "192.0.2.100"
	timeoutErr := &net.OpError{Op: "read", Err: fmt.Errorf("i/o timeout")}

	mockClient := &mockUpstreamResolverPerServer{
		responses: map[string]mockUpstreamResponse{
			// Force the broken upstream to only unblock via timeout /
			// cancellation so the assertion below can't pass if races
			// were run serially.
			broken.String():  {err: timeoutErr, delay: 500 * time.Millisecond},
			working.String(): {msg: buildMockResponse(dns.RcodeSuccess, successAnswer)},
		},
		rtt: time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	resolver := &upstreamResolverBase{
		ctx:             ctx,
		upstreamClient:  mockClient,
		upstreamTimeout: 250 * time.Millisecond,
	}
	resolver.addRace([]netip.AddrPort{broken})
	resolver.addRace([]netip.AddrPort{working})

	var responseMSG *dns.Msg
	responseWriter := &test.MockResponseWriter{
		WriteMsgFunc: func(m *dns.Msg) error {
			responseMSG = m
			return nil
		},
	}

	inputMSG := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	start := time.Now()
	resolver.ServeDNS(responseWriter, inputMSG)
	elapsed := time.Since(start)

	require.NotNil(t, responseMSG, "should write a response")
	assert.Equal(t, dns.RcodeSuccess, responseMSG.Rcode)
	require.NotEmpty(t, responseMSG.Answer)
	assert.Contains(t, responseMSG.Answer[0].String(), successAnswer)
	// Working group answers in a single RTT; the broken group's
	// timeout (100ms) must not block the response.
	assert.Less(t, elapsed, 100*time.Millisecond, "race must not wait for broken group's timeout")
}

// TestUpstreamResolver_AllGroupsFail checks that when every group fails the
// resolver returns SERVFAIL rather than leaking a partial response.
func TestUpstreamResolver_AllGroupsFail(t *testing.T) {
	a := netip.MustParseAddrPort("192.0.2.1:53")
	b := netip.MustParseAddrPort("192.0.2.2:53")

	mockClient := &mockUpstreamResolverPerServer{
		responses: map[string]mockUpstreamResponse{
			a.String(): {msg: buildMockResponse(dns.RcodeServerFailure, "")},
			b.String(): {msg: buildMockResponse(dns.RcodeServerFailure, "")},
		},
		rtt: time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	resolver := &upstreamResolverBase{
		ctx:             ctx,
		upstreamClient:  mockClient,
		upstreamTimeout: UpstreamTimeout,
	}
	resolver.addRace([]netip.AddrPort{a})
	resolver.addRace([]netip.AddrPort{b})

	var responseMSG *dns.Msg
	responseWriter := &test.MockResponseWriter{
		WriteMsgFunc: func(m *dns.Msg) error {
			responseMSG = m
			return nil
		},
	}

	resolver.ServeDNS(responseWriter, new(dns.Msg).SetQuestion("example.com.", dns.TypeA))
	require.NotNil(t, responseMSG)
	assert.Equal(t, dns.RcodeServerFailure, responseMSG.Rcode)
}

// TestUpstreamResolver_HealthTracking verifies that query-path results are
// recorded into per-upstream health, which is what projects back to
// NSGroupState for status reporting.
func TestUpstreamResolver_HealthTracking(t *testing.T) {
	ok := netip.MustParseAddrPort("192.0.2.10:53")
	bad := netip.MustParseAddrPort("192.0.2.11:53")

	mockClient := &mockUpstreamResolverPerServer{
		responses: map[string]mockUpstreamResponse{
			ok.String():  {msg: buildMockResponse(dns.RcodeSuccess, "192.0.2.100")},
			bad.String(): {msg: buildMockResponse(dns.RcodeServerFailure, "")},
		},
		rtt: time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	resolver := &upstreamResolverBase{
		ctx:             ctx,
		upstreamClient:  mockClient,
		upstreamTimeout: UpstreamTimeout,
	}
	resolver.addRace([]netip.AddrPort{ok, bad})

	responseWriter := &test.MockResponseWriter{WriteMsgFunc: func(m *dns.Msg) error { return nil }}
	resolver.ServeDNS(responseWriter, new(dns.Msg).SetQuestion("example.com.", dns.TypeA))

	health := resolver.UpstreamHealth()
	require.Contains(t, health, ok)
	assert.False(t, health[ok].LastOk.IsZero(), "ok upstream should have LastOk set")
	assert.Empty(t, health[ok].LastErr)

	// bad upstream was never tried because ok answered first; its health
	// should remain unset.
	assert.NotContains(t, health, bad, "sibling upstream should not be queried when primary answers")
}

// TestUpstreamResolver_HealthTracking_ResponseMeansReachable verifies that an
// upstream which answers with SERVFAIL or REFUSED is recorded as healthy:
// those are per-question outcomes from a reachable server and must not mark
// the upstream unhealthy. Only transport failures (timeouts) do.
func TestUpstreamResolver_HealthTracking_ResponseMeansReachable(t *testing.T) {
	a := netip.MustParseAddrPort("192.0.2.10:53")
	b := netip.MustParseAddrPort("192.0.2.11:53")
	timeoutErr := &net.OpError{Op: "read", Err: fmt.Errorf("i/o timeout")}

	tests := []struct {
		name        string
		respA       mockUpstreamResponse
		respB       mockUpstreamResponse
		wantHealthy bool
	}{
		{
			name:        "both SERVFAIL are reachable",
			respA:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeServerFailure, "")},
			respB:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeServerFailure, "")},
			wantHealthy: true,
		},
		{
			name:        "both REFUSED are reachable",
			respA:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeRefused, "")},
			respB:       mockUpstreamResponse{msg: buildMockResponse(dns.RcodeRefused, "")},
			wantHealthy: true,
		},
		{
			name:        "timeout marks unhealthy",
			respA:       mockUpstreamResponse{err: timeoutErr},
			respB:       mockUpstreamResponse{err: timeoutErr},
			wantHealthy: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mockClient := &mockUpstreamResolverPerServer{
				responses: map[string]mockUpstreamResponse{
					a.String(): tc.respA,
					b.String(): tc.respB,
				},
				rtt: time.Millisecond,
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			resolver := &upstreamResolverBase{
				ctx:             ctx,
				upstreamClient:  mockClient,
				upstreamTimeout: UpstreamTimeout,
			}
			resolver.addRace([]netip.AddrPort{a, b})

			responseWriter := &test.MockResponseWriter{WriteMsgFunc: func(m *dns.Msg) error { return nil }}
			resolver.ServeDNS(responseWriter, new(dns.Msg).SetQuestion("example.com.", dns.TypeA))

			health := resolver.UpstreamHealth()
			require.Contains(t, health, a, "primary upstream should have a health record")
			if tc.wantHealthy {
				assert.False(t, health[a].LastOk.IsZero(), "responding upstream should have LastOk set")
				assert.True(t, health[a].LastFail.IsZero(), "responding upstream should not be marked failed")
				assert.Empty(t, health[a].LastErr, "responding upstream should have no error")
			} else {
				assert.False(t, health[a].LastFail.IsZero(), "timed-out upstream should be marked failed")
				assert.NotEmpty(t, health[a].LastErr, "timed-out upstream should record an error")
			}
		})
	}
}

func TestFormatFailures(t *testing.T) {
	testCases := []struct {
		name     string
		failures []upstreamFailure
		expected string
	}{
		{
			name:     "empty slice",
			failures: []upstreamFailure{},
			expected: "",
		},
		{
			name: "single failure",
			failures: []upstreamFailure{
				{upstream: netip.MustParseAddrPort("8.8.8.8:53"), reason: "SERVFAIL"},
			},
			expected: "8.8.8.8:53=SERVFAIL",
		},
		{
			name: "multiple failures",
			failures: []upstreamFailure{
				{upstream: netip.MustParseAddrPort("8.8.8.8:53"), reason: "SERVFAIL"},
				{upstream: netip.MustParseAddrPort("8.8.4.4:53"), reason: "timeout after 2s"},
			},
			expected: "8.8.8.8:53=SERVFAIL, 8.8.4.4:53=timeout after 2s",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := formatFailures(tc.failures)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestDNSProtocolContext(t *testing.T) {
	t.Run("roundtrip udp", func(t *testing.T) {
		ctx := contextWithDNSProtocol(context.Background(), protoUDP)
		assert.Equal(t, protoUDP, dnsProtocolFromContext(ctx))
	})

	t.Run("roundtrip tcp", func(t *testing.T) {
		ctx := contextWithDNSProtocol(context.Background(), protoTCP)
		assert.Equal(t, protoTCP, dnsProtocolFromContext(ctx))
	})

	t.Run("missing returns empty", func(t *testing.T) {
		assert.Equal(t, "", dnsProtocolFromContext(context.Background()))
	})
}

func TestExchangeWithFallback_TCPContext(t *testing.T) {
	// Start a local DNS server that responds on TCP only
	tcpHandler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("10.0.0.1"),
		})
		if err := w.WriteMsg(m); err != nil {
			t.Logf("write msg: %v", err)
		}
	})

	tcpServer := &dns.Server{
		Addr:    "127.0.0.1:0",
		Net:     "tcp",
		Handler: tcpHandler,
	}

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	tcpServer.Listener = tcpLn

	go func() {
		if err := tcpServer.ActivateAndServe(); err != nil {
			t.Logf("tcp server: %v", err)
		}
	}()
	defer func() {
		_ = tcpServer.Shutdown()
	}()

	upstream := tcpLn.Addr().String()

	// With TCP context, should connect directly via TCP without trying UDP
	ctx := contextWithDNSProtocol(context.Background(), protoTCP)
	client := &dns.Client{Timeout: 2 * time.Second}
	r := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)

	rm, _, err := ExchangeWithFallback(ctx, client, r, upstream)
	require.NoError(t, err)
	require.NotNil(t, rm)
	require.NotEmpty(t, rm.Answer)
	assert.Contains(t, rm.Answer[0].String(), "10.0.0.1")
}

func TestExchangeWithFallback_UDPFallbackToTCP(t *testing.T) {
	// UDP handler returns a truncated response to trigger TCP retry.
	udpHandler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Truncated = true
		if err := w.WriteMsg(m); err != nil {
			t.Logf("write msg: %v", err)
		}
	})

	// TCP handler returns the full answer.
	tcpHandler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("10.0.0.3"),
		})
		if err := w.WriteMsg(m); err != nil {
			t.Logf("write msg: %v", err)
		}
	})

	udpPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := udpPC.LocalAddr().String()

	udpServer := &dns.Server{
		PacketConn: udpPC,
		Net:        "udp",
		Handler:    udpHandler,
	}

	tcpLn, err := net.Listen("tcp", addr)
	require.NoError(t, err)

	tcpServer := &dns.Server{
		Listener: tcpLn,
		Net:      "tcp",
		Handler:  tcpHandler,
	}

	go func() {
		if err := udpServer.ActivateAndServe(); err != nil {
			t.Logf("udp server: %v", err)
		}
	}()
	go func() {
		if err := tcpServer.ActivateAndServe(); err != nil {
			t.Logf("tcp server: %v", err)
		}
	}()
	defer func() {
		_ = udpServer.Shutdown()
		_ = tcpServer.Shutdown()
	}()

	ctx := context.Background()
	client := &dns.Client{Timeout: 2 * time.Second}
	r := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)

	rm, _, err := ExchangeWithFallback(ctx, client, r, addr)
	require.NoError(t, err, "should fall back to TCP after truncated UDP response")
	require.NotNil(t, rm)
	require.NotEmpty(t, rm.Answer, "TCP response should contain the full answer")
	assert.Contains(t, rm.Answer[0].String(), "10.0.0.3")
	assert.False(t, rm.Truncated, "TCP response should not be truncated")
}

func TestExchangeWithFallback_TCPContextSkipsUDP(t *testing.T) {
	// Start only a TCP server (no UDP). With TCP context it should succeed.
	tcpHandler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("10.0.0.2"),
		})
		if err := w.WriteMsg(m); err != nil {
			t.Logf("write msg: %v", err)
		}
	})

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	tcpServer := &dns.Server{
		Listener: tcpLn,
		Net:      "tcp",
		Handler:  tcpHandler,
	}

	go func() {
		if err := tcpServer.ActivateAndServe(); err != nil {
			t.Logf("tcp server: %v", err)
		}
	}()
	defer func() {
		_ = tcpServer.Shutdown()
	}()

	upstream := tcpLn.Addr().String()

	// TCP context: should skip UDP entirely and go directly to TCP
	ctx := contextWithDNSProtocol(context.Background(), protoTCP)
	client := &dns.Client{Timeout: 2 * time.Second}
	r := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)

	rm, _, err := ExchangeWithFallback(ctx, client, r, upstream)
	require.NoError(t, err)
	require.NotNil(t, rm)
	require.NotEmpty(t, rm.Answer)
	assert.Contains(t, rm.Answer[0].String(), "10.0.0.2")

	// Without TCP context, trying to reach a TCP-only server via UDP should fail
	ctx2 := context.Background()
	client2 := &dns.Client{Timeout: 500 * time.Millisecond}
	_, _, err = ExchangeWithFallback(ctx2, client2, r, upstream)
	assert.Error(t, err, "should fail when no UDP server and no TCP context")
}

func TestExchangeWithFallback_EDNS0Capped(t *testing.T) {
	// Verify that a client EDNS0 larger than our MTU-derived limit gets
	// capped in the outgoing request so the upstream doesn't send a
	// response larger than our read buffer.
	var receivedUDPSize atomic.Uint32
	udpHandler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if opt := r.IsEdns0(); opt != nil {
			receivedUDPSize.Store(uint32(opt.UDPSize()))
		}
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("10.0.0.1"),
		})
		if err := w.WriteMsg(m); err != nil {
			t.Logf("write msg: %v", err)
		}
	})

	udpPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := udpPC.LocalAddr().String()

	udpServer := &dns.Server{PacketConn: udpPC, Net: "udp", Handler: udpHandler}
	go func() { _ = udpServer.ActivateAndServe() }()
	t.Cleanup(func() { _ = udpServer.Shutdown() })

	ctx := context.Background()
	client := &dns.Client{Timeout: 2 * time.Second}
	r := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	r.SetEdns0(4096, false)

	rm, _, err := ExchangeWithFallback(ctx, client, r, addr)
	require.NoError(t, err)
	require.NotNil(t, rm)

	expectedMax := uint16(currentMTU - ipUDPHeaderSize)
	assert.Equal(t, expectedMax, uint16(receivedUDPSize.Load()),
		"upstream should see capped EDNS0, not the client's 4096")
}

func TestExchangeWithFallback_TCPTruncatesToClientSize(t *testing.T) {
	// When the client advertises a large EDNS0 (4096) and the upstream
	// truncates, the TCP response should NOT be truncated since the full
	// answer fits within the client's original buffer.
	udpHandler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Truncated = true
		if err := w.WriteMsg(m); err != nil {
			t.Logf("write msg: %v", err)
		}
	})

	tcpHandler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		// Add enough records to exceed MTU but fit within 4096
		for i := range 20 {
			m.Answer = append(m.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
				Txt: []string{fmt.Sprintf("record-%d-padding-data-to-make-it-longer", i)},
			})
		}
		if err := w.WriteMsg(m); err != nil {
			t.Logf("write msg: %v", err)
		}
	})

	udpPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := udpPC.LocalAddr().String()

	udpServer := &dns.Server{PacketConn: udpPC, Net: "udp", Handler: udpHandler}
	tcpLn, err := net.Listen("tcp", addr)
	require.NoError(t, err)
	tcpServer := &dns.Server{Listener: tcpLn, Net: "tcp", Handler: tcpHandler}

	go func() { _ = udpServer.ActivateAndServe() }()
	go func() { _ = tcpServer.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = udpServer.Shutdown()
		_ = tcpServer.Shutdown()
	})

	ctx := context.Background()
	client := &dns.Client{Timeout: 2 * time.Second}

	// Client with large buffer: should get all records without truncation
	r := new(dns.Msg).SetQuestion("example.com.", dns.TypeTXT)
	r.SetEdns0(4096, false)

	rm, _, err := ExchangeWithFallback(ctx, client, r, addr)
	require.NoError(t, err)
	require.NotNil(t, rm)
	assert.Len(t, rm.Answer, 20, "large EDNS0 client should get all records")
	assert.False(t, rm.Truncated, "response should not be truncated for large buffer client")

	// Client with small buffer: should get truncated response
	r2 := new(dns.Msg).SetQuestion("example.com.", dns.TypeTXT)
	r2.SetEdns0(512, false)

	rm2, _, err := ExchangeWithFallback(ctx, &dns.Client{Timeout: 2 * time.Second}, r2, addr)
	require.NoError(t, err)
	require.NotNil(t, rm2)
	assert.Less(t, len(rm2.Answer), 20, "small EDNS0 client should get fewer records")
	assert.True(t, rm2.Truncated, "response should be truncated for small buffer client")
}

func msgWithEDE(rcode int, codes ...uint16) *dns.Msg {
	m := new(dns.Msg)
	m.Response = true
	m.Rcode = rcode
	if len(codes) == 0 {
		return m
	}
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.SetUDPSize(dns.MinMsgSize)
	for _, c := range codes {
		opt.Option = append(opt.Option, &dns.EDNS0_EDE{InfoCode: c})
	}
	m.Extra = append(m.Extra, opt)
	return m
}

func TestNonRetryableEDE(t *testing.T) {
	tests := []struct {
		name     string
		msg      *dns.Msg
		wantOK   bool
		wantCode uint16
	}{
		{name: "no edns0", msg: msgWithEDE(dns.RcodeServerFailure)},
		{
			name: "opt without ede",
			msg: func() *dns.Msg {
				m := msgWithEDE(dns.RcodeServerFailure)
				opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
				opt.Option = append(opt.Option, &dns.EDNS0_NSID{Code: dns.EDNS0NSID})
				m.Extra = []dns.RR{opt}
				return m
			}(),
		},
		{name: "ede dnsbogus", msg: msgWithEDE(dns.RcodeServerFailure, dns.ExtendedErrorCodeDNSBogus), wantOK: true, wantCode: dns.ExtendedErrorCodeDNSBogus},
		{name: "ede signature expired", msg: msgWithEDE(dns.RcodeServerFailure, dns.ExtendedErrorCodeSignatureExpired), wantOK: true, wantCode: dns.ExtendedErrorCodeSignatureExpired},
		{name: "ede blocked", msg: msgWithEDE(dns.RcodeServerFailure, dns.ExtendedErrorCodeBlocked), wantOK: true, wantCode: dns.ExtendedErrorCodeBlocked},
		{name: "ede censored", msg: msgWithEDE(dns.RcodeServerFailure, dns.ExtendedErrorCodeCensored), wantOK: true, wantCode: dns.ExtendedErrorCodeCensored},
		{name: "ede filtered", msg: msgWithEDE(dns.RcodeServerFailure, dns.ExtendedErrorCodeFiltered), wantOK: true, wantCode: dns.ExtendedErrorCodeFiltered},
		{name: "ede prohibited retryable", msg: msgWithEDE(dns.RcodeRefused, dns.ExtendedErrorCodeProhibited)},
		{
			name:     "prohibited with blocked stays final",
			msg:      msgWithEDE(dns.RcodeRefused, dns.ExtendedErrorCodeProhibited, dns.ExtendedErrorCodeBlocked),
			wantOK:   true,
			wantCode: dns.ExtendedErrorCodeBlocked,
		},
		{name: "ede cached error retryable", msg: msgWithEDE(dns.RcodeServerFailure, dns.ExtendedErrorCodeCachedError)},
		{name: "ede network error retryable", msg: msgWithEDE(dns.RcodeServerFailure, dns.ExtendedErrorCodeNetworkError)},
		{name: "ede not ready retryable", msg: msgWithEDE(dns.RcodeServerFailure, dns.ExtendedErrorCodeNotReady)},
		{
			name:     "first non-retryable wins",
			msg:      msgWithEDE(dns.RcodeServerFailure, dns.ExtendedErrorCodeNetworkError, dns.ExtendedErrorCodeDNSBogus),
			wantOK:   true,
			wantCode: dns.ExtendedErrorCodeDNSBogus,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, ok := nonRetryableEDE(tc.msg)
			assert.Equal(t, tc.wantOK, ok, "ok should match")
			if tc.wantOK {
				assert.Equal(t, tc.wantCode, code, "code should match")
			}
		})
	}
}

func TestEDEName(t *testing.T) {
	assert.Equal(t, "DNSSEC Bogus", edeName(dns.ExtendedErrorCodeDNSBogus))
	assert.Equal(t, "Signature Expired", edeName(dns.ExtendedErrorCodeSignatureExpired))
	assert.Equal(t, "EDE 9999", edeName(9999), "unknown code falls back to numeric")
}

func TestUpstreamResolver_NonRetryableEDEShortCircuits(t *testing.T) {
	upstream1 := netip.MustParseAddrPort("192.0.2.1:53")
	upstream2 := netip.MustParseAddrPort("192.0.2.2:53")

	servfailWithEDE := msgWithEDE(dns.RcodeServerFailure, dns.ExtendedErrorCodeDNSBogus)
	successResp := buildMockResponse(dns.RcodeSuccess, "192.0.2.100")

	var queried []string
	tracking := &trackingMockClient{
		inner: &mockUpstreamResolverPerServer{
			responses: map[string]mockUpstreamResponse{
				upstream1.String(): {msg: servfailWithEDE},
				upstream2.String(): {msg: successResp},
			},
			rtt: time.Millisecond,
		},
		queriedUpstreams: &queried,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	resolver := &upstreamResolverBase{
		ctx:             ctx,
		upstreamClient:  tracking,
		upstreamServers: []upstreamRace{{upstream1, upstream2}},
		upstreamTimeout: UpstreamTimeout,
	}

	var written *dns.Msg
	w := &test.MockResponseWriter{
		WriteMsgFunc: func(m *dns.Msg) error {
			written = m
			return nil
		},
	}

	// Client query without EDNS0 must not see an OPT in the response.
	q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	resolver.ServeDNS(w, q)

	require.NotNil(t, written, "response must be written")
	assert.Equal(t, dns.RcodeServerFailure, written.Rcode, "SERVFAIL must propagate")
	assert.Len(t, queried, 1, "only first upstream should be queried")
	assert.Equal(t, upstream1.String(), queried[0])
	for _, rr := range written.Extra {
		_, isOPT := rr.(*dns.OPT)
		assert.False(t, isOPT, "synthetic OPT must not leak to a non-EDNS0 client")
	}
}

// TestUpstreamResolver_ProhibitedFailsOver covers one race of two upstreams
// where the first answers with an EDE. Prohibited refuses the client, not the
// name, so the next upstream is asked; a block on the name stays final.
func TestUpstreamResolver_ProhibitedFailsOver(t *testing.T) {
	upstreamA := netip.MustParseAddrPort("192.0.2.1:53")
	upstreamB := netip.MustParseAddrPort("192.0.2.2:53")
	answerB := "192.0.2.101"

	tests := []struct {
		name        string
		responses   map[string]mockUpstreamResponse
		wantRcode   int
		wantAnswer  string
		wantQueried []string
	}{
		{
			name: "prohibited then answer",
			responses: map[string]mockUpstreamResponse{
				upstreamA.String(): {msg: msgWithEDE(dns.RcodeRefused, dns.ExtendedErrorCodeProhibited)},
				upstreamB.String(): {msg: buildMockResponse(dns.RcodeSuccess, answerB)},
			},
			wantRcode:   dns.RcodeSuccess,
			wantAnswer:  answerB,
			wantQueried: []string{upstreamA.String(), upstreamB.String()},
		},
		{
			name: "all prohibited",
			responses: map[string]mockUpstreamResponse{
				upstreamA.String(): {msg: msgWithEDE(dns.RcodeRefused, dns.ExtendedErrorCodeProhibited)},
				upstreamB.String(): {msg: msgWithEDE(dns.RcodeRefused, dns.ExtendedErrorCodeProhibited)},
			},
			wantRcode:   dns.RcodeServerFailure,
			wantQueried: []string{upstreamA.String(), upstreamB.String()},
		},
		{
			name: "censored stays final",
			responses: map[string]mockUpstreamResponse{
				upstreamA.String(): {msg: msgWithEDE(dns.RcodeRefused, dns.ExtendedErrorCodeCensored)},
				upstreamB.String(): {msg: buildMockResponse(dns.RcodeSuccess, answerB)},
			},
			wantRcode:   dns.RcodeRefused,
			wantQueried: []string{upstreamA.String()},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var queried []string
			tracking := &trackingMockClient{
				inner: &mockUpstreamResolverPerServer{
					responses: tc.responses,
					rtt:       time.Millisecond,
				},
				queriedUpstreams: &queried,
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			resolver := &upstreamResolverBase{
				ctx:             ctx,
				upstreamClient:  tracking,
				upstreamTimeout: UpstreamTimeout,
			}
			resolver.addRace([]netip.AddrPort{upstreamA, upstreamB})

			var written *dns.Msg
			w := &test.MockResponseWriter{
				WriteMsgFunc: func(m *dns.Msg) error {
					written = m
					return nil
				},
			}

			resolver.ServeDNS(w, new(dns.Msg).SetQuestion("example.com.", dns.TypeA))

			require.NotNil(t, written, "response must be written")
			assert.Equal(t, dns.RcodeToString[tc.wantRcode], dns.RcodeToString[written.Rcode], "rcode")
			assert.Equal(t, tc.wantQueried, queried, "queried upstreams")
			if tc.wantAnswer != "" {
				require.NotEmpty(t, written.Answer, "answer section")
				assert.Contains(t, written.Answer[0].String(), tc.wantAnswer, "answer from the second upstream")
			}
		})
	}
}

// TestUpstreamResolver_ProhibitedLosesRaceAcrossGroups covers two parallel
// races: a fast Prohibited refusal from one must not win over a slower answer
// from the other.
func TestUpstreamResolver_ProhibitedLosesRaceAcrossGroups(t *testing.T) {
	refusing := netip.MustParseAddrPort("192.0.2.1:53")
	answering := netip.MustParseAddrPort("192.0.2.2:53")
	answer := "192.0.2.100"

	mockClient := &mockUpstreamResolverPerServer{
		responses: map[string]mockUpstreamResponse{
			refusing.String():  {msg: msgWithEDE(dns.RcodeRefused, dns.ExtendedErrorCodeProhibited)},
			answering.String(): {msg: buildMockResponse(dns.RcodeSuccess, answer), delay: 50 * time.Millisecond},
		},
		rtt: time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	resolver := &upstreamResolverBase{
		ctx:             ctx,
		upstreamClient:  mockClient,
		upstreamTimeout: UpstreamTimeout,
	}
	resolver.addRace([]netip.AddrPort{refusing})
	resolver.addRace([]netip.AddrPort{answering})

	var written *dns.Msg
	w := &test.MockResponseWriter{
		WriteMsgFunc: func(m *dns.Msg) error {
			written = m
			return nil
		},
	}

	resolver.ServeDNS(w, new(dns.Msg).SetQuestion("example.com.", dns.TypeA))

	require.NotNil(t, written, "response must be written")
	assert.Equal(t, dns.RcodeToString[dns.RcodeSuccess], dns.RcodeToString[written.Rcode], "rcode")
	require.NotEmpty(t, written.Answer, "answer section")
	assert.Contains(t, written.Answer[0].String(), answer, "answer from the slower race")
}

// TestUpstreamResolver_StaggeredRace covers a group of two upstreams on a slow
// link. The primary keeps waiting after the secondary starts, so a reply that
// arrives later than the per-upstream share of the budget is still used.
func TestUpstreamResolver_StaggeredRace(t *testing.T) {
	primary := netip.MustParseAddrPort("192.0.2.20:53")
	secondary := netip.MustParseAddrPort("192.0.2.21:53")
	never := 30 * time.Second

	testCases := []struct {
		name           string
		primary        mockUpstreamResponse
		secondary      mockUpstreamResponse
		expectedRcode  int
		expectedAnswer string
		minElapsed     time.Duration
		maxElapsed     time.Duration
		expectFailed   []netip.AddrPort
		expectNotFail  []netip.AddrPort
	}{
		{
			// RTT above the 2.5s share but inside the 5s budget, as seen on a
			// cellular link with about 4s RTT through an exit node.
			name:           "slow primary answers after secondary started",
			primary:        mockUpstreamResponse{msg: buildMockResponse(dns.RcodeSuccess, "192.0.2.100"), delay: 3500 * time.Millisecond},
			secondary:      mockUpstreamResponse{msg: buildMockResponse(dns.RcodeSuccess, "192.0.2.101"), delay: never},
			expectedRcode:  dns.RcodeSuccess,
			expectedAnswer: "192.0.2.100",
			minElapsed:     3400 * time.Millisecond,
			maxElapsed:     4500 * time.Millisecond,
			expectNotFail:  []netip.AddrPort{primary, secondary},
		},
		{
			name:           "silent primary, secondary answers once started",
			primary:        mockUpstreamResponse{msg: buildMockResponse(dns.RcodeSuccess, "192.0.2.100"), delay: never},
			secondary:      mockUpstreamResponse{msg: buildMockResponse(dns.RcodeSuccess, "192.0.2.101")},
			expectedRcode:  dns.RcodeSuccess,
			expectedAnswer: "192.0.2.101",
			minElapsed:     2400 * time.Millisecond,
			maxElapsed:     3500 * time.Millisecond,
			expectNotFail:  []netip.AddrPort{primary, secondary},
		},
		{
			name:           "SERVFAIL from primary starts secondary at once",
			primary:        mockUpstreamResponse{msg: buildMockResponse(dns.RcodeServerFailure, "")},
			secondary:      mockUpstreamResponse{msg: buildMockResponse(dns.RcodeSuccess, "192.0.2.101")},
			expectedRcode:  dns.RcodeSuccess,
			expectedAnswer: "192.0.2.101",
			maxElapsed:     time.Second,
		},
		{
			name:          "both silent fail within the race budget",
			primary:       mockUpstreamResponse{delay: never},
			secondary:     mockUpstreamResponse{delay: never},
			expectedRcode: dns.RcodeServerFailure,
			minElapsed:    4900 * time.Millisecond,
			maxElapsed:    6 * time.Second,
			expectFailed:  []netip.AddrPort{primary, secondary},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mockClient := &mockUpstreamResolverPerServer{
				responses: map[string]mockUpstreamResponse{
					primary.String():   tc.primary,
					secondary.String(): tc.secondary,
				},
				rtt: time.Millisecond,
			}

			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)

			resolver := &upstreamResolverBase{
				ctx:             ctx,
				upstreamClient:  mockClient,
				upstreamTimeout: UpstreamTimeout,
			}
			resolver.addRace([]netip.AddrPort{primary, secondary})

			var responseMSG *dns.Msg
			responseWriter := &test.MockResponseWriter{
				WriteMsgFunc: func(m *dns.Msg) error {
					responseMSG = m
					return nil
				},
			}

			start := time.Now()
			resolver.ServeDNS(responseWriter, new(dns.Msg).SetQuestion("example.com.", dns.TypeA))
			elapsed := time.Since(start)

			require.NotNil(t, responseMSG, "should write a response")
			assert.Equal(t, tc.expectedRcode, responseMSG.Rcode, "unexpected rcode")
			if tc.expectedAnswer != "" {
				require.NotEmpty(t, responseMSG.Answer, "expected answer records")
				assert.Contains(t, responseMSG.Answer[0].String(), tc.expectedAnswer, "answer from wrong upstream")
			}
			assert.GreaterOrEqual(t, elapsed, tc.minElapsed, "answered too early")
			assert.LessOrEqual(t, elapsed, tc.maxElapsed, "answered too late")

			health := resolver.UpstreamHealth()
			for _, addr := range tc.expectFailed {
				assert.NotEmpty(t, health[addr].LastErr, "%s should be marked failed", addr)
			}
			for _, addr := range tc.expectNotFail {
				assert.Empty(t, health[addr].LastErr, "%s should not be marked failed", addr)
			}
		})
	}
}

// TestUpstreamResolver_StaggeredRaceReportsSilentPrimary checks that a primary
// still waiting when the secondary wins is reported, so the log keeps the hint
// that the primary is dead.
func TestUpstreamResolver_StaggeredRaceReportsSilentPrimary(t *testing.T) {
	t.Parallel()

	primary := netip.MustParseAddrPort("192.0.2.20:53")
	secondary := netip.MustParseAddrPort("192.0.2.21:53")

	mockClient := &mockUpstreamResolverPerServer{
		responses: map[string]mockUpstreamResponse{
			primary.String():   {msg: buildMockResponse(dns.RcodeSuccess, "192.0.2.100"), delay: 30 * time.Second},
			secondary.String(): {msg: buildMockResponse(dns.RcodeSuccess, "192.0.2.101")},
		},
		rtt: time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	resolver := &upstreamResolverBase{
		ctx:             ctx,
		upstreamClient:  mockClient,
		upstreamTimeout: UpstreamTimeout,
	}

	req := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	res := resolver.tryRace(ctx, req, upstreamRace{primary, secondary})

	require.NotNil(t, res.msg, "secondary should answer")
	assert.Equal(t, secondary, res.upstream, "answer from wrong upstream")
	require.Len(t, res.failures, 1, "only the silent primary should be reported")
	assert.Equal(t, primary, res.failures[0].upstream, "reported upstream")
	assert.Contains(t, res.failures[0].reason, "no reply after", "reported reason")
}

func TestUpstreamResolver_DemotesBadUpstream(t *testing.T) {
	first := netip.MustParseAddrPort("192.0.2.30:53")
	second := netip.MustParseAddrPort("192.0.2.31:53")
	answer := mockUpstreamResponse{msg: buildMockResponse(dns.RcodeSuccess, "192.0.2.101")}
	prohibited := mockUpstreamResponse{msg: msgWithEDE(dns.RcodeRefused, dns.ExtendedErrorCodeProhibited)}
	bothAsked := []string{first.String(), second.String()}

	tests := []struct {
		name      string
		first     mockUpstreamResponse
		second    mockUpstreamResponse
		wantRcode int
		wantNext  []string
	}{
		{
			name:     "prohibited first is tried last",
			first:    prohibited,
			second:   answer,
			wantNext: []string{second.String()},
		},
		{
			name:     "unreachable first is tried last",
			first:    mockUpstreamResponse{err: &net.OpError{Op: "read", Err: fmt.Errorf("network is unreachable")}},
			second:   answer,
			wantNext: []string{second.String()},
		},
		{
			name:     "refused without ede keeps the order",
			first:    mockUpstreamResponse{msg: buildMockResponse(dns.RcodeRefused, "")},
			second:   answer,
			wantNext: bothAsked,
		},
		{
			name:     "servfail keeps the order",
			first:    mockUpstreamResponse{msg: buildMockResponse(dns.RcodeServerFailure, "")},
			second:   answer,
			wantNext: bothAsked,
		},
		{
			name:      "no answer from any upstream keeps the order",
			first:     prohibited,
			second:    prohibited,
			wantRcode: dns.RcodeServerFailure,
			wantNext:  bothAsked,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var queried []string
			tracking := &trackingMockClient{
				inner: &mockUpstreamResolverPerServer{
					responses: map[string]mockUpstreamResponse{
						first.String():  tc.first,
						second.String(): tc.second,
					},
					rtt: time.Millisecond,
				},
				queriedUpstreams: &queried,
			}

			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)

			resolver := &upstreamResolverBase{
				ctx:             ctx,
				upstreamClient:  tracking,
				upstreamTimeout: UpstreamTimeout,
			}
			resolver.addRace([]netip.AddrPort{first, second})

			written := serveExampleQuery(resolver)
			require.NotNil(t, written, "first response must be written")
			assert.Equal(t, dns.RcodeToString[tc.wantRcode], dns.RcodeToString[written.Rcode], "first rcode")
			assert.Equal(t, bothAsked, queried, "upstreams asked by the first query")

			queried = nil
			written = serveExampleQuery(resolver)
			require.NotNil(t, written, "second response must be written")
			assert.Equal(t, dns.RcodeToString[tc.wantRcode], dns.RcodeToString[written.Rcode], "second rcode")
			assert.Equal(t, tc.wantNext, queried, "upstreams asked by the second query")
		})
	}
}

func TestUpstreamResolver_DemotedUpstreamReturnsWhenOthersFail(t *testing.T) {
	a := netip.MustParseAddrPort("192.0.2.30:53")
	b := netip.MustParseAddrPort("192.0.2.31:53")
	c := netip.MustParseAddrPort("192.0.2.32:53")
	answer := mockUpstreamResponse{msg: buildMockResponse(dns.RcodeSuccess, "192.0.2.101")}
	prohibited := mockUpstreamResponse{msg: msgWithEDE(dns.RcodeRefused, dns.ExtendedErrorCodeProhibited)}
	onlyThirdAnswers := map[string]mockUpstreamResponse{a.String(): prohibited, b.String(): prohibited, c.String(): answer}
	thirdRefuses := map[string]mockUpstreamResponse{a.String(): answer, b.String(): answer, c.String(): prohibited}

	steps := []struct {
		name        string
		responses   map[string]mockUpstreamResponse
		wantQueried []string
	}{
		{
			name:        "first two refuse",
			responses:   onlyThirdAnswers,
			wantQueried: []string{a.String(), b.String(), c.String()},
		},
		{
			name:        "third is asked first",
			responses:   onlyThirdAnswers,
			wantQueried: []string{c.String()},
		},
		{
			name:        "third refuses and the oldest demoted is next",
			responses:   thirdRefuses,
			wantQueried: []string{c.String(), a.String()},
		},
		{
			name:        "first is asked first again",
			responses:   thirdRefuses,
			wantQueried: []string{a.String()},
		},
	}

	var queried []string
	mockClient := &mockUpstreamResolverPerServer{rtt: time.Millisecond}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	resolver := &upstreamResolverBase{
		ctx:             ctx,
		upstreamClient:  &trackingMockClient{inner: mockClient, queriedUpstreams: &queried},
		upstreamTimeout: UpstreamTimeout,
	}
	resolver.addRace([]netip.AddrPort{a, b, c})

	for _, step := range steps {
		mockClient.responses = step.responses
		queried = nil

		written := serveExampleQuery(resolver)
		require.NotNil(t, written, "%s: response must be written", step.name)
		assert.Equal(t, dns.RcodeToString[dns.RcodeSuccess], dns.RcodeToString[written.Rcode], "%s: rcode", step.name)
		assert.Equal(t, step.wantQueried, queried, "%s: upstreams asked", step.name)
	}
}

func TestUpstreamResolver_KeepsLoopbackUpstreamInPlace(t *testing.T) {
	answering := netip.MustParseAddrPort("192.0.2.50:53")
	answer := mockUpstreamResponse{msg: buildMockResponse(dns.RcodeSuccess, "192.0.2.101")}
	unreachable := mockUpstreamResponse{err: &net.OpError{Op: "read", Err: fmt.Errorf("network is unreachable")}}
	prohibited := mockUpstreamResponse{msg: msgWithEDE(dns.RcodeRefused, dns.ExtendedErrorCodeProhibited)}

	tests := []struct {
		name     string
		loopback netip.AddrPort
		failure  mockUpstreamResponse
	}{
		{name: "unreachable ipv4 loopback", loopback: netip.MustParseAddrPort("127.0.0.1:53"), failure: unreachable},
		{name: "prohibited ipv4 loopback", loopback: netip.MustParseAddrPort("127.0.0.53:53"), failure: prohibited},
		{name: "unreachable ipv6 loopback", loopback: netip.MustParseAddrPort("[::1]:53"), failure: unreachable},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var queried []string
			tracking := &trackingMockClient{
				inner: &mockUpstreamResolverPerServer{
					responses: map[string]mockUpstreamResponse{
						tc.loopback.String(): tc.failure,
						answering.String():   answer,
					},
					rtt: time.Millisecond,
				},
				queriedUpstreams: &queried,
			}

			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)

			resolver := &upstreamResolverBase{
				ctx:             ctx,
				upstreamClient:  tracking,
				upstreamTimeout: UpstreamTimeout,
			}
			resolver.addRace([]netip.AddrPort{tc.loopback, answering})
			bothAsked := []string{tc.loopback.String(), answering.String()}

			for _, query := range []string{"first", "second"} {
				queried = nil
				written := serveExampleQuery(resolver)
				require.NotNil(t, written, "%s response must be written", query)
				assert.Equal(t, dns.RcodeToString[dns.RcodeSuccess], dns.RcodeToString[written.Rcode], "%s rcode", query)
				assert.Equal(t, bothAsked, queried, "%s query asks the loopback upstream first", query)
			}
		})
	}
}

func TestUpstreamResolver_KeepOrder(t *testing.T) {
	first := netip.MustParseAddrPort("192.0.2.60:53")
	second := netip.MustParseAddrPort("192.0.2.61:53")
	bothAsked := []string{first.String(), second.String()}

	tests := []struct {
		name      string
		keepOrder bool
		wantNext  []string
	}{
		{name: "reorders by default", keepOrder: false, wantNext: []string{second.String()}},
		{name: "keeps the order", keepOrder: true, wantNext: bothAsked},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var queried []string
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)

			resolver := &upstreamResolverBase{
				ctx: ctx,
				upstreamClient: &trackingMockClient{
					inner: &mockUpstreamResolverPerServer{
						responses: map[string]mockUpstreamResponse{
							first.String():  {err: &net.OpError{Op: "read", Err: fmt.Errorf("network is unreachable")}},
							second.String(): {msg: buildMockResponse(dns.RcodeSuccess, "192.0.2.101")},
						},
						rtt: time.Millisecond,
					},
					queriedUpstreams: &queried,
				},
				upstreamTimeout: UpstreamTimeout,
				keepOrder:       tc.keepOrder,
			}
			resolver.addRace([]netip.AddrPort{first, second})

			written := serveExampleQuery(resolver)
			require.NotNil(t, written, "first response must be written")
			assert.Equal(t, bothAsked, queried, "upstreams asked by the first query")

			queried = nil
			written = serveExampleQuery(resolver)
			require.NotNil(t, written, "second response must be written")
			assert.Equal(t, tc.wantNext, queried, "upstreams asked by the second query")
		})
	}
}

func TestKeepUpstreamOrderFromEnv(t *testing.T) {
	tests := []struct {
		name string
		val  string
		want bool
	}{
		{name: "unset", val: "", want: false},
		{name: "true", val: "true", want: true},
		{name: "false", val: "false", want: false},
		{name: "invalid", val: "maybe", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(envKeepUpstreamOrder, tc.val)
			assert.Equal(t, tc.want, keepUpstreamOrderFromEnv(), "parsed %q", tc.val)
		})
	}
}

func TestUpstreamResolver_DemotesSilentUpstream(t *testing.T) {
	t.Parallel()

	silent := netip.MustParseAddrPort("192.0.2.40:53")
	answering := netip.MustParseAddrPort("192.0.2.41:53")

	mockClient := &mockUpstreamResolverPerServer{
		responses: map[string]mockUpstreamResponse{
			silent.String():    {msg: buildMockResponse(dns.RcodeSuccess, "192.0.2.100"), delay: 30 * time.Second},
			answering.String(): {msg: buildMockResponse(dns.RcodeSuccess, "192.0.2.101")},
		},
		rtt: time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	resolver := &upstreamResolverBase{
		ctx:             ctx,
		upstreamClient:  mockClient,
		upstreamTimeout: UpstreamTimeout,
	}
	resolver.addRace([]netip.AddrPort{silent, answering})

	start := time.Now()
	first := serveExampleQuery(resolver)
	firstElapsed := time.Since(start)

	start = time.Now()
	second := serveExampleQuery(resolver)
	secondElapsed := time.Since(start)

	require.NotNil(t, first, "first response must be written")
	require.NotEmpty(t, first.Answer, "first answer section")
	assert.Contains(t, first.Answer[0].String(), "192.0.2.101", "first answer from the answering upstream")
	assert.GreaterOrEqual(t, firstElapsed, 2400*time.Millisecond, "first query waits for the silent upstream")

	require.NotNil(t, second, "second response must be written")
	require.NotEmpty(t, second.Answer, "second answer section")
	assert.Contains(t, second.Answer[0].String(), "192.0.2.101", "second answer from the answering upstream")
	assert.Less(t, secondElapsed, time.Second, "second query starts with the answering upstream")
}

func serveExampleQuery(resolver *upstreamResolverBase) *dns.Msg {
	var written *dns.Msg
	w := &test.MockResponseWriter{
		WriteMsgFunc: func(m *dns.Msg) error {
			written = m
			return nil
		},
	}
	resolver.ServeDNS(w, new(dns.Msg).SetQuestion("example.com.", dns.TypeA))
	return written
}
