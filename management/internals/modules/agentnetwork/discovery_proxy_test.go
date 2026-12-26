package agentnetwork

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/agentnetwork/modeldiscovery"
	"github.com/netbirdio/netbird/management/internals/modules/agentnetwork/types"
	rpservice "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/shared/management/status"
)

func seedDiscoveryService(t *testing.T, f *bootstrapFixture) (*rpservice.Service, *nbpeer.Peer) {
	t.Helper()
	ctx := t.Context()
	svc := &rpservice.Service{
		ID: "private-service", AccountID: "account1", Domain: "example.com",
		ProxyCluster: "proxy.example.com", Enabled: true, Private: true, Mode: "http",
		AccessGroups: []string{"operators"},
	}
	require.NoError(t, f.store.CreateService(ctx, svc))
	p := &nbpeer.Peer{
		ID: "proxy-peer", AccountID: "account1", IP: netip.MustParseAddr("100.64.0.10"),
		ProxyMeta: nbpeer.ProxyMeta{Embedded: true, Cluster: svc.ProxyCluster},
		Status:    &nbpeer.PeerStatus{},
	}
	require.NoError(t, f.store.AddPeerToAccount(ctx, p))
	require.NoError(t, f.store.RegisterInstance(ctx, "management-instance", "test"))
	connected, err := f.store.ConnectPeer(ctx, "account1", p.ID, "management-instance", 1)
	require.NoError(t, err)
	require.True(t, connected, "the proxy must have a live management connection")
	require.NoError(t, f.store.SaveAgentNetworkProvider(ctx, &types.Provider{
		ID: "provider", AccountID: "account1", ProviderID: "custom",
		UpstreamURL: "https://example.com", APIKey: "stored-provider-key", Enabled: true,
	}))
	return svc, p
}

func TestPrivateDiscoveryStoredCredential(t *testing.T) {
	f := newBootstrapFixture(t)
	seedDiscoveryService(t, f)
	f.expectPermission("account1", "user1", modules.AgentNetworkProviders, operations.Create, true)
	f.expectPermission("account1", "user1", modules.Services, operations.Read, true)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "Bearer stored-provider-key", r.Header.Get("Authorization"), "use the account's stored credential")
		assert.Equal(t, "/v1/models", r.URL.Path, "Custom uses the OpenAI listing endpoint")
		_, _ = w.Write([]byte(`{"data":[{"id":"private-model"}]}`))
	}))
	t.Cleanup(server.Close)
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		assert.Equal(t, "100.64.0.10:443", address, "dial the registered proxy, never a service target or DNS answer")
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, server.Listener.Addr().String())
	}
	f.manager.(*managerImpl).modelDiscovery = &modeldiscovery.Client{
		HTTPClient: &http.Client{Transport: transport}, Resolver: privateDiscoveryResolver(t),
	}
	models, err := f.manager.DiscoverProviderModels(t.Context(), "account1", "user1", modeldiscovery.Request{
		CatalogID: "bedrock_api", Region: "untrusted-region",
	}, "provider")
	require.NoError(t, err)
	require.Len(t, models, 1, "discover the private model with the saved catalog and credential")
	assert.Equal(t, "private-model", models[0].ID, "return the actual upstream model")
	assert.False(t, models[0].PricingKnown, "do not invent pricing for private models")
}

func privateDiscoveryResolver(t *testing.T) *net.Resolver {
	t.Helper()
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	started := make(chan struct{})
	server := &dns.Server{PacketConn: listener, NotifyStartedFunc: func() { close(started) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(r)
		for _, question := range r.Question {
			if question.Qtype == dns.TypeA {
				response.Answer = append(response.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET},
					A:   net.IPv4(100, 64, 0, 10),
				})
			}
		}
		assert.NoError(t, w.WriteMsg(response))
	})}
	go func() { assert.NoError(t, server.ActivateAndServe()) }()
	<-started
	t.Cleanup(func() { assert.NoError(t, server.Shutdown()) })
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "udp", listener.LocalAddr().String())
	}}
}

func TestPrivateDiscoveryAuthorization(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mutate   func(*rpservice.Service, *nbpeer.Peer)
		create   bool
		read     bool
		readGate bool
	}{
		{name: "provider permission denied"},
		{name: "service permission denied", create: true, readGate: true},
		{name: "other account service", create: true, mutate: func(s *rpservice.Service, _ *nbpeer.Peer) { s.AccountID = "other" }},
		{name: "disabled service", create: true, mutate: func(s *rpservice.Service, _ *nbpeer.Peer) { s.Enabled = false }},
		{name: "terminated service", create: true, mutate: func(s *rpservice.Service, _ *nbpeer.Peer) { s.Terminated = true }},
		{name: "no access groups", create: true, mutate: func(s *rpservice.Service, _ *nbpeer.Peer) { s.AccessGroups = nil }},
		{name: "wrong cluster", create: true, read: true, readGate: true, mutate: func(_ *rpservice.Service, p *nbpeer.Peer) { p.ProxyMeta.Cluster = "other.example.com" }},
		{name: "ordinary peer", create: true, read: true, readGate: true, mutate: func(_ *rpservice.Service, p *nbpeer.Peer) { p.ProxyMeta.Embedded = false }},
		{name: "expired proxy", create: true, read: true, readGate: true, mutate: func(_ *rpservice.Service, p *nbpeer.Peer) { p.Status.LoginExpired = true }},
		{name: "unapproved proxy", create: true, read: true, readGate: true, mutate: func(_ *rpservice.Service, p *nbpeer.Peer) { p.Status.RequiresApproval = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBootstrapFixture(t)
			svc, p := seedDiscoveryService(t, f)
			if tc.mutate != nil {
				tc.mutate(svc, p)
				require.NoError(t, f.store.UpdateService(t.Context(), svc))
				require.NoError(t, f.store.SavePeer(t.Context(), "account1", p))
			}
			f.expectPermission("account1", "user1", modules.AgentNetworkProviders, operations.Create, tc.create)
			if tc.readGate {
				f.expectPermission("account1", "user1", modules.Services, operations.Read, tc.read)
			}
			_, err := f.manager.DiscoverProviderModels(t.Context(), "account1", "user1", modeldiscovery.Request{}, "provider")
			require.Error(t, err)
			assert.Empty(t, f.vendor.requests, "registration alone must never authorize discovery")
		})
	}
}

func TestPrivateDiscoveryRefreshesProxyAddresses(t *testing.T) {
	f := newBootstrapFixture(t)
	_, p := seedDiscoveryService(t, f)
	foreign := p.Copy()
	foreign.ID, foreign.AccountID = "foreign-proxy", "other-account"
	foreign.Key = "foreign-proxy-public-key"
	foreign.IP = netip.MustParseAddr("100.64.0.99")
	require.NoError(t, f.store.AddPeerToAccount(t.Context(), foreign))
	_, err := f.store.ConnectPeer(t.Context(), foreign.AccountID, foreign.ID, "management-instance", 1)
	require.NoError(t, err)
	for _, address := range []string{"100.64.0.10", "100.64.0.20"} {
		p.IP = netip.MustParseAddr(address)
		require.NoError(t, f.store.SavePeer(t.Context(), "account1", p))
		f.expectPermission("account1", "user1", modules.AgentNetworkProviders, operations.Create, true)
		f.expectPermission("account1", "user1", modules.Services, operations.Read, true)
		_, err := f.manager.DiscoverProviderModels(t.Context(), "account1", "user1", modeldiscovery.Request{
			CatalogID: "openai_api", UpstreamURL: "https://example.com", APIKey: "explicit-key",
			Proxy: &modeldiscovery.ProxyTarget{Host: "attacker.invalid", Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		}, "")
		require.NoError(t, err)
		asked := f.vendor.only(t)
		require.NotNil(t, asked.Proxy, "private discovery must pin the proxy")
		assert.Equal(t, []netip.Addr{p.IP}, asked.Proxy.Addresses, "refresh addresses and discard supplied pins")
		assert.Equal(t, "explicit-key", asked.APIKey, "unsaved discovery uses only the explicitly supplied key")
		f.vendor.requests = nil
	}
	_, err = f.store.DisconnectPeer(t.Context(), "account1", p.ID, 1)
	require.NoError(t, err)
	f.expectPermission("account1", "user1", modules.AgentNetworkProviders, operations.Create, true)
	f.expectPermission("account1", "user1", modules.Services, operations.Read, true)
	_, err = f.manager.DiscoverProviderModels(t.Context(), "account1", "user1", modeldiscovery.Request{}, "provider")
	require.Error(t, err)
	assert.Empty(t, f.vendor.requests, "a disconnected proxy must not remain usable through cached addresses")
}

func TestPrivateDiscoveryRejectsStoredUpstreamChanges(t *testing.T) {
	f := newBootstrapFixture(t)
	seedDiscoveryService(t, f)
	for _, upstream := range []string{
		"https://example.com.attacker.invalid", "https://example.com:444",
		"http://example.com", "https://other.example", "https://example.com/another-path",
		"https://user@example.com",
	} {
		f.expectPermission("account1", "user1", modules.AgentNetworkProviders, operations.Create, true)
		_, err := f.manager.DiscoverProviderModels(t.Context(), "account1", "user1", modeldiscovery.Request{UpstreamURL: upstream}, "provider")
		require.ErrorIs(t, err, modeldiscovery.ErrInvalidRequest)
	}
	assert.Empty(t, f.vendor.requests, "no saved credential may follow an upstream override")
}

func TestDiscoveryRejectsUnregisteredPrivateHosts(t *testing.T) {
	f := newBootstrapFixture(t)
	seedDiscoveryService(t, f)
	f.manager.(*managerImpl).modelDiscovery = &modeldiscovery.Client{Resolver: privateDiscoveryResolver(t)}
	for _, upstream := range []string{
		"https://unregistered.example", "https://example.com.attacker.invalid",
		"https://127.0.0.1", "https://[::1]", "https://10.0.0.1",
		"https://169.254.169.254", "https://100.64.0.10",
	} {
		f.expectPermission("account1", "user1", modules.AgentNetworkProviders, operations.Create, true)
		_, err := f.manager.DiscoverProviderModels(t.Context(), "account1", "user1", modeldiscovery.Request{
			CatalogID: "custom", UpstreamURL: upstream, APIKey: "explicit-key",
		}, "")
		require.ErrorIs(t, err, modeldiscovery.ErrPrivateHost)
	}
}

func TestPrivateDiscoveryRequiresHTTPSServicePort(t *testing.T) {
	f := newBootstrapFixture(t)
	seedDiscoveryService(t, f)
	for _, upstream := range []string{"http://example.com", "https://example.com:8443", "https://user@example.com"} {
		f.expectPermission("account1", "user1", modules.AgentNetworkProviders, operations.Create, true)
		f.expectPermission("account1", "user1", modules.Services, operations.Read, true)
		_, err := f.manager.DiscoverProviderModels(t.Context(), "account1", "user1", modeldiscovery.Request{
			CatalogID: "custom", UpstreamURL: upstream, APIKey: "explicit-key",
		}, "")
		require.ErrorIs(t, err, modeldiscovery.ErrInvalidRequest)
	}
	assert.Empty(t, f.vendor.requests, "service registration must not authorize arbitrary ports or URL credentials")
}

func TestPrivateDiscoveryOtherAccountProvider(t *testing.T) {
	f := newBootstrapFixture(t)
	seedDiscoveryService(t, f)
	f.expectPermission("other-account", "other-user", modules.AgentNetworkProviders, operations.Create, true)
	_, err := f.manager.DiscoverProviderModels(t.Context(), "other-account", "other-user", modeldiscovery.Request{}, "provider")
	s, ok := status.FromError(err)
	require.True(t, ok, "return a management status error")
	assert.Equal(t, status.NotFound, s.Type(), "another account must not retrieve the provider credential")
	assert.Empty(t, f.vendor.requests, "account lookup denial must happen before discovery")
}

func TestCustomProviderSaveDoesNotRequireDiscovery(t *testing.T) {
	f := newBootstrapFixture(t)
	f.vendor.err = &modeldiscovery.VendorStatusError{Status: http.StatusNotFound}
	f.expectPermission("account1", "user1", modules.AgentNetworkProviders, operations.Create, true)
	provider := newCheckedProvider("account1")
	provider.ProviderID = "custom"
	created, err := f.manager.CreateProvider(t.Context(), "user1", provider)
	require.NoError(t, err)
	saved, err := f.store.GetAgentNetworkProviderByID(t.Context(), store.LockingStrengthNone, "account1", created.ID)
	require.NoError(t, err)
	assert.Equal(t, provider.APIKey, saved.APIKey, "keep manual Custom-provider saves working")
	assert.Empty(t, f.vendor.requests, "optional model discovery must not become a save requirement")
}
