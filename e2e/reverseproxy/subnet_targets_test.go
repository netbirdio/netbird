//go:build e2e

package reverseproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/e2e/harness"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

const (
	subnetRouterName   = "e2e-subnet-router"
	subnetEchoPrefix   = "/e2e/subnet-echo/"
	subnetConvergeTime = 3 * time.Minute
	subnetRequestTime  = 20 * time.Second
	subnetDiagLogLines = 300
)

// subnetTopology is a routing peer that routes the Docker network as a subnet
// network resource, three upstreams inside it on distinct ports, and a reverse
// proxy. The proxy reaches subnet targets through its embedded client, so every
// request crosses the tunnel and the routing peer's route firewall rules.
type subnetTopology struct {
	proxy      *harness.Proxy
	router     *harness.Client
	resourceID string
	upstreams  []subnetUpstream
}

type subnetUpstream struct {
	*harness.HTTPUpstream
	host string
}

type subnetTarget struct {
	path     string
	upstream subnetUpstream
}

// TestSubnetTargets_ProxyReachesEveryTargetThroughRoutingPeer covers services
// whose targets are hosts in a subnet network resource. Each target must be
// reachable on its own path and port through the routing peer, whether the
// service has one target, is created with several, or grows to several.
func TestSubnetTargets_ProxyReachesEveryTargetThroughRoutingPeer(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Minute)
	defer cancel()

	topo := startSubnetTopology(ctx, t)
	a, b, c := topo.upstreams[0], topo.upstreams[1], topo.upstreams[2]

	t.Run("single target", func(t *testing.T) {
		domain := "subnet-single." + harness.AgentNetworkCluster
		targets := []subnetTarget{{path: "/", upstream: a}}

		createSubnetService(ctx, t, topo, domain, targets)
		requireSubnetTargetsServed(ctx, t, topo, domain, targets)
	})

	t.Run("three targets on distinct paths", func(t *testing.T) {
		domain := "subnet-multi." + harness.AgentNetworkCluster
		targets := []subnetTarget{
			{path: "/", upstream: a},
			{path: "/second", upstream: b},
			{path: "/third", upstream: c},
		}

		createSubnetService(ctx, t, topo, domain, targets)
		requireSubnetTargetsServed(ctx, t, topo, domain, targets)
	})

	t.Run("service grows from one target to three", func(t *testing.T) {
		domain := "subnet-grow." + harness.AgentNetworkCluster
		initial := []subnetTarget{{path: "/", upstream: a}}
		grown := []subnetTarget{
			{path: "/", upstream: a},
			{path: "/second", upstream: b},
			{path: "/third", upstream: c},
		}

		serviceID := createSubnetService(ctx, t, topo, domain, initial)
		requireSubnetTargetsServed(ctx, t, topo, domain, initial)

		_, err := srv.API().ReverseProxyServices.Update(ctx, serviceID, subnetServiceRequest(t, topo, domain, grown))
		require.NoError(t, err, "add two targets to the service")
		requireSubnetTargetsServed(ctx, t, topo, domain, grown)
	})
}

func startSubnetTopology(ctx context.Context, t *testing.T) *subnetTopology {
	t.Helper()

	prefix, err := srv.NetworkIPv4Prefix(ctx)
	require.NoError(t, err, "read the Docker network subnet")

	upstreams := make([]subnetUpstream, 0, 3)
	for i, port := range []int{8081, 8082, 8083} {
		name := fmt.Sprintf("e2e-subnet-upstream-%d", i+1)
		up, err := harness.StartHTTPUpstream(ctx, srv, harness.WithHTTPUpstreamName(name), harness.WithHTTPUpstreamPort(port))
		require.NoError(t, err, "start upstream %s", name)
		t.Cleanup(func() { _ = up.Terminate(context.Background()) })

		ip, err := up.IP(ctx)
		require.NoError(t, err, "read upstream %s address", name)
		require.True(t, prefix.Contains(ip), "upstream %s address %s must be inside the routed subnet %s", name, ip, prefix)
		upstreams = append(upstreams, subnetUpstream{HTTPUpstream: up, host: ip.String()})
	}

	group, err := srv.API().Groups.Create(ctx, api.PostApiGroupsJSONRequestBody{Name: "e2e-subnet-routers"})
	require.NoError(t, err, "create routing peer group")
	t.Cleanup(func() { _ = srv.API().Groups.Delete(context.Background(), group.Id) })

	key, err := srv.API().SetupKeys.Create(ctx, api.PostApiSetupKeysJSONRequestBody{
		Name:       "e2e-subnet-router",
		Type:       "reusable",
		ExpiresIn:  86400,
		AutoGroups: []string{group.Id},
	})
	require.NoError(t, err, "mint routing peer setup key")
	t.Cleanup(func() { _ = srv.API().SetupKeys.Delete(context.Background(), key.Id) })

	router, err := harness.StartClient(ctx, srv, key.Key, harness.WithClientName(subnetRouterName))
	require.NoError(t, err, "start routing peer")
	t.Cleanup(func() { _ = router.Terminate(context.Background()) })
	require.NoError(t, router.WaitConnected(ctx, 90*time.Second), "routing peer must connect to management")
	routerPeerID := waitForPeerID(ctx, t, router.Hostname())

	network, err := srv.API().Networks.Create(ctx, api.PostApiNetworksJSONRequestBody{Name: "e2e-subnet-targets"})
	require.NoError(t, err, "create network")
	t.Cleanup(func() { _ = srv.API().Networks.Delete(context.Background(), network.Id) })

	resource, err := srv.API().Networks.Resources(network.Id).Create(ctx, api.PostApiNetworksNetworkIdResourcesJSONRequestBody{
		Name:    "e2e-docker-subnet",
		Address: prefix.String(),
		Enabled: true,
		Groups:  []string{group.Id},
	})
	require.NoError(t, err, "create subnet resource %s", prefix)
	require.Equal(t, api.NetworkResourceTypeSubnet, resource.Type, "the Docker network must be modelled as a subnet resource")

	_, err = srv.API().Networks.Routers(network.Id).Create(ctx, api.PostApiNetworksNetworkIdRoutersJSONRequestBody{
		Peer:       &routerPeerID,
		Masquerade: true,
		Metric:     9999,
		Enabled:    true,
	})
	require.NoError(t, err, "assign the routing peer")

	proxyToken, err := srv.CreateProxyTokenCLI(ctx, "e2e-subnet-targets-proxy")
	require.NoError(t, err, "mint proxy token")
	px, err := harness.StartProxy(ctx, srv, proxyToken)
	require.NoError(t, err, "start reverse proxy")
	t.Cleanup(func() { _ = px.Terminate(context.Background()) })

	return &subnetTopology{
		proxy:      px,
		router:     router,
		resourceID: resource.Id,
		upstreams:  upstreams,
	}
}

func createSubnetService(ctx context.Context, t *testing.T, topo *subnetTopology, domain string, targets []subnetTarget) string {
	t.Helper()

	created, err := srv.API().ReverseProxyServices.Create(ctx, subnetServiceRequest(t, topo, domain, targets))
	require.NoError(t, err, "create service %s", domain)
	t.Cleanup(func() { _ = srv.API().ReverseProxyServices.Delete(context.Background(), created.Id) })
	return created.Id
}

func subnetServiceRequest(t *testing.T, topo *subnetTopology, domain string, targets []subnetTarget) api.ServiceRequest {
	t.Helper()

	mode := api.ServiceRequestModeHttp
	private := false
	apiTargets := make([]api.ServiceTarget, 0, len(targets))
	for _, target := range targets {
		path := target.path
		host := target.upstream.host
		apiTargets = append(apiTargets, api.ServiceTarget{
			Enabled:    true,
			Host:       &host,
			Path:       &path,
			Port:       target.upstream.Port,
			Protocol:   api.ServiceTargetProtocolHttp,
			TargetId:   topo.resourceID,
			TargetType: api.ServiceTargetTargetTypeSubnet,
		})
	}
	headerAuths := []api.HeaderAuthConfig{{
		Enabled: true,
		Header:  targetAccessHeader,
		Value:   targetAccessSecret,
	}}

	return api.ServiceRequest{
		Auth:    &api.ServiceAuthConfig{HeaderAuths: &headerAuths},
		Domain:  domain,
		Enabled: true,
		Mode:    &mode,
		Name:    "E2E subnet targets " + domain,
		Private: &private,
		Targets: &apiTargets,
	}
}

// requireSubnetTargetsServed waits until every target answers through the proxy
// from its own upstream, then sends one uniquely marked request per target and
// checks it reached that upstream and no other.
func requireSubnetTargetsServed(ctx context.Context, t *testing.T, topo *subnetTopology, domain string, targets []subnetTarget) {
	t.Helper()

	for _, target := range targets {
		waitSubnetTargetServed(ctx, t, topo, domain, target)
	}

	for _, target := range targets {
		marker := fmt.Sprintf("%s-%s-%d", strings.Split(domain, ".")[0], target.upstream.Name, time.Now().UnixNano())
		status, body, err := subnetGet(ctx, topo.proxy, domain, target.path, marker)
		require.NoError(t, err, "request %s%s", domain, target.path)
		require.Equal(t, http.StatusOK, status, "request %s%s: body=%q", domain, target.path, body)

		for _, up := range topo.upstreams {
			require.NoError(t, up.Synchronize(ctx), "synchronize upstream %s", up.Name)
			count, err := up.RequestCount(ctx, marker)
			require.NoError(t, err, "count requests on upstream %s", up.Name)
			want := 0
			if up.Name == target.upstream.Name {
				want = 1
			}
			assert.Equalf(t, want, count, "path %s must be forwarded to %s only; %s saw %d requests",
				target.path, target.upstream.Name, up.Name, count)
		}
	}
}

func waitSubnetTargetServed(ctx context.Context, t *testing.T, topo *subnetTopology, domain string, target subnetTarget) {
	t.Helper()

	deadline := time.Now().Add(subnetConvergeTime)
	var lastStatus int
	var lastBody string
	var lastErr error
	for time.Now().Before(deadline) {
		lastStatus, lastBody, lastErr = subnetGet(ctx, topo.proxy, domain, target.path, "warm")
		if lastErr == nil && lastStatus == http.StatusOK && subnetEchoUpstream(lastBody) == target.upstream.Name {
			return
		}
		if !waitBeforeRetry(ctx, 2*time.Second) {
			break
		}
	}

	t.Fatalf("%s%s never reached %s (%s:%d) through the routing peer: last status=%d body=%q error=%v\n%s",
		domain, target.path, target.upstream.Name, target.upstream.host, target.upstream.Port,
		lastStatus, lastBody, lastErr, subnetDiagnostics(topo))
}

func subnetGet(ctx context.Context, px *harness.Proxy, domain, targetPath, marker string) (int, string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, subnetRequestTime)
	defer cancel()

	path := strings.TrimSuffix(targetPath, "/") + subnetEchoPrefix + marker
	headers := http.Header{targetAccessHeader: []string{targetAccessSecret}}
	return px.HTTPSGet(reqCtx, domain, path, headers)
}

func subnetEchoUpstream(body string) string {
	var echo struct {
		Upstream string `json:"upstream"`
	}
	if err := json.Unmarshal([]byte(body), &echo); err != nil {
		return ""
	}
	return echo.Upstream
}

// subnetDiagnostics collects what explains a target the proxy cannot reach: the
// routing peer's view of its peers and routes, the firewall it programmed for
// the routed subnet, and the tail of both components' logs.
func subnetDiagnostics(topo *subnetTopology) string {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var b strings.Builder
	for _, cmd := range [][]string{
		{"netbird", "status", "-d"},
		{"netbird", "networks", "ls"},
		{"iptables-save"},
		{"sh", "-c", "command -v nft >/dev/null && nft list ruleset || echo 'nft not installed'"},
	} {
		code, out, err := topo.router.Exec(ctx, cmd...)
		fmt.Fprintf(&b, "=== router: %s (exit=%d err=%v) ===\n%s\n", strings.Join(cmd, " "), code, err, out)
	}
	fmt.Fprintf(&b, "=== router logs (tail) ===\n%s\n", tailLines(topo.router.Logs(ctx), subnetDiagLogLines))
	fmt.Fprintf(&b, "=== proxy logs (tail) ===\n%s\n", tailLines(topo.proxy.Logs(ctx), subnetDiagLogLines))
	return b.String()
}

func tailLines(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) <= n {
		return s
	}
	return strings.Join(lines[len(lines)-n:], "\n")
}

func waitForPeerID(ctx context.Context, t *testing.T, hostname string) string {
	t.Helper()

	var peerID string
	require.Eventually(t, func() bool {
		peers, err := srv.API().Peers.List(ctx)
		if err != nil {
			return false
		}
		for _, p := range peers {
			if p.Hostname == hostname {
				peerID = p.Id
				return true
			}
		}
		return false
	}, 60*time.Second, 2*time.Second, "peer %s must register with management", hostname)
	return peerID
}
