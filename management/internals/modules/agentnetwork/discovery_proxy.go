package agentnetwork

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/netbirdio/netbird/management/internals/modules/agentnetwork/catalog"
	"github.com/netbirdio/netbird/management/internals/modules/agentnetwork/modeldiscovery"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/shared/management/status"
)

func (m *managerImpl) setDiscoveryProxy(ctx context.Context, accountID, userID string, req *modeldiscovery.Request) error {
	entry, ok := catalog.Lookup(req.CatalogID)
	if !ok || entry.Discovery == nil || entry.Discovery.Host != "" {
		return nil
	}
	upstream, err := url.Parse(strings.TrimSpace(req.UpstreamURL))
	if err != nil || upstream.Hostname() == "" {
		return fmt.Errorf("%w: the provider upstream is not a usable URL", modeldiscovery.ErrInvalidRequest)
	}
	svc, err := m.store.GetServiceByDomain(ctx, upstream.Hostname())
	if err != nil {
		if s, ok := status.FromError(err); ok && s.Type() == status.NotFound {
			return nil
		}
		return err
	}
	if !svc.Private {
		return nil
	}
	if svc.AccountID != accountID || !svc.Enabled || svc.Terminated ||
		len(svc.AccessGroups) == 0 || svc.ProxyCluster == "" ||
		(svc.Mode != "" && svc.Mode != "http") {
		return fmt.Errorf("%w: %w", modeldiscovery.ErrInvalidRequest, modeldiscovery.ErrPrivateHost)
	}
	if err := m.requirePermission(ctx, accountID, userID, modules.Services, operations.Read); err != nil {
		return err
	}
	if upstream.Scheme != "https" || upstream.User != nil ||
		(upstream.Port() != "" && upstream.Port() != "443") {
		return fmt.Errorf("%w: private discovery requires HTTPS on port 443 without userinfo", modeldiscovery.ErrInvalidRequest)
	}
	byCluster, err := m.store.GetEmbeddedProxyPeerIDsByCluster(ctx, accountID)
	if err != nil {
		return err
	}
	peers, err := m.store.GetPeersByIDs(ctx, store.LockingStrengthNone, accountID, byCluster[svc.ProxyCluster])
	if err != nil {
		return err
	}
	var addresses []netip.Addr
	for _, p := range peers {
		if p.AccountID == accountID && p.ProxyMeta.Embedded && p.ProxyMeta.Cluster == svc.ProxyCluster &&
			p.Status != nil && p.Status.Connected && !p.Status.LoginExpired && !p.Status.RequiresApproval &&
			p.IP.IsValid() {
			addresses = append(addresses, p.IP.Unmap())
		}
	}
	if len(addresses) == 0 {
		return fmt.Errorf("%w: private discovery has no connected proxy", modeldiscovery.ErrInvalidRequest)
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	// Dial the proxy, never the service target. The proxy still authenticates
	// management's overlay peer against the service's access groups.
	req.Proxy = &modeldiscovery.ProxyTarget{Host: svc.Domain, Addresses: addresses}
	return nil
}
