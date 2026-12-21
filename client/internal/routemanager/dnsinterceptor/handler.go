package dnsinterceptor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/go-multierror"
	"github.com/miekg/dns"
	log "github.com/sirupsen/logrus"

	nberrors "github.com/netbirdio/netbird/client/errors"
	firewall "github.com/netbirdio/netbird/client/firewall/manager"
	nbdns "github.com/netbirdio/netbird/client/internal/dns"
	"github.com/netbirdio/netbird/client/internal/dns/resutil"
	"github.com/netbirdio/netbird/client/internal/peer"
	"github.com/netbirdio/netbird/client/internal/peerstore"
	"github.com/netbirdio/netbird/client/internal/routemanager/common"
	"github.com/netbirdio/netbird/client/internal/routemanager/fakeip"
	iface "github.com/netbirdio/netbird/client/internal/routemanager/iface"
	"github.com/netbirdio/netbird/client/internal/routemanager/refcounter"
	"github.com/netbirdio/netbird/route"
	"github.com/netbirdio/netbird/shared/management/domain"
)

const dnsTimeout = 8 * time.Second

type domainMap map[domain.Domain][]netip.Prefix

type internalDNATer interface {
	RemoveInternalDNATMapping(netip.Addr) error
	AddInternalDNATMapping(netip.Addr, netip.Addr) error
}

type DnsInterceptor struct {
	mu                   sync.RWMutex
	route                *route.Route
	routeRefCounter      *refcounter.RouteRefCounter
	allowedIPsRefcounter *refcounter.AllowedIPsRefCounter
	statusRecorder       *peer.Status
	dnsServer            nbdns.Server
	currentPeerKey       string
	interceptedDomains   domainMap
	wgInterface          iface.WGIface
	peerStore            *peerstore.Store
	firewall             firewall.Manager
	fakeIPManager        *fakeip.Manager
	forwarderPort        *atomic.Uint32
}

func New(params common.HandlerParams) *DnsInterceptor {
	return &DnsInterceptor{
		route:                params.Route,
		routeRefCounter:      params.RouteRefCounter,
		allowedIPsRefcounter: params.AllowedIPsRefCounter,
		statusRecorder:       params.StatusRecorder,
		dnsServer:            params.DnsServer,
		wgInterface:          params.WgInterface,
		peerStore:            params.PeerStore,
		firewall:             params.Firewall,
		fakeIPManager:        params.FakeIPManager,
		interceptedDomains:   make(domainMap),
		forwarderPort:        params.ForwarderPort,
	}
}

func (d *DnsInterceptor) String() string {
	return d.route.Domains.SafeString()
}

func (d *DnsInterceptor) AddRoute(context.Context) error {
	d.dnsServer.RegisterHandler(d.route.Domains, d, nbdns.PriorityDNSRoute)
	return nil
}

func (d *DnsInterceptor) RemoveRoute() error {
	d.mu.Lock()

	var merr *multierror.Error
	var released []netip.Prefix
	for domain, prefixes := range d.interceptedDomains {
		for _, prefix := range prefixes {
			unused, err := d.decrementRoute(prefix)
			if err != nil {
				merr = multierror.Append(merr, err)
			}
			if unused {
				released = append(released, prefix)
			}

			// AllowedIPs should use real IPs
			if d.currentPeerKey != "" {
				if _, err := d.allowedIPsRefcounter.Decrement(prefix, d.currentPeerKey); err != nil {
					merr = multierror.Append(merr, fmt.Errorf("remove allowed IP %s: %v", prefix, err))
				}
			}
		}
		log.Debugf("removed dynamic route(s) for [%s]: %s", domain.SafeString(), strings.ReplaceAll(fmt.Sprintf("%s", prefixes), " ", ", "))
	}

	d.removeDNATMappings(released, log.NewEntry(log.StandardLogger()))

	for _, domain := range d.route.Domains {
		d.statusRecorder.DeleteResolvedDomainsStates(domain)
	}

	clear(d.interceptedDomains)
	d.mu.Unlock()

	d.dnsServer.DeregisterHandler(d.route.Domains, nbdns.PriorityDNSRoute)

	return nberrors.FormatErrorOrNil(merr)
}

// transformRealToFakePrefix returns fake IP prefix for routes (if DNAT enabled)
func (d *DnsInterceptor) transformRealToFakePrefix(realPrefix netip.Prefix) netip.Prefix {
	if _, hasDNAT := d.internalDnatFw(); !hasDNAT {
		return realPrefix
	}

	if fakeIP, ok := d.fakeIPManager.GetFakeIP(realPrefix.Addr()); ok {
		return netip.PrefixFrom(fakeIP, realPrefix.Bits())
	}

	return realPrefix
}

// addAllowedIPForPrefix handles the AllowedIPs logic for a single prefix (uses real IPs)
func (d *DnsInterceptor) addAllowedIPForPrefix(realPrefix netip.Prefix, peerKey string, domain domain.Domain) error {
	// AllowedIPs always use real IPs
	ref, err := d.allowedIPsRefcounter.Increment(realPrefix, peerKey)
	if err != nil {
		return fmt.Errorf("add allowed IP %s: %v", realPrefix, err)
	}

	if ref.Count > 1 && ref.Out != peerKey {
		log.Warnf("IP [%s] for domain [%s] is already routed by peer [%s]. HA routing disabled",
			realPrefix.Addr(),
			domain.SafeString(),
			ref.Out,
		)
	}

	return nil
}

// addRoutesAndAllowedIPs handles both route and AllowedIPs addition for the prefixes
// and returns the ones whose route was accepted. A prefix the route validation
// refused must not be remembered, otherwise AddAllowedIPs would later install it
// for the routing peer without any check.
func (d *DnsInterceptor) addRoutesAndAllowedIPs(realPrefixes []netip.Prefix, domain domain.Domain) ([]netip.Prefix, error) {
	var addedPrefixes []netip.Prefix
	var merr *multierror.Error

	for _, realPrefix := range realPrefixes {
		// Routes use fake IPs (so traffic to fake IPs gets routed to interface)
		routePrefix := d.transformRealToFakePrefix(realPrefix)
		if _, err := d.routeRefCounter.Increment(routePrefix, struct{}{}); err != nil {
			merr = multierror.Append(merr, fmt.Errorf("add route for IP %s: %v", routePrefix, err))
			continue
		}
		addedPrefixes = append(addedPrefixes, realPrefix)

		// Add to AllowedIPs if we have a current peer (uses real IPs)
		if d.currentPeerKey == "" {
			continue
		}
		if err := d.addAllowedIPForPrefix(realPrefix, d.currentPeerKey, domain); err != nil {
			merr = multierror.Append(merr, err)
		}
	}

	return addedPrefixes, merr.ErrorOrNil()
}

// isRoutableAddr reports whether an address answered by the routing peer may be
// routed through it. Addresses inside the overlay network belong to peers and
// must never become another peer's AllowedIP; the other classes mirror the
// route validation of the system ops, which does not run in netstack mode.
func (d *DnsInterceptor) isRoutableAddr(addr netip.Addr) bool {
	switch {
	case
		!addr.IsValid(),
		addr.IsLoopback(),
		addr.IsLinkLocalUnicast(),
		addr.IsLinkLocalMulticast(),
		addr.IsInterfaceLocalMulticast(),
		addr.IsMulticast(),
		addr.IsUnspecified():
		return false
	}

	wgAddr := d.wgInterface.Address()
	return !wgAddr.Network.Contains(addr) && !(wgAddr.IPv6Net.IsValid() && wgAddr.IPv6Net.Contains(addr))
}

// removeAllowedIP handles AllowedIPs removal for a prefix (uses real IPs)
func (d *DnsInterceptor) removeAllowedIP(realPrefix netip.Prefix) error {
	if d.currentPeerKey == "" {
		return nil
	}

	// AllowedIPs use real IPs
	if _, err := d.allowedIPsRefcounter.Decrement(realPrefix, d.currentPeerKey); err != nil {
		return fmt.Errorf("remove allowed IP %s: %v", realPrefix, err)
	}

	return nil
}

func (d *DnsInterceptor) AddAllowedIPs(peerKey string) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	var merr *multierror.Error
	for domain, prefixes := range d.interceptedDomains {
		for _, prefix := range prefixes {
			// AllowedIPs use real IPs
			if err := d.addAllowedIPForPrefix(prefix, peerKey, domain); err != nil {
				merr = multierror.Append(merr, err)
			}
		}
	}

	d.currentPeerKey = peerKey
	return nberrors.FormatErrorOrNil(merr)
}

func (d *DnsInterceptor) RemoveAllowedIPs() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	var merr *multierror.Error
	for _, prefixes := range d.interceptedDomains {
		for _, prefix := range prefixes {
			// AllowedIPs use real IPs
			if _, err := d.allowedIPsRefcounter.Decrement(prefix, d.currentPeerKey); err != nil {
				merr = multierror.Append(merr, fmt.Errorf("remove allowed IP %s: %v", prefix, err))
			}
		}
	}

	d.currentPeerKey = ""
	return nberrors.FormatErrorOrNil(merr)
}

// ServeDNS implements the dns.Handler interface
func (d *DnsInterceptor) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	logger := log.WithFields(log.Fields{
		"request_id": resutil.GetRequestID(w),
		"dns_id":     fmt.Sprintf("%04x", r.Id),
	})

	if len(r.Question) == 0 {
		return
	}

	// All query types for an intercepted domain are forwarded to the peer's
	// DNS forwarder, which owns the name. Falling through to the system
	// resolver would let it answer NXDOMAIN for a name it isn't authoritative
	// for, poisoning the whole name (including the A/AAAA records the route
	// does serve). The forwarder answers NODATA for types it cannot resolve.
	d.mu.RLock()
	peerKey := d.currentPeerKey
	d.mu.RUnlock()

	if peerKey == "" {
		d.writeDNSError(w, r, logger, "no current peer key")
		return
	}

	upstreamIP, err := d.getUpstreamIP(peerKey)
	if err != nil {
		d.writeDNSError(w, r, logger, fmt.Sprintf("get upstream IP: %v", err))
		return
	}

	if r.Extra == nil {
		r.MsgHdr.AuthenticatedData = true
	}

	// Advertise EDNS0 to the forwarder so it may return an Extended DNS Error
	// describing why a lookup failed. The OPT is stripped from the reply when
	// the original client did not request EDNS0.
	hadEdns := r.IsEdns0() != nil
	if !hadEdns {
		r.SetEdns0(dns.DefaultMsgSize, false)
	}

	upstream := net.JoinHostPort(upstreamIP.String(), strconv.FormatUint(uint64(d.forwarderPort.Load()), 10))
	ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
	defer cancel()

	reply := d.queryUpstreamDNS(ctx, w, r, upstream, upstreamIP, peerKey, logger)
	if reply == nil {
		return
	}

	if ede, ok := resutil.ExtractEDE(reply); ok {
		resutil.SetMeta(w, "ede", fmt.Sprintf("%d %s", ede.InfoCode, ede.ExtraText))
	}
	if !hadEdns {
		resutil.StripOPT(reply)
	}

	resutil.SetMeta(w, "peer", peerKey)

	reply.Id = r.Id
	if err := d.writeMsg(w, reply, logger); err != nil {
		logger.Errorf("failed writing DNS response: %v", err)
	}
}

func (d *DnsInterceptor) writeDNSError(w dns.ResponseWriter, r *dns.Msg, logger *log.Entry, reason string) {
	logger.Warnf("failed to query upstream for domain=%s: %s", r.Question[0].Name, reason)

	resp := new(dns.Msg)
	resp.SetRcode(r, dns.RcodeServerFailure)
	if err := w.WriteMsg(resp); err != nil {
		logger.Errorf("failed to write DNS error response: %v", err)
	}
}

func (d *DnsInterceptor) getUpstreamIP(peerKey string) (netip.Addr, error) {
	peerAllowedIP, exists := d.peerStore.AllowedIP(peerKey)
	if !exists {
		return netip.Addr{}, fmt.Errorf("peer connection not found for key: %s", peerKey)
	}
	return peerAllowedIP, nil
}

func (d *DnsInterceptor) writeMsg(w dns.ResponseWriter, r *dns.Msg, logger *log.Entry) error {
	if r == nil {
		return fmt.Errorf("received nil DNS message")
	}

	// Clear Zero bit from peer responses to prevent external sources from
	// manipulating our internal fallthrough signaling mechanism
	r.MsgHdr.Zero = false

	if len(r.Answer) > 0 && len(r.Question) > 0 {
		d.reconcileAnswer(w, r, logger)
	}

	if err := w.WriteMsg(r); err != nil {
		return fmt.Errorf("failed to write DNS response: %v", err)
	}

	return nil
}

// reconcileAnswer updates the routes of the answered domain to the addresses of the
// response that are routable via the peer, and swaps them for fake IPs where used.
func (d *DnsInterceptor) reconcileAnswer(w dns.ResponseWriter, r *dns.Msg, logger *log.Entry) {
	origPattern := ""
	if writer, ok := w.(*nbdns.ResponseWriterChain); ok {
		origPattern = writer.GetOrigPattern()
	}

	resolvedDomain := domain.Domain(strings.ToLower(r.Question[0].Name))

	// already punycode via RegisterHandler()
	originalDomain := domain.Domain(origPattern)
	if originalDomain == "" {
		originalDomain = resolvedDomain
	}

	newPrefixes, rejected := d.routablePrefixes(r.Answer, resolvedDomain, logger)

	// An answer whose addresses were all rejected still reconciles, so the
	// routes of an earlier accepted answer are withdrawn.
	if len(newPrefixes) == 0 && !rejected {
		return
	}

	accepted, err := d.updateDomainPrefixes(resolvedDomain, originalDomain, newPrefixes, logger)
	if err != nil {
		logger.Errorf("failed to update domain prefixes: %v", err)
	}

	// Allow time for route changes to be applied before sending
	// the DNS response (relevant on iOS where setTunnelNetworkSettings
	// is asynchronous).
	waitForRouteSettlement(logger)

	if len(newPrefixes) > 0 {
		d.replaceIPsInDNSResponse(r, accepted, logger)
	}
}

// routablePrefixes returns the host prefixes of the A and AAAA answers that are routable
// via the peer, and whether any such answer was refused.
func (d *DnsInterceptor) routablePrefixes(answers []dns.RR, resolvedDomain domain.Domain, logger *log.Entry) ([]netip.Prefix, bool) {
	var prefixes []netip.Prefix
	var rejected bool
	for _, answer := range answers {
		ip, ok := answerAddr(answer, resolvedDomain, logger)
		if !ok {
			continue
		}

		ip = ip.Unmap()
		if !d.isRoutableAddr(ip) {
			rejected = true
			logger.Warnf("ignoring a DNS answer address from the routing peer: not routable via peer")
			logger.Debugf("ignoring address %s answered for domain=%s by the routing peer: not routable via peer", ip, resolvedDomain.SafeString())
			continue
		}

		// A repeated address must be counted once, the route counter is incremented per prefix
		prefix := netip.PrefixFrom(ip, ip.BitLen())
		if !slices.Contains(prefixes, prefix) {
			prefixes = append(prefixes, prefix)
		}
	}
	return prefixes, rejected
}

// logPrefixChanges handles the logging for prefix changes
func (d *DnsInterceptor) logPrefixChanges(resolvedDomain, originalDomain domain.Domain, toAdd, toRemove []netip.Prefix, logger *log.Entry) {
	if len(toAdd) > 0 {
		logger.Debugf("added dynamic route(s) for domain=%s (pattern: domain=%s): %s",
			resolvedDomain.SafeString(),
			originalDomain.SafeString(),
			toAdd)
	}
	if len(toRemove) > 0 && !d.route.KeepRoute {
		logger.Debugf("removed dynamic route(s) for domain=%s (pattern: domain=%s): %s",
			resolvedDomain.SafeString(),
			originalDomain.SafeString(),
			toRemove)
	}
}

// updateDomainPrefixes reconciles the routes of the domain with newPrefixes and returns
// a copy of the prefixes the domain holds a route for once it is done. The copy belongs
// to this reconciliation, a concurrent answer for the same domain does not change it.
func (d *DnsInterceptor) updateDomainPrefixes(resolvedDomain, originalDomain domain.Domain, newPrefixes []netip.Prefix, logger *log.Entry) ([]netip.Prefix, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	oldPrefixes := d.interceptedDomains[resolvedDomain]
	toAdd, toRemove := determinePrefixChanges(oldPrefixes, newPrefixes)

	var merr *multierror.Error
	var dnatMappings map[netip.Addr]netip.Addr

	// Handle DNAT mappings for new prefixes
	if _, hasDNAT := d.internalDnatFw(); hasDNAT {
		dnatMappings = make(map[netip.Addr]netip.Addr)
		for _, prefix := range toAdd {
			realIP := prefix.Addr()
			if fakeIP, err := d.fakeIPManager.AllocateFakeIP(realIP); err == nil {
				dnatMappings[fakeIP] = realIP
				logger.Tracef("allocated fake IP %s for real IP %s", fakeIP, realIP)
			} else {
				logger.Errorf("failed to allocate fake IP for %s: %v", realIP, err)
			}
		}
	}

	// Add new prefixes
	added, err := d.addRoutesAndAllowedIPs(toAdd, resolvedDomain)
	if err != nil {
		merr = multierror.Append(merr, err)
	}

	// Only prefixes that were accepted keep their mapping, a refused one could never be cleaned up
	for fakeIP, realIP := range dnatMappings {
		if !slices.Contains(added, netip.PrefixFrom(realIP, realIP.BitLen())) {
			delete(dnatMappings, fakeIP)
		}
	}
	d.addDNATMappings(dnatMappings, logger)

	var removed []netip.Prefix
	if !d.route.KeepRoute {
		var removeErr error
		removed, removeErr = d.removePrefixes(toRemove, logger)
		if removeErr != nil {
			merr = multierror.Append(merr, removeErr)
		}
	}

	// Update domain prefixes using resolved domain as key - store real IPs,
	// but only the ones that were accepted, so that a refused prefix is never
	// replayed by AddAllowedIPs. A prefix whose route could not be removed stays
	// tracked, the route counter still holds its reference.
	if len(added) > 0 || len(removed) > 0 {
		newPrefixes = slices.Clone(oldPrefixes)
		newPrefixes = slices.DeleteFunc(newPrefixes, func(prefix netip.Prefix) bool {
			return slices.Contains(removed, prefix)
		})
		newPrefixes = append(newPrefixes, added...)
		d.interceptedDomains[resolvedDomain] = newPrefixes
		originalDomain = domain.Domain(strings.TrimSuffix(string(originalDomain), "."))

		// Store real IPs for status (user-facing), not fake IPs
		d.statusRecorder.UpdateResolvedDomainsStates(originalDomain, resolvedDomain, newPrefixes, d.route.GetResourceID())

		d.logPrefixChanges(resolvedDomain, originalDomain, added, removed, logger)
	}

	return slices.Clone(d.interceptedDomains[resolvedDomain]), nberrors.FormatErrorOrNil(merr)
}

// removePrefixes withdraws the route, the AllowedIP and the DNAT mapping of each prefix and
// returns the prefixes whose route was removed. A prefix whose route removal failed keeps all
// of its state, so a later answer or removal still sees the reference the counter holds.
func (d *DnsInterceptor) removePrefixes(toRemove []netip.Prefix, logger *log.Entry) ([]netip.Prefix, error) {
	var merr *multierror.Error
	var removed, released []netip.Prefix
	for _, prefix := range toRemove {
		unused, err := d.decrementRoute(prefix)
		if err != nil {
			merr = multierror.Append(merr, err)
			continue
		}
		removed = append(removed, prefix)
		if unused {
			released = append(released, prefix)
		}
		// AllowedIPs use real IPs
		if err := d.removeAllowedIP(prefix); err != nil {
			merr = multierror.Append(merr, err)
		}
	}

	d.removeDNATMappings(released, logger)
	return removed, nberrors.FormatErrorOrNil(merr)
}

// decrementRoute drops one reference to the route of a real IP prefix and reports whether
// that was the last one, so the DNAT mapping can go too. A failed removal keeps the route,
// so it is never reported as unused.
func (d *DnsInterceptor) decrementRoute(realPrefix netip.Prefix) (bool, error) {
	// Routes use fake IPs
	routePrefix := d.transformRealToFakePrefix(realPrefix)
	if _, err := d.routeRefCounter.Decrement(routePrefix); err != nil {
		return false, fmt.Errorf("remove route for IP %s: %w", routePrefix, err)
	}
	// The count Decrement returns is 1 both for the last reference and for one remaining
	_, held := d.routeRefCounter.Get(routePrefix)
	return !held, nil
}

// removeDNATMappings removes DNAT mappings from the firewall for real IP prefixes
func (d *DnsInterceptor) removeDNATMappings(realPrefixes []netip.Prefix, logger *log.Entry) {
	if len(realPrefixes) == 0 {
		return
	}

	dnatFirewall, ok := d.internalDnatFw()
	if !ok {
		return
	}

	for _, prefix := range realPrefixes {
		realIP := prefix.Addr()
		if fakeIP, exists := d.fakeIPManager.GetFakeIP(realIP); exists {
			if err := dnatFirewall.RemoveInternalDNATMapping(fakeIP); err != nil {
				logger.Errorf("failed to remove DNAT mapping for %s: %v", fakeIP, err)
			} else {
				logger.Debugf("removed DNAT mapping: %s -> %s", fakeIP, realIP)
			}
		}
	}
}

// internalDnatFw checks if the firewall supports internal DNAT
func (d *DnsInterceptor) internalDnatFw() (internalDNATer, bool) {
	if d.firewall == nil || d.fakeIPManager == nil || runtime.GOOS != "android" {
		return nil, false
	}
	fw, ok := d.firewall.(internalDNATer)
	return fw, ok
}

// addDNATMappings adds DNAT mappings to the firewall
func (d *DnsInterceptor) addDNATMappings(mappings map[netip.Addr]netip.Addr, logger *log.Entry) {
	if len(mappings) == 0 {
		return
	}

	dnatFirewall, ok := d.internalDnatFw()
	if !ok {
		return
	}

	for fakeIP, realIP := range mappings {
		if err := dnatFirewall.AddInternalDNATMapping(fakeIP, realIP); err != nil {
			logger.Errorf("failed to add DNAT mapping %s -> %s: %v", fakeIP, realIP, err)
		} else {
			logger.Debugf("added DNAT mapping: %s -> %s", fakeIP, realIP)
		}
	}
}

// replaceIPsInDNSResponse replaces real IPs with fake IPs in the DNS response
func (d *DnsInterceptor) replaceIPsInDNSResponse(reply *dns.Msg, accepted []netip.Prefix, logger *log.Entry) {
	if _, ok := d.internalDnatFw(); !ok {
		return
	}
	d.rewriteToFakeIPs(reply, accepted, logger)
}

// rewriteToFakeIPs swaps the A and AAAA answers whose host prefix is in accepted for
// their fake IPs. An address without an accepted route keeps its real IP, since its
// fake IP has no route or DNAT mapping behind it.
func (d *DnsInterceptor) rewriteToFakeIPs(reply *dns.Msg, accepted []netip.Prefix, logger *log.Entry) {
	fakeFor := func(ip net.IP) (netip.Addr, netip.Addr, bool) {
		realIP, ok := netip.AddrFromSlice(ip)
		if !ok {
			return netip.Addr{}, netip.Addr{}, false
		}
		realIP = realIP.Unmap()
		if !slices.Contains(accepted, netip.PrefixFrom(realIP, realIP.BitLen())) {
			return netip.Addr{}, netip.Addr{}, false
		}
		fakeIP, exists := d.fakeIPManager.GetFakeIP(realIP)
		return realIP, fakeIP, exists
	}

	for _, answer := range reply.Answer {
		switch rr := answer.(type) {
		case *dns.A:
			if realIP, fakeIP, ok := fakeFor(rr.A); ok {
				rr.A = fakeIP.AsSlice()
				logger.Tracef("replaced real IP %s with fake IP %s in DNS response", realIP, fakeIP)
			}
		case *dns.AAAA:
			if realIP, fakeIP, ok := fakeFor(rr.AAAA); ok {
				// An IPv4-mapped answer gets an IPv4 fake IP, an AAAA record only packs 16 bytes
				rr.AAAA = net.IP(fakeIP.AsSlice()).To16()
				logger.Tracef("replaced real IP %s with fake IP %s in DNS response", realIP, fakeIP)
			}
		}
	}
}

func determinePrefixChanges(oldPrefixes, newPrefixes []netip.Prefix) (toAdd, toRemove []netip.Prefix) {
	prefixSet := make(map[netip.Prefix]bool)
	for _, prefix := range oldPrefixes {
		prefixSet[prefix] = false
	}
	for _, prefix := range newPrefixes {
		if _, exists := prefixSet[prefix]; exists {
			prefixSet[prefix] = true
		} else {
			toAdd = append(toAdd, prefix)
		}
	}
	for prefix, inUse := range prefixSet {
		if !inUse {
			toRemove = append(toRemove, prefix)
		}
	}
	return
}

// queryUpstreamDNS queries the upstream DNS server using netstack if available, otherwise uses regular client.
// Returns the DNS reply on success, or nil on error (error responses are written internally).
func (d *DnsInterceptor) queryUpstreamDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg, upstream string, upstreamIP netip.Addr, peerKey string, logger *log.Entry) *dns.Msg {
	startTime := time.Now()

	nsNet := d.wgInterface.GetNet()
	var reply *dns.Msg
	var err error

	if nsNet != nil {
		reply, err = nbdns.ExchangeWithNetstack(ctx, nsNet, r, upstream)
	} else {
		client, clientErr := nbdns.GetClientPrivate(d.wgInterface, upstreamIP, dnsTimeout)
		if clientErr != nil {
			d.writeDNSError(w, r, logger, fmt.Sprintf("create DNS client: %v", clientErr))
			return nil
		}
		reply, _, err = nbdns.ExchangeWithFallback(ctx, client, r, upstream)
	}

	if err == nil {
		return reply
	}

	if errors.Is(err, context.DeadlineExceeded) {
		elapsed := time.Since(startTime)
		peerInfo := d.debugPeerTimeout(upstreamIP, peerKey)
		logger.Errorf("peer DNS timeout after %v (timeout=%v) for domain=%s to peer %s (%s)%s - error: %v",
			elapsed.Truncate(time.Millisecond), dnsTimeout, r.Question[0].Name, upstreamIP.String(), peerKey, peerInfo, err)
	} else {
		logger.Errorf("failed to exchange DNS request with %s (%s) for domain=%s: %v", upstreamIP.String(), peerKey, r.Question[0].Name, err)
	}
	if err := w.WriteMsg(&dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeServerFailure, Id: r.Id}}); err != nil {
		logger.Errorf("failed writing DNS response: %v", err)
	}
	return nil
}

func (d *DnsInterceptor) debugPeerTimeout(peerIP netip.Addr, peerKey string) string {
	if d.statusRecorder == nil {
		return ""
	}

	peerState, err := d.statusRecorder.GetPeer(peerKey)
	if err != nil {
		return fmt.Sprintf(" (peer %s state error: %v)", peerKey[:8], err)
	}

	return fmt.Sprintf(" (peer %s)", nbdns.FormatPeerStatus(&peerState))
}

// answerAddr extracts the address of an A or AAAA record.
func answerAddr(answer dns.RR, resolvedDomain domain.Domain, logger *log.Entry) (netip.Addr, bool) {
	switch rr := answer.(type) {
	case *dns.A:
		addr, ok := netip.AddrFromSlice(rr.A)
		if !ok {
			logger.Tracef("failed to convert A record for domain=%s ip=%v", resolvedDomain, rr.A)
		}
		return addr, ok
	case *dns.AAAA:
		addr, ok := netip.AddrFromSlice(rr.AAAA)
		if !ok {
			logger.Tracef("failed to convert AAAA record for domain=%s ip=%v", resolvedDomain, rr.AAAA)
		}
		return addr, ok
	default:
		return netip.Addr{}, false
	}
}
