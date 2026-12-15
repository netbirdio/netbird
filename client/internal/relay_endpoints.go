package internal

import (
	"math"
	"sort"

	log "github.com/sirupsen/logrus"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	relayClient "github.com/netbirdio/netbird/shared/relay/client"
)

// relayEndpoints flattens the relay groups into one entry per URL: home candidates by
// priority, then visit-only URLs, each in wire order. It returns nil when Management sent no
// groups, and the caller falls back to the plain URL list.
func relayEndpoints(cfg *mgmProto.RelayConfig) []relayClient.Endpoint {
	var endpoints []relayClient.Endpoint
	seen := make(map[string]relayClient.GroupID)

	for _, srv := range cfg.GetServers() {
		group := relayClient.GroupID(srv.GetId())
		if len(srv.GetToken()) == 0 {
			log.Warnf("relay group %q has no token, skipping its %d URLs", group, len(srv.GetUrls()))
			continue
		}
		stunPort := groupStunPort(srv)

		for _, u := range srv.GetUrls() {
			if u.GetUrl() == "" {
				continue
			}
			// A URL in two groups would carry two tokens: the first group wins.
			if first, ok := seen[u.GetUrl()]; ok {
				log.Warnf("relay URL %s is listed in groups %q and %q, keeping %q", u.GetUrl(), first, group, first)
				continue
			}
			seen[u.GetUrl()] = group

			endpoints = append(endpoints, relayClient.Endpoint{
				URL:      u.GetUrl(),
				Home:     u.Priority != nil,
				Priority: u.GetPriority(),
				Token:    srv.GetToken(),
				StunPort: stunPort,
				Group:    group,
			})
		}
	}

	sort.SliceStable(endpoints, func(i, j int) bool {
		a, b := endpoints[i], endpoints[j]
		if a.Home != b.Home {
			return a.Home
		}
		return a.Home && a.Priority < b.Priority
	})
	return endpoints
}

func groupStunPort(srv *mgmProto.RelayServer) uint16 {
	port := srv.GetStunPort()
	if port > math.MaxUint16 {
		log.Warnf("relay group %q has STUN port %d out of range, not using it for STUN", srv.GetId(), port)
		return 0
	}
	return uint16(port)
}
