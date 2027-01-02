package routemanager

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbdns "github.com/netbirdio/netbird/client/internal/dns"
	"github.com/netbirdio/netbird/client/internal/routemanager/client"
	"github.com/netbirdio/netbird/client/internal/routemanager/notifier"
	"github.com/netbirdio/netbird/client/internal/routemanager/refcounter"
	"github.com/netbirdio/netbird/route"
	"github.com/netbirdio/netbird/shared/management/domain"
)

// batchRecorder keeps the registered domains and what of them a batch end applied.
type batchRecorder struct {
	nbdns.MockServer
	registered domain.List
	applied    domain.List
	begun      int
	ended      int
}

func (r *batchRecorder) BeginBatch() { r.begun++ }

func (r *batchRecorder) EndBatch() {
	r.ended++
	r.applied = append(domain.List(nil), r.registered...)
}

func TestUpdateSystemRoutesAppliesDNSOnPartialFailure(t *testing.T) {
	dnsServer := &batchRecorder{}
	dnsServer.RegisterHandlerFunc = func(domains domain.List, _ dns.Handler, _ int) {
		dnsServer.registered = append(dnsServer.registered, domains...)
	}

	manager := &DefaultManager{
		ctx:            context.Background(),
		dnsServer:      dnsServer,
		notifier:       notifier.NewNotifier(),
		activeRoutes:   map[route.HAUniqueID]client.RouteHandler{},
		useNewDNSRoute: true,
		routeRefCounter: refcounter.New(
			func(netip.Prefix, struct{}) (struct{}, error) { return struct{}{}, errors.New("file exists") },
			func(netip.Prefix, struct{}) error { return nil },
		),
	}

	err := manager.updateSystemRoutes(route.HAMap{
		"subnet": {{Network: netip.MustParsePrefix("192.0.2.0/24"), NetworkType: route.IPv4Network}},
		"domain": {{Domains: domain.List{"example.com"}, NetworkType: route.DomainNetwork}},
	})

	require.ErrorContains(t, err, "file exists", "the route failure must still be reported")
	assert.Equal(t, 1, dnsServer.begun, "one batch must be started")
	assert.Equal(t, 1, dnsServer.ended, "the batch must be ended once")
	assert.Equal(t, domain.List{"example.com"}, dnsServer.applied, "the domain of the other route must be applied")
}
