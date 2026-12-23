package routemanager

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/dns"
	"github.com/netbirdio/netbird/client/internal/routemanager/client"
	"github.com/netbirdio/netbird/client/internal/routemanager/notifier"
	"github.com/netbirdio/netbird/route"
)

type batchRecorder struct {
	dns.MockServer
	begun, ended int
}

func (r *batchRecorder) BeginBatch() { r.begun++ }

func (r *batchRecorder) EndBatch() { r.ended++ }

type failingHandler struct{}

func (failingHandler) String() string                 { return "failing" }
func (failingHandler) AddRoute(context.Context) error { return errors.New("file exists") }
func (failingHandler) RemoveRoute() error             { return errors.New("no such route") }
func (failingHandler) AddAllowedIPs(string) error     { return nil }
func (failingHandler) RemoveAllowedIPs() error        { return nil }

func TestUpdateSystemRoutesEndsDNSBatchOnPartialFailure(t *testing.T) {
	dnsServer := &batchRecorder{}
	manager := &DefaultManager{
		dnsServer:    dnsServer,
		notifier:     notifier.NewNotifier(),
		activeRoutes: map[route.HAUniqueID]client.RouteHandler{"gone": failingHandler{}},
	}

	err := manager.updateSystemRoutes(route.HAMap{})

	require.Error(t, err, "the route failure must still be reported")
	assert.Equal(t, 1, dnsServer.begun, "one batch must be started")
	assert.Equal(t, 1, dnsServer.ended, "DNS changes of the other routes must be applied")
}
