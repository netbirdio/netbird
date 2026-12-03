package server

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/mock/gomock"

	"github.com/netbirdio/netbird/management/internals/controllers/peerliveness"
	"github.com/netbirdio/netbird/management/internals/modules/peers"
	"github.com/netbirdio/netbird/management/internals/modules/peers/ephemeral"
	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
	"github.com/netbirdio/netbird/management/server/integrations/integrated_validator"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
)

type noopEphemeralManager struct{}

func (noopEphemeralManager) LoadInitialPeers(context.Context)                 {}
func (noopEphemeralManager) Stop()                                            {}
func (noopEphemeralManager) OnPeerConnected(context.Context, *nbpeer.Peer)    {}
func (noopEphemeralManager) OnPeerDisconnected(context.Context, *nbpeer.Peer) {}

func newStartTestServer(t *testing.T, liveness peerliveness.Controller) *BaseServer {
	t.Helper()
	t.Setenv(geolocationDisabledKey, "true")

	srv := NewServer(&Config{NbConfig: &nbconfig.Config{
		HttpConfig: &nbconfig.HttpServerConfig{CertFile: "missing.pem", CertKey: "missing.key"},
	}})
	Inject[peers.Manager](srv, peers.NewMockManager(gomock.NewController(t)))
	Inject[telemetry.AppMetrics](srv, &telemetry.MockAppMetrics{ExposeFunc: func(context.Context, int, string) error { return nil }})
	Inject[ephemeral.Manager](srv, noopEphemeralManager{})
	Inject[peerliveness.Controller](srv, liveness)
	return srv
}

func TestStart_ReleasesPeerLivenessWhenBootFailsAfterItStarted(t *testing.T) {
	liveness := peerliveness.NewMockController(gomock.NewController(t))
	liveness.EXPECT().Start(gomock.Any()).Return(nil)
	liveness.EXPECT().Release(gomock.Any()).Return(nil)

	require.ErrorContains(t, newStartTestServer(t, liveness).Start(context.Background()), "missing.pem")
}

func TestStart_DoesNotReleasePeerLivenessWhenItFailsToStart(t *testing.T) {
	liveness := peerliveness.NewMockController(gomock.NewController(t))
	liveness.EXPECT().Start(gomock.Any()).Return(errors.New("boom"))

	require.Error(t, newStartTestServer(t, liveness).Start(context.Background()))
}

func TestNetworkMapStore_UsesEngineResolvedByConnection(t *testing.T) {
	t.Setenv("NETBIRD_STORE_ENGINE", string(types.SqliteStoreEngine))

	srv := NewServer(&Config{NbConfig: &nbconfig.Config{Datadir: t.TempDir()}})
	ctrl := gomock.NewController(t)
	Inject[integrated_validator.IntegratedValidator](srv, integrated_validator.NewMockIntegratedValidator(ctrl))
	Inject[settings.Manager](srv, settings.NewMockManager(ctrl))
	Inject[telemetry.AppMetrics](srv, &telemetry.MockAppMetrics{GetMeterFunc: func() metric.Meter { return noop.NewMeterProvider().Meter("test") }})
	t.Cleanup(func() { require.NoError(t, srv.DBConn().Close()) })

	require.Empty(t, srv.Config.StoreConfig.Engine, "the engine must come from the environment, not the config")
	require.NotNil(t, srv.NetworkMapStore(), "an unset configured engine must not disable the network map store")
}

func TestSetupTLS_RequirePostQuantumWithoutCertificateFails(t *testing.T) {
	srv := NewServer(&Config{NbConfig: &nbconfig.Config{
		HttpConfig: &nbconfig.HttpServerConfig{RequirePostQuantumTLS: true},
	}})

	tlsEnabled, err := srv.setupTLS(context.Background())
	require.ErrorContains(t, err, "post-quantum TLS is required")
	require.False(t, tlsEnabled)
}

func TestSetupTLS_InjectedConfig(t *testing.T) {
	tests := []struct {
		name       string
		require    bool
		wantCurves []tls.CurveID
		wantMinVer uint16
	}{
		{name: "unchanged by default"},
		{
			name:       "restricted to post-quantum when required",
			require:    true,
			wantCurves: []tls.CurveID{tls.X25519MLKEM768},
			wantMinVer: tls.VersionTLS13,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := NewServer(&Config{
				NbConfig:  &nbconfig.Config{HttpConfig: &nbconfig.HttpServerConfig{RequirePostQuantumTLS: tt.require}},
				TLSConfig: &tls.Config{},
			})

			tlsEnabled, err := srv.setupTLS(context.Background())
			require.NoError(t, err)
			require.True(t, tlsEnabled)
			require.Equal(t, tt.wantCurves, srv.tlsConfig.CurvePreferences)
			require.Equal(t, tt.wantMinVer, srv.tlsConfig.MinVersion)
		})
	}
}
