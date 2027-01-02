package server

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/management-integrations/integrations"

	"github.com/netbirdio/netbird/management/internals/modules/agentnetwork"
	"github.com/netbirdio/netbird/management/internals/modules/exitnodes"
	exitnodesmanager "github.com/netbirdio/netbird/management/internals/modules/exitnodes/manager"
	"github.com/netbirdio/netbird/management/internals/modules/peers"
	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/domain/manager"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/proxy"
	proxymanager "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/proxy/manager"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service"
	nbreverseproxy "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service/manager"
	"github.com/netbirdio/netbird/management/internals/modules/zones"
	zonesManager "github.com/netbirdio/netbird/management/internals/modules/zones/manager"
	"github.com/netbirdio/netbird/management/internals/modules/zones/records"
	recordsManager "github.com/netbirdio/netbird/management/internals/modules/zones/records/manager"
	"github.com/netbirdio/netbird/management/server"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/geolocation"
	"github.com/netbirdio/netbird/management/server/groups"
	"github.com/netbirdio/netbird/management/server/idp"
	"github.com/netbirdio/netbird/management/server/networks"
	"github.com/netbirdio/netbird/management/server/networks/resources"
	"github.com/netbirdio/netbird/management/server/networks/routers"
	"github.com/netbirdio/netbird/management/server/types"

	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/users"
)

const (
	geolocationDisabledKey = "NB_DISABLE_GEOLOCATION"

	envGeolocationAsyncDownload   = "NB_GEOLOCATION_ASYNC_DOWNLOAD"
	envGeolocationDownloadTimeout = "NB_GEOLOCATION_DOWNLOAD_TIMEOUT"

	defaultGeolocationDownloadTimeout = 120 * time.Second
)

// isGeolocationAsyncByEnv reports whether a server that has no geolocation databases starts
// without waiting for them.
func isGeolocationAsyncByEnv() bool {
	val := os.Getenv(envGeolocationAsyncDownload)
	if val == "" {
		return false
	}
	async, err := strconv.ParseBool(val)
	if err != nil {
		log.Warnf("failed to parse %s: %v", envGeolocationAsyncDownload, err)
		return false
	}
	return async
}

// geolocationDownloadTimeoutByEnv returns how long the server start waits for missing
// geolocation databases.
func geolocationDownloadTimeoutByEnv() time.Duration {
	val := os.Getenv(envGeolocationDownloadTimeout)
	if val == "" {
		return defaultGeolocationDownloadTimeout
	}
	timeout, err := time.ParseDuration(val)
	if err != nil || timeout <= 0 {
		log.Warnf("invalid %s %q, using %s: set a positive duration such as 300s or 5m",
			envGeolocationDownloadTimeout, val, defaultGeolocationDownloadTimeout)
		return defaultGeolocationDownloadTimeout
	}
	return timeout
}

func (s *BaseServer) GeoLocationManager() geolocation.Geolocation {
	if os.Getenv(geolocationDisabledKey) == "true" {
		log.Info("geolocation service is disabled, skipping initialization")
		return nil
	}

	return Create(s, func() geolocation.Geolocation {
		geo := geolocation.NewBackgroundGeolocation(context.Background(), s.Config.Datadir, !s.disableGeoliteUpdate)
		switch {
		case geo.Available():
			log.Infof("geolocation service has been initialized from %s", s.Config.Datadir)
		case isGeolocationAsyncByEnv():
			log.Warnf("no geolocation databases in %s yet, location checks refuse peers until they are downloaded", s.Config.Datadir)
		default:
			timeout := geolocationDownloadTimeoutByEnv()
			ctx, cancel := context.WithTimeoutCause(context.Background(), timeout, fmt.Errorf("download not finished within %s", timeout))
			defer cancel()
			geo, err := geolocation.NewGeolocation(ctx, s.Config.Datadir, !s.disableGeoliteUpdate)
			if err != nil {
				log.Fatalf("load geolocation databases from %s: %v. Allow access to pkgs.netbird.io "+
					"(see https://docs.netbird.io/selfhosted/maintenance/geo-support), set a longer %s, or set %s=true to download them in the background",
					s.Config.Datadir, err, envGeolocationDownloadTimeout, envGeolocationAsyncDownload)
			}
			log.Infof("geolocation service has been initialized from %s", s.Config.Datadir)
			return geo
		}

		s.AfterInit(func(s *BaseServer) {
			locations := peerLocations{store: s.Store(), accountManager: s.AccountManager(), geo: geo, secondDelay: secondRefreshDelay}
			geo.Start(locations.refresh)
		})
		return geo
	})
}

func (s *BaseServer) PermissionsManager() permissions.Manager {
	return Create(s, func() permissions.Manager {
		return permissions.NewManager(s.Store())
	})
}

func (s *BaseServer) UsersManager() users.Manager {
	return Create(s, func() users.Manager {
		return users.NewManager(s.Store())
	})
}

func (s *BaseServer) SettingsManager() settings.Manager {
	return Create(s, func() settings.Manager {
		extraSettingsManager := integrations.NewManager(s.EventStore())

		idpConfig := settings.IdpConfig{}
		if s.Config.EmbeddedIdP != nil && s.Config.EmbeddedIdP.Enabled {
			idpConfig.EmbeddedIdpEnabled = true
			idpConfig.LocalAuthDisabled = s.Config.EmbeddedIdP.LocalAuthDisabled
		}

		return settings.NewManager(s.Store(), s.UsersManager(), extraSettingsManager, idpConfig)
	})
}

func (s *BaseServer) PeersManager() peers.Manager {
	return Create(s, func() peers.Manager {
		manager := peers.NewManager(s.Store(), s.PeerLiveness())
		s.AfterInit(func(s *BaseServer) {
			manager.SetNetworkMapController(s.NetworkMapController())
			manager.SetIntegratedPeerValidator(s.IntegratedValidator())
			manager.SetAccountManager(s.AccountManager())
		})
		return manager
	})
}

func (s *BaseServer) AccountManager() account.Manager {
	return Create(s, func() account.Manager {
		accountManager, err := server.BuildManager(context.Background(), s.Config, s.Store(), s.NetworkMapController(), s.JobManager(), s.IdpManager(), s.mgmtSingleAccModeDomain, s.EventStore(), s.GeoLocationManager(), s.userDeleteFromIDPEnabled, s.IntegratedValidator(), s.Metrics(), s.SettingsManager(), s.PermissionsManager(), s.Config.DisableDefaultPolicy, s.CacheStore(), s.PeerLiveness())
		if err != nil {
			log.Fatalf("failed to create account service: %v", err)
		}

		s.AfterInit(func(s *BaseServer) {
			accountManager.SetServiceManager(s.ServiceManager())
			accountManager.AddAccountDeletionHook(s.AgentNetworkManager().RemoveAccountGateway)
		})

		return accountManager
	})
}

func isMFAEnabledForAccount(accounts []*types.Account) bool {
	if len(accounts) != 1 {
		return false
	}

	settings := accounts[0].Settings
	return settings != nil && settings.LocalMfaEnabled
}

func (s *BaseServer) IdpManager() idp.Manager {
	return Create(s, func() idp.Manager {
		// Use embedded IdP service if embedded Dex is configured and enabled.
		// Legacy IdpManager won't be used anymore even if configured.
		embeddedEnabled := s.Config.EmbeddedIdP != nil && s.Config.EmbeddedIdP.Enabled
		if embeddedEnabled {
			embeddedMgr, err := idp.NewEmbeddedIdPManager(context.Background(), s.Config.EmbeddedIdP, s.Metrics())
			if err != nil {
				log.Fatalf("failed to create embedded IDP service: %v", err)
			}

			if val := isMFAEnabledForAccount(s.Store().GetAllAccounts(context.Background())); val {
				if err := embeddedMgr.SetMFAEnabled(context.Background(), val); err != nil {
					log.Errorf("failed to set MFA enabled on embedded IDP: %v", err)
				}
			}

			return embeddedMgr
		}

		// Fall back to external IdP service
		if s.Config.IdpManagerConfig != nil {
			idpManager, err := idp.NewManager(context.Background(), *s.Config.IdpManagerConfig, s.Metrics())
			if err != nil {
				log.Fatalf("failed to create IDP service: %v", err)
			}

			return idpManager
		}

		return nil
	})
}

// OAuthConfigProvider is only relevant when we have an embedded IdP service. Otherwise must be nil
func (s *BaseServer) OAuthConfigProvider() idp.OAuthConfigProvider {
	if s.Config.EmbeddedIdP == nil || !s.Config.EmbeddedIdP.Enabled {
		return nil
	}

	idpManager := s.IdpManager()
	if idpManager == nil {
		return nil
	}

	// Reuse the EmbeddedIdPManager instance from IdpManager
	// EmbeddedIdPManager implements both idp.Manager and idp.OAuthConfigProvider
	if provider, ok := idpManager.(idp.OAuthConfigProvider); ok {
		return provider
	}
	return nil
}

func (s *BaseServer) GroupsManager() groups.Manager {
	return Create(s, func() groups.Manager {
		return groups.NewManager(s.Store(), s.AccountManager())
	})
}

func (s *BaseServer) ResourcesManager() resources.Manager {
	return Create(s, func() resources.Manager {
		return resources.NewManager(s.Store(), s.GroupsManager(), s.AccountManager(), s.ServiceManager())
	})
}

func (s *BaseServer) RoutesManager() routers.Manager {
	return Create(s, func() routers.Manager {
		return routers.NewManager(s.Store(), s.AccountManager())
	})
}

func (s *BaseServer) NetworksManager() networks.Manager {
	return Create(s, func() networks.Manager {
		return networks.NewManager(s.Store(), s.ResourcesManager(), s.RoutesManager(), s.AccountManager())
	})
}

func (s *BaseServer) AgentNetworkManager() agentnetwork.Manager {
	return Create(s, func() agentnetwork.Manager {
		mgr := agentnetwork.NewManager(
			s.Store(),
			s.AccountManager(),
			s.ServiceProxyController(),
		)
		// Sweep expired agent-network access logs per account retention,
		// reusing the reverse-proxy cleanup interval config.
		mgr.StartAccessLogCleanup(
			context.Background(),
			s.Config.ReverseProxy.AccessLogCleanupIntervalHours,
		)
		return mgr
	})
}

func (s *BaseServer) ZonesManager() zones.Manager {
	return Create(s, func() zones.Manager {
		return zonesManager.NewManager(s.Store(), s.AccountManager(), s.DNSDomain())
	})
}

func (s *BaseServer) ExitNodesManager() exitnodes.Manager {
	return Create(s, func() exitnodes.Manager {
		return exitnodesmanager.NewManager(exitnodesmanager.NewRepository(s.DBConn()), s.DBConn(), s.Store(), s.AccountManager())
	})
}

func (s *BaseServer) RecordsManager() records.Manager {
	return Create(s, func() records.Manager {
		return recordsManager.NewManager(s.Store(), s.AccountManager())
	})
}

func (s *BaseServer) ServiceManager() service.Manager {
	return Create(s, func() service.Manager {
		return nbreverseproxy.NewManager(s.Store(), s.AccountManager(), s.ServiceProxyController(), s.ProxyManager(), s.ReverseProxyDomainManager())
	})
}

func (s *BaseServer) ProxyManager() proxy.Manager {
	return Create(s, func() proxy.Manager {
		manager, err := proxymanager.NewManager(s.Store(), s.Metrics().GetMeter())
		if err != nil {
			log.Fatalf("failed to create proxy manager: %v", err)
		}
		return manager
	})
}

func (s *BaseServer) ReverseProxyDomainManager() *manager.Manager {
	return Create(s, func() *manager.Manager {
		m := manager.NewManager(s.Store(), s.ProxyManager(), s.AccountManager())
		return &m
	})
}
