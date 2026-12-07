package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	cacheStore "github.com/eko/gocache/lib/v4/store"
	"github.com/eko/gocache/store/redis/v4"
	"github.com/rs/xid"
	log "github.com/sirupsen/logrus"
	"github.com/vmihailenco/msgpack/v5"
	"golang.org/x/exp/maps"

	nbdns "github.com/netbirdio/netbird/dns"
	"github.com/netbirdio/netbird/formatter/hook"
	"github.com/netbirdio/netbird/idp/dex"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	"github.com/netbirdio/netbird/management/internals/controllers/peerliveness"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service"
	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/affectedpeers"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/geolocation"
	"github.com/netbirdio/netbird/management/server/idp"
	"github.com/netbirdio/netbird/management/server/integrations/integrated_validator"
	"github.com/netbirdio/netbird/management/server/job"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/posture"
	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/management/server/util"
	"github.com/netbirdio/netbird/route"
	"github.com/netbirdio/netbird/shared/auth"
	nbdomain "github.com/netbirdio/netbird/shared/management/domain"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/shared/management/status"
)

const (
	peerSchedulerRetryInterval = 3 * time.Second
	emptyUserID                = "empty user ID in claims"
	errorGettingDomainAccIDFmt = "error getting account ID by private domain: %v"
	envDisableIdPUserBackfill  = "NB_DISABLE_IDP_USER_BACKFILL"
)

type userLoggedInOnce bool

func cacheEntryExpiration() time.Duration {
	r := util.RandIntn(int(nbcache.DefaultIDPCacheExpirationMax.Milliseconds()-nbcache.DefaultIDPCacheExpirationMin.Milliseconds())) + int(nbcache.DefaultIDPCacheExpirationMin.Milliseconds())
	return time.Duration(r) * time.Millisecond
}

type DefaultAccountManager struct {
	Store store.Store
	// cacheMux and cacheLoading helps to make sure that only a single cache reload runs at a time per accountID
	cacheMux sync.Mutex
	// cacheLoading keeps the accountIDs that are currently reloading. The accountID has to be removed once cache has been reloaded
	cacheLoading         map[string]chan struct{}
	networkMapController network_map.Controller
	jobManager           *job.Manager
	idpManager           idp.Manager
	cacheManager         *nbcache.AccountUserDataCache
	externalCacheManager nbcache.UserDataCache
	ctx                  context.Context
	eventStore           activity.Store
	geo                  geolocation.Geolocation

	requestBuffer *AccountRequestBuffer

	settingsManager settings.Manager
	serviceManager  service.Manager
	peerLiveness    peerliveness.Controller

	// config contains the management server configuration
	config *nbconfig.Config

	// singleAccountMode indicates whether the instance has a single account.
	// If true, then every new user will end up under the same account.
	// This value will be set to false if management service has more than one account.
	singleAccountMode bool
	// singleAccountModeDomain is a domain to use in singleAccountMode setup
	singleAccountModeDomain string

	peerLoginExpiry Scheduler

	peerInactivityExpiry Scheduler

	certChallenges *certChallengeRefresher

	// userDeleteFromIDPEnabled allows to delete user from IDP when user is deleted from account
	userDeleteFromIDPEnabled bool

	integratedPeerValidator integrated_validator.IntegratedValidator

	metrics telemetry.AppMetrics

	permissionsManager permissions.Manager

	disableDefaultPolicy bool

	deletionHooksMu sync.RWMutex
	deletionHooks   []account.DeletionHook
}

var _ account.Manager = (*DefaultAccountManager)(nil)

func (am *DefaultAccountManager) SetServiceManager(serviceManager service.Manager) {
	am.serviceManager = serviceManager
}

// AddAccountDeletionHook registers hook to run on every account deletion. Hooks run in
// registration order, and the first one to fail stops the rest and aborts the deletion.
// It panics on a nil hook: dropping one silently would skip that hook's cleanup on every
// deletion, so the wiring bug surfaces at startup instead.
func (am *DefaultAccountManager) AddAccountDeletionHook(hook account.DeletionHook) {
	if hook == nil {
		panic("nil account deletion hook")
	}
	am.deletionHooksMu.Lock()
	defer am.deletionHooksMu.Unlock()
	am.deletionHooks = append(am.deletionHooks, hook)
}

func (am *DefaultAccountManager) runAccountDeletionHooks(ctx context.Context, accountID string) error {
	am.deletionHooksMu.RLock()
	hooks := slices.Clone(am.deletionHooks)
	am.deletionHooksMu.RUnlock()

	for _, hook := range hooks {
		if err := hook(ctx, accountID); err != nil {
			return fmt.Errorf("account deletion hook: %w", err)
		}
	}
	return nil
}

func isUniqueConstraintError(err error) bool {
	switch {
	case strings.Contains(err.Error(), "(SQLSTATE 23505)"),
		strings.Contains(err.Error(), "UNIQUE constraint failed"):
		return true

	default:
		return false
	}
}

// getJWTGroupsChanges calculates the changes needed to sync a user's JWT groups.
// Returns a bool indicating if there are changes in the JWT group membership, the updated user AutoGroups,
// newly groups to create and an error if any occurred.
func (am *DefaultAccountManager) getJWTGroupsChanges(user *types.User, groups []*types.Group, groupNames []string) (bool, []string, []*types.Group, error) {
	existedGroupsByName := make(map[string]*types.Group)
	for _, group := range groups {
		existedGroupsByName[group.Name] = group
	}

	newUserAutoGroups, jwtGroupsMap := separateGroups(user.AutoGroups, groups)

	groupsToAdd := util.Difference(groupNames, maps.Keys(jwtGroupsMap))
	groupsToRemove := util.Difference(maps.Keys(jwtGroupsMap), groupNames)

	// If no groups are added or removed, we should not sync account
	if len(groupsToAdd) == 0 && len(groupsToRemove) == 0 {
		return false, nil, nil, nil
	}

	newGroupsToCreate := make([]*types.Group, 0)

	var modified bool
	for _, name := range groupsToAdd {
		group, exists := existedGroupsByName[name]
		if !exists {
			group = &types.Group{
				ID:        xid.New().String(),
				AccountID: user.AccountID,
				Name:      name,
				Issued:    types.GroupIssuedJWT,
			}
			newGroupsToCreate = append(newGroupsToCreate, group)
		}
		if group.Issued == types.GroupIssuedJWT {
			newUserAutoGroups = append(newUserAutoGroups, group.ID)
			modified = true
		}
	}

	for name, id := range jwtGroupsMap {
		if !slices.Contains(groupsToRemove, name) {
			newUserAutoGroups = append(newUserAutoGroups, id)
			continue
		}
		modified = true
	}

	return modified, newUserAutoGroups, newGroupsToCreate, nil
}

// BuildManager creates a new DefaultAccountManager with all dependencies.
func BuildManager(
	ctx context.Context,
	config *nbconfig.Config,
	store store.Store,
	networkMapController network_map.Controller,
	jobManager *job.Manager,
	idpManager idp.Manager,
	singleAccountModeDomain string,
	eventStore activity.Store,
	geo geolocation.Geolocation,
	userDeleteFromIDPEnabled bool,
	integratedPeerValidator integrated_validator.IntegratedValidator,
	metrics telemetry.AppMetrics,
	settingsManager settings.Manager,
	permissionsManager permissions.Manager,
	disableDefaultPolicy bool,
	sharedCacheStore cacheStore.StoreInterface,
	peerLiveness peerliveness.Controller,
) (*DefaultAccountManager, error) {
	start := time.Now()
	defer func() {
		log.WithContext(ctx).Debugf("took %v to instantiate account manager", time.Since(start))
	}()

	am := &DefaultAccountManager{
		Store:                    store,
		config:                   config,
		geo:                      geo,
		networkMapController:     networkMapController,
		jobManager:               jobManager,
		idpManager:               idpManager,
		ctx:                      context.Background(),
		cacheMux:                 sync.Mutex{},
		cacheLoading:             map[string]chan struct{}{},
		eventStore:               eventStore,
		peerLoginExpiry:          NewDefaultScheduler(),
		peerInactivityExpiry:     NewDefaultScheduler(),
		userDeleteFromIDPEnabled: userDeleteFromIDPEnabled,
		integratedPeerValidator:  integratedPeerValidator,
		metrics:                  metrics,
		requestBuffer:            NewAccountRequestBuffer(ctx, store),
		settingsManager:          settingsManager,
		permissionsManager:       permissionsManager,
		disableDefaultPolicy:     disableDefaultPolicy,
		peerLiveness:             peerLiveness,
	}

	am.certChallenges = newCertChallengeRefresher(am.refreshCertificateChallenges)

	am.networkMapController.StartWarmup(ctx)

	accountsCounter, err := store.GetAccountsCounter(ctx)
	if err != nil {
		log.WithContext(ctx).Error(err)
	}

	if IsEmbeddedIdp(idpManager) && accountsCounter > 1 {
		log.WithContext(ctx).Warnf("embedded IdP requires a single account, found %d", accountsCounter)
	}

	// enable single account mode only if configured by user and number of existing accounts is not grater than 1
	am.singleAccountMode = singleAccountModeDomain != "" && accountsCounter <= 1
	if am.singleAccountMode {
		if !nbdomain.IsValidDomainNoWildcard(singleAccountModeDomain) {
			return nil, status.Errorf(status.InvalidArgument, "invalid domain \"%s\" provided for a single account mode. Please review your input for --single-account-mode-domain", singleAccountModeDomain)
		}
		am.singleAccountModeDomain = singleAccountModeDomain
		log.WithContext(ctx).Infof("single account mode enabled, accounts number %d", accountsCounter)
	} else {
		log.WithContext(ctx).Infof("single account mode disabled, accounts number %d", accountsCounter)
	}

	am.externalCacheManager = nbcache.NewUserDataCache(sharedCacheStore)
	am.cacheManager = nbcache.NewAccountUserDataCache(am.loadAccount, sharedCacheStore)

	if !isNil(am.idpManager) && !IsEmbeddedIdp(am.idpManager) {
		go func() {
			err := am.warmupIDPCache(ctx, sharedCacheStore)
			if err != nil {
				log.WithContext(ctx).Warnf("failed warming up cache due to error: %v", err)
				// todo retry?
				return
			}
		}()
	}

	am.integratedPeerValidator.SetPeerInvalidationListener(func(accountID string, peerIDs []string) {
		am.onPeersInvalidated(ctx, accountID, peerIDs)
	})
	am.integratedPeerValidator.SetPeerValidationChangeListener(func(accountID string, peerIDs []string) {
		am.onPeerValidationChanged(ctx, accountID, peerIDs)
	})

	// Started last: a manager that fails to build is never returned, so nothing would
	// stop its refresher.
	am.certChallenges.Start(ctx)

	return am, nil
}

func (am *DefaultAccountManager) GetExternalCacheManager() account.ExternalCacheManager {
	return am.externalCacheManager
}

func (am *DefaultAccountManager) GetIdpManager() idp.Manager {
	return am.idpManager
}

// fillIntegrationExtraSettings sets the integration-owned extra fields on the returned
// settings of an update that omitted extra, since the stored row never holds them. The
// update is already persisted, so a failed read leaves the settings as they are.
func (am *DefaultAccountManager) fillIntegrationExtraSettings(ctx context.Context, accountID string, settings *types.Settings) {
	if settings.Extra == nil {
		return
	}

	current, err := am.settingsManager.GetSettings(ctx, accountID, activity.SystemInitiator)
	if err != nil {
		log.WithContext(ctx).Warnf("failed to read integration extra settings for account %s: %v", accountID, err)
		return
	}
	if current.Extra == nil {
		return
	}

	// Copy so the struct shared with the previously loaded settings is not mutated.
	settings.Extra = settings.Extra.Copy()
	settings.Extra.CopyIntegrationFieldsFrom(current.Extra)
}

// UpdateAccountSettings updates Account settings.
// Only users with role UserRoleAdmin can update the account.
// User that performs the update has to belong to the account.
// Returns an updated Settings
func (am *DefaultAccountManager) UpdateAccountSettings(ctx context.Context, accountID, userID string, newSettings *types.Settings) (*types.Settings, error) {
	allowed, ctx, err := am.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Settings, operations.Update)
	if err != nil {
		return nil, fmt.Errorf("failed to validate user permissions: %w", err)
	}

	if !allowed {
		return nil, status.NewPermissionDeniedError()
	}

	// Canonicalize the incoming range so a caller-supplied prefix with host bits
	// (e.g. 100.64.1.1/16) compares equal to the masked form stored on network.Net.
	newSettings.NetworkRange = newSettings.NetworkRange.Masked()

	// The integration-owned extra fields are not stored in the account settings row, so an
	// update that omits extra must leave them to the integration instead of zeroing them.
	extraSupplied := newSettings.Extra != nil

	var oldSettings *types.Settings
	var updateAccountPeers bool
	var groupChangesAffectPeers bool
	var reloadReverseProxy bool
	var effectiveOldNetworkRange netip.Prefix
	var ipv6Changed bool
	var ipv6Snap *affectedpeers.Snapshot
	var ipv6Change affectedpeers.Change

	err = am.Store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		var groupsUpdated bool

		oldSettings, err = transaction.GetAccountSettings(ctx, store.LockingStrengthUpdate, accountID)
		if err != nil {
			return err
		}

		if oldSettings.PQMLKEMMode == "" {
			oldSettings.PQMLKEMMode = types.PQMLKEMModeOff
		}
		if newSettings.PQMLKEMMode == "" {
			newSettings.PQMLKEMMode = oldSettings.PQMLKEMMode
		}
		if newSettings.PQMLKEMGroups == nil {
			newSettings.PQMLKEMGroups = oldSettings.PQMLKEMGroups
		}

		if err = am.validateSettingsUpdate(ctx, transaction, newSettings, oldSettings, userID, accountID); err != nil {
			return err
		}

		// No lock: the transaction already holds Settings(Update), and network.Net is
		// only mutated by reallocateAccountPeerIPs, which is reachable only through
		// this same code path. A Share lock here would extend an unnecessary row lock
		// and complicate ordering against updatePeerIPv6InTransaction.
		network, err := transaction.GetAccountNetwork(ctx, store.LockingStrengthNone, accountID)
		if err != nil {
			return fmt.Errorf("get account network: %w", err)
		}
		effectiveOldNetworkRange = prefixFromIPNet(network.Net)

		if oldSettings.Extra != nil && newSettings.Extra != nil &&
			oldSettings.Extra.PeerApprovalEnabled && !newSettings.Extra.PeerApprovalEnabled {
			approvedCount, err := transaction.ApproveAccountPeers(ctx, accountID)
			if err != nil {
				return fmt.Errorf("failed to approve pending peers: %w", err)
			}

			if approvedCount > 0 {
				log.WithContext(ctx).Debugf("approved %d pending peers in account %s", approvedCount, accountID)
				updateAccountPeers = true
			}
		}

		if newSettings.NetworkRange.IsValid() && newSettings.NetworkRange != effectiveOldNetworkRange {
			if err = am.reallocateAccountPeerIPs(ctx, transaction, accountID, newSettings.NetworkRange); err != nil {
				return err
			}
			reloadReverseProxy = true
			updateAccountPeers = true
		}

		if ipv6SettingsChanged(oldSettings, newSettings) {
			if ipv6Change, err = am.applyIPv6SettingsChange(ctx, transaction, accountID, oldSettings, newSettings); err != nil {
				return err
			}
			ipv6Changed = true
		}

		if oldSettings.RoutingPeerDNSResolutionEnabled != newSettings.RoutingPeerDNSResolutionEnabled ||
			oldSettings.LazyConnectionEnabled != newSettings.LazyConnectionEnabled ||
			oldSettings.DNSDomain != newSettings.DNSDomain ||
			oldSettings.AutoUpdateVersion != newSettings.AutoUpdateVersion ||
			oldSettings.AutoUpdateAlways != newSettings.AutoUpdateAlways ||
			oldSettings.PeerLoginExpirationEnabled != newSettings.PeerLoginExpirationEnabled ||
			oldSettings.PeerLoginExpiration != newSettings.PeerLoginExpiration ||
			oldSettings.MetricsPushEnabled != newSettings.MetricsPushEnabled ||
			oldSettings.PQMLKEMMode != newSettings.PQMLKEMMode ||
			!slices.Equal(oldSettings.PQMLKEMGroups, newSettings.PQMLKEMGroups) {
			// Session deadline is derived from LastLogin + PeerLoginExpiration
			// on every Login/Sync response. Without a fan-out push, connected
			// peers keep the deadline they received at login time and only see
			// the new value after the next unrelated NetworkMap change. Add
			// these two fields to the trigger list so admin-side expiry tweaks
			// (e.g. shortening from 24h to 1h) reach every connected peer
			// within seconds, which is what the proactive-warning feature
			// relies on (see client/internal/auth/sessionwatch).
			updateAccountPeers = true
		}

		if oldSettings.GroupsPropagationEnabled != newSettings.GroupsPropagationEnabled && newSettings.GroupsPropagationEnabled {
			groupsUpdated, groupChangesAffectPeers, err = am.propagateUserGroupMemberships(ctx, transaction, accountID)
			if err != nil {
				return err
			}
		}

		if newSettings.Extra == nil {
			newSettings.Extra = oldSettings.Extra
		}

		if err = transaction.SaveAccountSettings(ctx, accountID, newSettings); err != nil {
			return err
		}

		if updateAccountPeers || groupsUpdated || ipv6Changed {
			if err = transaction.IncrementNetworkSerial(ctx, accountID); err != nil {
				return err
			}
		}

		// A full account refresh already covers the IPv6 change, so the affected-peers
		// snapshot is only needed when nothing account-wide changed.
		if ipv6Changed && !updateAccountPeers && !groupChangesAffectPeers {
			if ipv6Snap, err = affectedpeers.Load(ctx, transaction, accountID, ipv6Change); err != nil {
				return fmt.Errorf("load affected peers: %w", err)
			}
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	var extraSettingsChanged bool
	if extraSupplied {
		extraSettingsChanged, err = am.settingsManager.UpdateExtraSettings(ctx, accountID, userID, newSettings.Extra)
		if err != nil {
			return nil, err
		}
	} else {
		am.fillIntegrationExtraSettings(ctx, accountID, newSettings)
	}

	am.handleRoutingPeerDNSResolutionSettings(ctx, oldSettings, newSettings, userID, accountID)
	am.handleLazyConnectionSettings(ctx, oldSettings, newSettings, userID, accountID)
	am.handlePeerLoginExpirationSettings(ctx, oldSettings, newSettings, userID, accountID)
	am.handleGroupsPropagationSettings(ctx, oldSettings, newSettings, userID, accountID)
	am.handleAutoUpdateVersionSettings(ctx, oldSettings, newSettings, userID, accountID)
	am.handleAutoUpdateAlwaysSettings(ctx, oldSettings, newSettings, userID, accountID)
	am.handlePeerExposeSettings(ctx, oldSettings, newSettings, userID, accountID)
	am.handleMetricsPushSettings(ctx, oldSettings, newSettings, userID, accountID)
	am.handlePQMLKEMModeSettings(ctx, oldSettings, newSettings, userID, accountID)
	am.handlePeerHostnameCollisionSettings(ctx, oldSettings, newSettings, userID, accountID)
	if err = am.handleInactivityExpirationSettings(ctx, oldSettings, newSettings, userID, accountID); err != nil {
		return nil, err
	}
	if err = am.handleLocalMfaSettings(ctx, oldSettings, newSettings, userID, accountID); err != nil {
		return nil, err
	}
	if oldSettings.DNSDomain != newSettings.DNSDomain {
		eventMeta := map[string]any{
			"old_dns_domain": oldSettings.DNSDomain,
			"new_dns_domain": newSettings.DNSDomain,
		}
		am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountDNSDomainUpdated, eventMeta)
	}
	if newSettings.NetworkRange.IsValid() && newSettings.NetworkRange != effectiveOldNetworkRange {
		eventMeta := map[string]any{
			"old_network_range": effectiveOldNetworkRange.String(),
			"new_network_range": newSettings.NetworkRange.String(),
		}
		am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountNetworkRangeUpdated, eventMeta)
	}
	oldIPv6On := len(oldSettings.IPv6EnabledGroups) > 0
	newIPv6On := len(newSettings.IPv6EnabledGroups) > 0
	if oldIPv6On != newIPv6On {
		if newIPv6On {
			am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountIPv6Enabled, nil)
		} else {
			am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountIPv6Disabled, nil)
		}
	}
	if oldSettings.NetworkRangeV6 != newSettings.NetworkRangeV6 {
		eventMeta := map[string]any{
			"old_network_range_v6": oldSettings.NetworkRangeV6.String(),
			"new_network_range_v6": newSettings.NetworkRangeV6.String(),
		}
		am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountNetworkRangeUpdated, eventMeta)
	}
	if reloadReverseProxy {
		if err = am.serviceManager.ReloadAllServicesForAccount(context.WithoutCancel(ctx), accountID); err != nil {
			log.WithContext(ctx).Warnf("failed to reload all services for account %s: %v", accountID, err)
		}
	}

	switch {
	case updateAccountPeers || extraSettingsChanged || groupChangesAffectPeers:
		go am.UpdateAccountPeers(context.WithoutCancel(ctx), accountID, types.UpdateReason{Resource: types.UpdateResourceAccountSettings, Operation: types.UpdateOperationUpdate})
	case ipv6Snap != nil:
		am.ExpandAndUpdateAffected(ctx, accountID, ipv6Snap, ipv6Change, types.UpdateReason{Resource: types.UpdateResourceAccountSettings, Operation: types.UpdateOperationUpdate})
	}

	return newSettings, nil
}

// applyIPv6SettingsChange reconciles peer IPv6 addresses for new IPv6 settings and
// returns the affected-peers change: peers whose address changed refresh together
// with every peer that reaches them. On a range change every peer holding an address
// also refreshes itself, since its interface prefix comes from the account range even
// when its address stays inside the new one.
func (am *DefaultAccountManager) applyIPv6SettingsChange(ctx context.Context, transaction store.Store, accountID string, oldSettings, newSettings *types.Settings) (affectedpeers.Change, error) {
	result, err := am.updatePeerIPv6Addresses(ctx, transaction, accountID, newSettings)
	if err != nil {
		return affectedpeers.Change{}, err
	}

	change := affectedpeers.Change{ChangedPeerIDs: result.changed}
	if oldSettings.NetworkRangeV6 != newSettings.NetworkRangeV6 {
		change.OutputPeerIDs = result.withIPv6
	}
	return change, nil
}

func ipv6SettingsChanged(old, updated *types.Settings) bool {
	if old.NetworkRangeV6 != updated.NetworkRangeV6 {
		return true
	}
	oldGroups := slices.Clone(old.IPv6EnabledGroups)
	newGroups := slices.Clone(updated.IPv6EnabledGroups)
	slices.Sort(oldGroups)
	slices.Sort(newGroups)
	return !slices.Equal(oldGroups, newGroups)
}

// prefixFromIPNet returns the overlay prefix actually allocated on the account
// network, or an invalid prefix if none is set. Settings.NetworkRange is a
// user-facing override that is empty on legacy accounts, so the effective
// range must be read from network.Net to compare against an incoming update.
func prefixFromIPNet(ipNet net.IPNet) netip.Prefix {
	if ipNet.IP == nil {
		return netip.Prefix{}
	}
	addr, ok := netip.AddrFromSlice(ipNet.IP)
	if !ok {
		return netip.Prefix{}
	}
	ones, _ := ipNet.Mask.Size()
	return netip.PrefixFrom(addr.Unmap(), ones)
}

func (am *DefaultAccountManager) validateSettingsUpdate(ctx context.Context, transaction store.Store, newSettings, oldSettings *types.Settings, userID, accountID string) error {
	halfYearLimit := 180 * 24 * time.Hour
	if newSettings.PeerLoginExpiration > halfYearLimit {
		return status.Errorf(status.InvalidArgument, "peer login expiration can't be larger than 180 days")
	}

	if newSettings.PeerLoginExpiration < time.Hour {
		return status.Errorf(status.InvalidArgument, "peer login expiration can't be smaller than one hour")
	}

	if newSettings.DNSDomain != "" && !nbdomain.IsValidDomainNoWildcard(newSettings.DNSDomain) {
		return status.Errorf(status.InvalidArgument, "invalid domain \"%s\" provided for DNS domain", newSettings.DNSDomain)
	}

	if newSettings.DNSDomain != oldSettings.DNSDomain && newSettings.DNSDomain != "" {
		existingZone, err := transaction.GetZoneByDomain(ctx, accountID, newSettings.DNSDomain)
		if err != nil {
			if sErr, ok := status.FromError(err); !ok || sErr.Type() != status.NotFound {
				return fmt.Errorf("failed to check existing zone: %w", err)
			}
		}
		if existingZone != nil {
			return status.Errorf(status.InvalidArgument, "peer DNS domain %s conflicts with existing custom DNS zone", newSettings.DNSDomain)
		}
	}

	if err := validateIPv6EnabledGroups(ctx, transaction, accountID, newSettings.IPv6EnabledGroups); err != nil {
		return err
	}

	if !newSettings.PQMLKEMMode.IsValid() {
		return status.Errorf(status.InvalidArgument, "invalid ML-KEM mode %q", newSettings.PQMLKEMMode)
	}

	if err := validateSettingsGroups(ctx, transaction, accountID, newSettings.PQMLKEMGroups, "ML-KEM"); err != nil {
		return err
	}

	return am.integratedPeerValidator.ValidateExtraSettings(ctx, newSettings.Extra, oldSettings.Extra, userID, accountID)
}

// validateIPv6EnabledGroups checks that all referenced IPv6-enabled group IDs exist in the account.
func validateIPv6EnabledGroups(ctx context.Context, transaction store.Store, accountID string, groupIDs []string) error {
	return validateSettingsGroups(ctx, transaction, accountID, groupIDs, "IPv6 enabled")
}

// validateSettingsGroups checks that all group IDs a setting references exist in the account.
// setting names the setting in the error.
func validateSettingsGroups(ctx context.Context, transaction store.Store, accountID string, groupIDs []string, setting string) error {
	if len(groupIDs) == 0 {
		return nil
	}

	groups, err := transaction.GetAccountGroups(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return fmt.Errorf("get groups for %s validation: %w", setting, err)
	}

	existing := make(map[string]struct{}, len(groups))
	for _, g := range groups {
		existing[g.ID] = struct{}{}
	}

	for _, gid := range groupIDs {
		if _, ok := existing[gid]; !ok {
			return status.Errorf(status.InvalidArgument, "%s group %s does not exist", setting, gid)
		}
	}

	return nil
}

func (am *DefaultAccountManager) handleRoutingPeerDNSResolutionSettings(ctx context.Context, oldSettings, newSettings *types.Settings, userID, accountID string) {
	if oldSettings.RoutingPeerDNSResolutionEnabled != newSettings.RoutingPeerDNSResolutionEnabled {
		if newSettings.RoutingPeerDNSResolutionEnabled {
			am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountRoutingPeerDNSResolutionEnabled, nil)
		} else {
			am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountRoutingPeerDNSResolutionDisabled, nil)
		}
	}
}

func (am *DefaultAccountManager) handleLazyConnectionSettings(ctx context.Context, oldSettings, newSettings *types.Settings, userID, accountID string) {
	if oldSettings.LazyConnectionEnabled != newSettings.LazyConnectionEnabled {
		if newSettings.LazyConnectionEnabled {
			am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountLazyConnectionEnabled, nil)
		} else {
			am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountLazyConnectionDisabled, nil)
		}
	}
}

func (am *DefaultAccountManager) handleMetricsPushSettings(ctx context.Context, oldSettings, newSettings *types.Settings, userID, accountID string) {
	if oldSettings.MetricsPushEnabled != newSettings.MetricsPushEnabled {
		if newSettings.MetricsPushEnabled {
			am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountMetricsPushEnabled, nil)
		} else {
			am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountMetricsPushDisabled, nil)
		}
	}
}

func (am *DefaultAccountManager) handlePQMLKEMModeSettings(ctx context.Context, oldSettings, newSettings *types.Settings, userID, accountID string) {
	if oldSettings.PQMLKEMMode != newSettings.PQMLKEMMode {
		meta := map[string]any{"old_mode": oldSettings.PQMLKEMMode, "new_mode": newSettings.PQMLKEMMode}
		am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountPQMLKEMModeUpdated, meta)
	}
	if !slices.Equal(oldSettings.PQMLKEMGroups, newSettings.PQMLKEMGroups) {
		meta := map[string]any{"old_groups": oldSettings.PQMLKEMGroups, "new_groups": newSettings.PQMLKEMGroups}
		am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountPQMLKEMGroupsUpdated, meta)
	}
}

func (am *DefaultAccountManager) handlePeerHostnameCollisionSettings(ctx context.Context, oldSettings, newSettings *types.Settings, userID, accountID string) {
	if oldSettings.PeerHostnameCollisionRejected != newSettings.PeerHostnameCollisionRejected {
		if newSettings.PeerHostnameCollisionRejected {
			am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountPeerHostnameCollisionRejectionEnabled, nil)
		} else {
			am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountPeerHostnameCollisionRejectionDisabled, nil)
		}
	}
}

func (am *DefaultAccountManager) handlePeerLoginExpirationSettings(ctx context.Context, oldSettings, newSettings *types.Settings, userID, accountID string) {
	if oldSettings.PeerLoginExpirationEnabled != newSettings.PeerLoginExpirationEnabled {
		event := activity.AccountPeerLoginExpirationEnabled
		if !newSettings.PeerLoginExpirationEnabled {
			event = activity.AccountPeerLoginExpirationDisabled
			am.peerLoginExpiry.Cancel(ctx, []string{accountID})
		} else {
			am.schedulePeerLoginExpiration(ctx, accountID)
		}
		am.StoreEvent(ctx, userID, accountID, accountID, event, nil)
	}

	if oldSettings.PeerLoginExpiration != newSettings.PeerLoginExpiration {
		am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountPeerLoginExpirationDurationUpdated, nil)
		am.peerLoginExpiry.Cancel(ctx, []string{accountID})
		am.schedulePeerLoginExpiration(ctx, accountID)
	}
}

func (am *DefaultAccountManager) handleGroupsPropagationSettings(ctx context.Context, oldSettings, newSettings *types.Settings, userID, accountID string) {
	if oldSettings.GroupsPropagationEnabled != newSettings.GroupsPropagationEnabled {
		if newSettings.GroupsPropagationEnabled {
			am.StoreEvent(ctx, userID, accountID, accountID, activity.UserGroupPropagationEnabled, nil)
		} else {
			am.StoreEvent(ctx, userID, accountID, accountID, activity.UserGroupPropagationDisabled, nil)
		}
	}
}

func (am *DefaultAccountManager) handleAutoUpdateVersionSettings(ctx context.Context, oldSettings, newSettings *types.Settings, userID, accountID string) {
	if oldSettings.AutoUpdateVersion != newSettings.AutoUpdateVersion {
		am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountAutoUpdateVersionUpdated, map[string]any{
			"version": newSettings.AutoUpdateVersion,
		})
	}
}

func (am *DefaultAccountManager) handleAutoUpdateAlwaysSettings(ctx context.Context, oldSettings, newSettings *types.Settings, userID, accountID string) {
	if oldSettings.AutoUpdateAlways != newSettings.AutoUpdateAlways {
		if newSettings.AutoUpdateAlways {
			am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountAutoUpdateAlwaysEnabled, nil)
		} else {
			am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountAutoUpdateAlwaysDisabled, nil)
		}
	}
}

func (am *DefaultAccountManager) handlePeerExposeSettings(ctx context.Context, oldSettings, newSettings *types.Settings, userID, accountID string) {
	oldEnabled := oldSettings.PeerExposeEnabled
	newEnabled := newSettings.PeerExposeEnabled

	if oldEnabled == newEnabled {
		return
	}

	event := activity.AccountPeerExposeEnabled
	if !newEnabled {
		event = activity.AccountPeerExposeDisabled
	}
	am.StoreEvent(ctx, userID, accountID, accountID, event, nil)
}

func (am *DefaultAccountManager) handleInactivityExpirationSettings(ctx context.Context, oldSettings, newSettings *types.Settings, userID, accountID string) error {
	if newSettings.PeerInactivityExpirationEnabled {
		if oldSettings.PeerInactivityExpiration != newSettings.PeerInactivityExpiration {
			am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountPeerInactivityExpirationDurationUpdated, nil)
			am.checkAndSchedulePeerInactivityExpiration(ctx, accountID)
		}
	} else {
		if oldSettings.PeerInactivityExpirationEnabled != newSettings.PeerInactivityExpirationEnabled {
			event := activity.AccountPeerInactivityExpirationEnabled
			if !newSettings.PeerInactivityExpirationEnabled {
				event = activity.AccountPeerInactivityExpirationDisabled
				am.peerInactivityExpiry.Cancel(ctx, []string{accountID})
			} else {
				am.checkAndSchedulePeerInactivityExpiration(ctx, accountID)
			}
			am.StoreEvent(ctx, userID, accountID, accountID, event, nil)
		}
	}

	return nil
}

func (am *DefaultAccountManager) handleLocalMfaSettings(ctx context.Context, oldSettings, newSettings *types.Settings, userID, accountID string) error {
	if oldSettings.LocalMfaEnabled == newSettings.LocalMfaEnabled {
		return nil
	}

	embeddedIdp, ok := am.idpManager.(*idp.EmbeddedIdPManager)
	if !ok {
		return nil
	}

	if err := embeddedIdp.SetMFAEnabled(ctx, newSettings.LocalMfaEnabled); err != nil {
		return fmt.Errorf("failed to toggle MFA: %w", err)
	}

	if newSettings.LocalMfaEnabled {
		am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountLocalMfaEnabled, nil)
	} else {
		am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountLocalMfaDisabled, nil)
	}

	return nil
}

func (am *DefaultAccountManager) peerLoginExpirationJob(ctx context.Context, accountID string) func() (time.Duration, bool) {
	return func() (time.Duration, bool) {
		//nolint
		ctx := context.WithValue(ctx, nbcontext.AccountIDKey, accountID)
		//nolint
		ctx = context.WithValue(ctx, hook.ExecutionContextKey, fmt.Sprintf("%s-PEER-EXPIRATION", hook.SystemSource))

		expiredPeers, err := am.getExpiredPeers(ctx, accountID)
		if isNotFound(err) {
			log.WithContext(ctx).Debugf("account %s not found, stopping peer login expiration job", accountID)
			return 0, false
		}
		if err != nil {
			log.WithContext(ctx).Errorf("failed getting expired peers for account %s: %v", accountID, err)
			return peerSchedulerRetryInterval, true
		}

		var peerIDs []string
		for _, peer := range expiredPeers {
			peerIDs = append(peerIDs, peer.ID)
		}

		log.WithContext(ctx).Debugf("discovered %d peers to expire for account %s", len(peerIDs), accountID)

		if err := am.expireAndUpdatePeers(ctx, accountID, expiredPeers, peerExpirationSessionExpired); err != nil {
			log.WithContext(ctx).Errorf("failed updating account peers while expiring peers for account %s", accountID)
			return peerSchedulerRetryInterval, true
		}

		return am.getNextPeerExpiration(ctx, accountID)
	}
}

func (am *DefaultAccountManager) schedulePeerLoginExpiration(ctx context.Context, accountID string) {
	if am.peerLoginExpiry.IsSchedulerRunning(accountID) {
		log.WithContext(ctx).Tracef("peer login expiration job for account %s is already scheduled", accountID)
		return
	}
	// The job outlives the request that arms it, so it must not inherit the request's cancellation.
	jobCtx := context.WithoutCancel(ctx)
	if nextRun, ok := am.getNextPeerExpiration(ctx, accountID); ok {
		go am.peerLoginExpiry.Schedule(jobCtx, nextRun, accountID, am.peerLoginExpirationJob(jobCtx, accountID))
	}
}

// schedulePeerInactivityExpiration arms the account's inactivity expiration job for a
// connecting peer unless one is already scheduled: a connected peer cannot expire, so it
// never moves the scheduled run earlier. Disconnects must not skip a running job, which may
// be finishing its last run without seeing the newly disconnected peer.
func (am *DefaultAccountManager) schedulePeerInactivityExpiration(ctx context.Context, accountID string) {
	if am.peerInactivityExpiry.IsSchedulerRunning(accountID) {
		log.WithContext(ctx).Tracef("peer inactivity expiration job for account %s is already scheduled", accountID)
		return
	}
	jobCtx := context.WithoutCancel(ctx)
	if nextRun, ok := am.getNextInactivePeerExpiration(ctx, accountID); ok {
		go am.peerInactivityExpiry.Schedule(jobCtx, nextRun, accountID, am.peerInactivityExpirationJob(jobCtx, accountID))
	}
}

// peerInactivityExpirationJob marks login expired for all inactive peers and returns the minimum duration in which the next peer of the account will expire by inactivity if found
func (am *DefaultAccountManager) peerInactivityExpirationJob(ctx context.Context, accountID string) func() (time.Duration, bool) {
	return func() (time.Duration, bool) {
		inactivePeers, err := am.getInactivePeers(ctx, accountID)
		if isNotFound(err) {
			log.WithContext(ctx).Debugf("account %s not found, stopping peer inactivity expiration job", accountID)
			return 0, false
		}
		if err != nil {
			log.WithContext(ctx).Errorf("failed getting inactive peers for account %s: %v", accountID, err)
			return peerSchedulerRetryInterval, true
		}

		var peerIDs []string
		for _, peer := range inactivePeers {
			peerIDs = append(peerIDs, peer.ID)
		}

		log.Debugf("discovered %d peers to expire for account %s", len(peerIDs), accountID)

		if err := am.expireAndUpdatePeers(ctx, accountID, inactivePeers, peerExpirationInactivity); err != nil {
			log.Errorf("failed updating account peers while expiring peers for account %s", accountID)
			return peerSchedulerRetryInterval, true
		}

		return am.getNextInactivePeerExpiration(ctx, accountID)
	}
}

func isNotFound(err error) bool {
	if err == nil {
		return false
	}
	sErr, ok := status.FromError(err)
	return ok && sErr.Type() == status.NotFound
}

// checkAndSchedulePeerInactivityExpiration periodically checks for inactive peers to end their sessions
func (am *DefaultAccountManager) checkAndSchedulePeerInactivityExpiration(ctx context.Context, accountID string) {
	am.peerInactivityExpiry.Cancel(ctx, []string{accountID})
	jobCtx := context.WithoutCancel(ctx)
	if nextRun, ok := am.getNextInactivePeerExpiration(ctx, accountID); ok {
		go am.peerInactivityExpiry.Schedule(jobCtx, nextRun, accountID, am.peerInactivityExpirationJob(jobCtx, accountID))
	}
}

// newAccount creates a new Account with a generated ID and generated default setup keys.
// If ID is already in use (due to collision) we try one more time before returning error
func (am *DefaultAccountManager) newAccount(ctx context.Context, userID, domain, email, name string) (*types.Account, error) {
	for i := 0; i < 2; i++ {
		accountId := xid.New().String()

		_, err := am.Store.GetAccount(ctx, accountId)
		statusErr, _ := status.FromError(err)
		switch {
		case err == nil:
			log.WithContext(ctx).Warnf("an account with ID already exists, retrying...")
			continue
		case statusErr.Type() == status.NotFound:
			newAccount := newAccountWithId(ctx, accountId, userID, domain, email, name, am.disableDefaultPolicy)
			am.StoreEvent(ctx, userID, newAccount.Id, accountId, activity.AccountCreated, nil)
			return newAccount, nil
		default:
			return nil, err
		}
	}

	return nil, status.Errorf(status.Internal, "error while creating new account")
}

func (am *DefaultAccountManager) warmupIDPCache(ctx context.Context, store cacheStore.StoreInterface) error {
	cold, err := am.isCacheCold(ctx, store)
	if err != nil {
		return err
	}

	if !cold {
		log.WithContext(ctx).Debug("cache already populated, skipping warm up")
		return nil
	}

	if delayStr, ok := os.LookupEnv("NB_IDP_CACHE_WARMUP_DELAY"); ok {
		delay, err := time.ParseDuration(delayStr)
		if err != nil {
			return fmt.Errorf("invalid IDP warmup delay: %w", err)
		}
		time.Sleep(delay)
	}

	userData, err := am.idpManager.GetAllAccounts(ctx)
	if err != nil {
		return err
	}
	log.WithContext(ctx).Infof("%d entries received from IdP management", len(userData))

	// If the Identity Provider does not support writing AppMetadata,
	// in cases like this, we expect it to return all users in an "unset" field.
	// We iterate over the users in the "unset" field, look up their AccountID in our store, and
	// update their AppMetadata with the AccountID.
	if unsetData, ok := userData[idp.UnsetAccountID]; ok {
		for _, user := range unsetData {
			accountID, err := am.Store.GetAccountByUser(ctx, user.ID)
			if err == nil {
				data := userData[accountID.Id]
				if data == nil {
					data = make([]*idp.UserData, 0, 1)
				}

				user.AppMetadata.WTAccountID = accountID.Id

				userData[accountID.Id] = append(data, user)
			}
		}
	}
	delete(userData, idp.UnsetAccountID)

	rcvdUsers := 0
	for accountID, users := range userData {
		rcvdUsers += len(users)
		err = am.cacheManager.Set(am.ctx, accountID, users, cacheEntryExpiration())
		if err != nil {
			return err
		}
	}
	log.WithContext(ctx).Infof("warmed up IDP cache with %d entries for %d accounts", rcvdUsers, len(userData))

	if err := am.fillMissingEmailAndName(ctx, userData); err != nil {
		log.WithContext(ctx).Warnf("failed to fill missing user email and name: %v", err)
	}
	return nil
}

// fillMissingEmailAndName stores the IdP email and name of users that don't have them yet.
func (am *DefaultAccountManager) fillMissingEmailAndName(ctx context.Context, idpUsers map[string][]*idp.UserData) error {
	if val := os.Getenv(envDisableIdPUserBackfill); val != "" {
		if disabled, err := strconv.ParseBool(val); err != nil {
			log.WithContext(ctx).Warnf("ignoring invalid %s=%q: %v", envDisableIdPUserBackfill, val, err)
		} else if disabled {
			log.WithContext(ctx).Infof("skipping the user email and name backfill, disabled by %s", envDisableIdPUserBackfill)
			return nil
		}
	}

	users, err := am.Store.GetUsersMissingEmailOrName(ctx)
	if err != nil {
		return err
	}

	usersByID := make(map[string]*types.User, len(users))
	for _, user := range users {
		usersByID[user.Id] = user
	}

	var errs error
	for _, accountUsers := range idpUsers {
		for _, idpUser := range accountUsers {
			user, ok := usersByID[idpUser.ID]
			if !ok || !canFillEmailOrName(user, idpUser) {
				continue
			}

			if err := am.Store.FillUserEmailAndName(ctx, user.AccountID, user.Id, idpUser.Email, idpUser.Name); err != nil {
				errs = errors.Join(errs, fmt.Errorf("fill user %s: %w", user.Id, err))
			}
		}
	}

	return errs
}

func canFillEmailOrName(user *types.User, idpUser *idp.UserData) bool {
	return (user.Email == "" && idpUser.Email != "") || (user.Name == "" && idpUser.Name != "")
}

// fillEmailAndNameFromIdP looks up the email and name missing from the token in the external
// IdP. Token values win, and an IdP error leaves userAuth unchanged so the login goes ahead.
func (am *DefaultAccountManager) fillEmailAndNameFromIdP(ctx context.Context, userAuth auth.UserAuth) auth.UserAuth {
	if userAuth.Email != "" && userAuth.Name != "" {
		return userAuth
	}
	if isNil(am.idpManager) || IsEmbeddedIdp(am.idpManager) {
		return userAuth
	}

	userData, err := am.idpManager.GetUserDataByID(ctx, userAuth.UserId, idp.AppMetadata{})
	if err != nil {
		log.WithContext(ctx).Debugf("failed to get user %s from the IdP: %v", userAuth.UserId, err)
		return userAuth
	}
	if userData == nil {
		return userAuth
	}

	if userAuth.Email == "" {
		userAuth.Email = userData.Email
	}
	if userAuth.Name == "" {
		userAuth.Name = userData.Name
	}
	return userAuth
}

// isCacheCold checks if the cache needs warming up.
func (am *DefaultAccountManager) isCacheCold(ctx context.Context, store cacheStore.StoreInterface) (bool, error) {
	if store.GetType() != redis.RedisType {
		return true, nil
	}

	accountID, err := am.Store.GetAnyAccountID(ctx)
	if err != nil {
		if sErr, ok := status.FromError(err); ok && sErr.Type() == status.NotFound {
			return true, nil
		}
		return false, err
	}

	_, err = store.Get(ctx, accountID)
	if err == nil {
		return false, nil
	}

	if notFoundErr := new(cacheStore.NotFound); errors.As(err, &notFoundErr) {
		return true, nil
	}

	return false, fmt.Errorf("failed to check cache: %w", err)
}

// DeleteAccount deletes an account and all its users from local store and from the remote IDP if the requester is an admin and account owner
func (am *DefaultAccountManager) DeleteAccount(ctx context.Context, accountID, userID string) error {
	account, err := am.Store.GetAccount(ctx, accountID)
	if err != nil {
		return err
	}

	allowed, ctx, err := am.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Accounts, operations.Delete)
	if err != nil {
		return fmt.Errorf("failed to validate user permissions: %w", err)
	}

	if !allowed {
		return status.Errorf(status.PermissionDenied, "user is not allowed to delete account. Only account owner can delete account")
	}

	userInfosMap, err := am.BuildUserInfosForAccount(ctx, accountID, userID, maps.Values(account.Users))
	if err != nil {
		return status.Errorf(status.Internal, "failed to build user infos for account %s: %v", accountID, err)
	}

	if err = am.runAccountDeletionHooks(ctx, accountID); err != nil {
		return err
	}

	if err = am.deleteAccountUsers(ctx, accountID, userID, account.Users, userInfosMap); err != nil {
		return err
	}

	err = am.Store.DeleteAccount(ctx, account)
	if err != nil {
		log.WithContext(ctx).Errorf("failed deleting account %s. error: %s", accountID, err)
		return err
	}
	am.peerLiveness.ForgetAccount(account.Id)
	am.peerLoginExpiry.Cancel(ctx, []string{account.Id})
	am.peerInactivityExpiry.Cancel(ctx, []string{account.Id})
	am.certChallenges.Forget(account.Id)

	meta := map[string]any{"account_id": account.Id, "domain": account.Domain, "created_at": account.CreatedAt}
	am.StoreEvent(ctx, userID, accountID, accountID, activity.AccountDeleted, meta)

	log.WithContext(ctx).Debugf("account %s deleted", accountID)
	return nil
}

func (am *DefaultAccountManager) deleteAccountUsers(ctx context.Context, accountID, initiatorUserID string, users map[string]*types.User, userInfosMap map[string]*types.UserInfo) error {
	for _, otherUser := range users {
		if otherUser.Id == initiatorUserID {
			continue
		}

		if otherUser.IsServiceUser {
			if err := am.deleteServiceUser(ctx, accountID, initiatorUserID, otherUser); err != nil {
				return err
			}
			continue
		}

		userInfo, ok := userInfosMap[otherUser.Id]
		if !ok {
			return status.Errorf(status.NotFound, "user info not found for user %s", otherUser.Id)
		}

		if _, err := am.deleteRegularUser(ctx, accountID, initiatorUserID, userInfo); err != nil {
			return err
		}
	}

	userInfo, ok := userInfosMap[initiatorUserID]
	if ok {
		if _, err := am.deleteRegularUser(ctx, accountID, initiatorUserID, userInfo); err != nil {
			log.WithContext(ctx).Errorf("failed deleting user %s. error: %s", initiatorUserID, err)
			return err
		}
	}

	return nil
}

// AccountExists checks if an account exists.
func (am *DefaultAccountManager) AccountExists(ctx context.Context, accountID string) (bool, error) {
	return am.Store.AccountExists(ctx, store.LockingStrengthNone, accountID)
}

// GetAccountIDByUserID retrieves the account ID based on the userID provided.
// If user does have an account, it returns the user's account ID.
// If the user doesn't have an account, it creates one using the provided domain.
// Returns the account ID or an error if none is found or created.
func (am *DefaultAccountManager) GetAccountIDByUserID(ctx context.Context, userAuth auth.UserAuth) (string, error) {
	if userAuth.UserId == "" {
		return "", status.Errorf(status.NotFound, "no valid userID provided")
	}

	accountID, err := am.Store.GetAccountIDByUserID(ctx, store.LockingStrengthNone, userAuth.UserId)
	if err != nil {
		if s, ok := status.FromError(err); ok && s.Type() == status.NotFound {
			acc, err := am.GetOrCreateAccountByUser(ctx, am.fillEmailAndNameFromIdP(ctx, userAuth))
			if err != nil {
				return "", status.Errorf(status.NotFound, "account not found or created for user id: %s", userAuth.UserId)
			}

			if err = am.addAccountIDToIDPAppMeta(ctx, userAuth.UserId, acc.Id); err != nil {
				return "", err
			}
			return acc.Id, nil
		}
		return "", err
	}
	return accountID, nil
}

func isNil(i idp.Manager) bool {
	return i == nil || reflect.ValueOf(i).IsNil()
}

// IsEmbeddedIdp checks if the IDP manager is an embedded IDP (data stored locally in DB).
// When true, user cache should be skipped and data fetched directly from the IDP manager.
func IsEmbeddedIdp(i idp.Manager) bool {
	if isNil(i) {
		return false
	}
	_, ok := i.(*idp.EmbeddedIdPManager)
	return ok
}

// IsLocalAuthDisabled checks if local (email/password) authentication is disabled.
// Returns true only when using embedded IDP with local auth disabled in config.
func IsLocalAuthDisabled(ctx context.Context, i idp.Manager) bool {
	if isNil(i) {
		return false
	}
	embeddedIdp, ok := i.(*idp.EmbeddedIdPManager)
	if !ok {
		return false
	}
	return embeddedIdp.IsLocalAuthDisabled()
}

// addAccountIDToIDPAppMeta update user's  app metadata in idp manager
func (am *DefaultAccountManager) addAccountIDToIDPAppMeta(ctx context.Context, userID string, accountID string) error {
	if !isNil(am.idpManager) && !IsEmbeddedIdp(am.idpManager) {
		// user can be nil if it wasn't found (e.g., just created)
		user, err := am.lookupUserInCache(ctx, userID, accountID)
		if err != nil {
			return err
		}

		if user != nil && user.AppMetadata.WTAccountID == accountID {
			// it was already set, so we skip the unnecessary update
			log.WithContext(ctx).Debugf("skipping IDP App Meta update because accountID %s has been already set for user %s",
				accountID, userID)
			return nil
		}

		err = am.idpManager.UpdateUserAppMetadata(ctx, userID, idp.AppMetadata{WTAccountID: accountID})
		if err != nil {
			return status.Errorf(status.Internal, "updating user's app metadata failed with: %v", err)
		}
		// refresh cache to reflect the update
		_, err = am.refreshCache(ctx, accountID)
		if err != nil {
			return err
		}
	}
	return nil
}

func (am *DefaultAccountManager) loadAccount(ctx context.Context, accountID any) (any, []cacheStore.Option, error) {
	log.WithContext(ctx).Debugf("account %s not found in cache, reloading", accountID)
	accountIDString := fmt.Sprintf("%v", accountID)

	if ctx == nil {
		ctx = context.Background()
	}

	//nolint:staticcheck
	ctx = context.WithValue(ctx, nbcontext.AccountIDKey, accountID)

	accountUsers, err := am.Store.GetAccountUsers(ctx, store.LockingStrengthNone, accountIDString)
	if err != nil {
		return nil, nil, err
	}

	userData, err := am.idpManager.GetAccount(ctx, accountIDString)
	if err != nil {
		return nil, nil, err
	}
	log.WithContext(ctx).Debugf("%d entries received from IdP management for account %s", len(userData), accountIDString)

	dataMap := make(map[string]*idp.UserData, len(userData))
	for _, datum := range userData {
		dataMap[datum.ID] = datum
	}

	matchedUserData := make([]*idp.UserData, 0)
	for _, user := range accountUsers {
		if user.IsServiceUser {
			continue
		}
		datum, ok := dataMap[user.Id]
		if !ok {
			log.WithContext(ctx).Warnf("user %s not found in IDP", user.Id)
			continue
		}
		matchedUserData = append(matchedUserData, datum)
	}

	data, err := msgpack.Marshal(matchedUserData)
	if err != nil {
		return nil, nil, err
	}

	return data, []cacheStore.Option{cacheStore.WithExpiration(cacheEntryExpiration())}, nil
}

func (am *DefaultAccountManager) lookupUserInCacheByEmail(ctx context.Context, email string, accountID string) (*idp.UserData, error) {
	data, err := am.getAccountFromCache(ctx, accountID, false)
	if err != nil {
		return nil, err
	}

	for _, datum := range data {
		if datum.Email == email {
			return datum, nil
		}
	}

	return nil, nil //nolint:nilnil
}

// lookupUserInCache looks up user in the IdP cache and returns it. If the user wasn't found, the function returns nil
func (am *DefaultAccountManager) lookupUserInCache(ctx context.Context, userID string, accountID string) (*idp.UserData, error) {
	accountUsers, err := am.Store.GetAccountUsers(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return nil, err
	}

	users := make(map[string]userLoggedInOnce, len(accountUsers))
	// ignore service users and users provisioned by integrations than are never logged in
	for _, user := range accountUsers {
		if user.IsServiceUser {
			continue
		}
		if user.Issued == types.UserIssuedIntegration {
			continue
		}
		users[user.Id] = userLoggedInOnce(!user.GetLastLogin().IsZero())
	}
	log.WithContext(ctx).Debugf("looking up user %s of account %s in cache", userID, accountID)
	userData, err := am.lookupCache(ctx, users, accountID)
	if err != nil {
		return nil, err
	}

	for _, datum := range userData {
		if datum.ID == userID {
			return datum, nil
		}
	}

	// add extra check on external cache manager. We may get to this point when the user is not yet findable in IDP,
	// or it didn't have its metadata updated with am.addAccountIDToIDPAppMeta
	user, err := am.Store.GetUserByUserID(ctx, store.LockingStrengthNone, userID)
	if err != nil {
		log.WithContext(ctx).Errorf("failed finding user %s in account %s", userID, accountID)
		return nil, err
	}

	key := user.IntegrationReference.CacheKey(accountID, userID)
	ud, err := am.externalCacheManager.Get(am.ctx, key)
	if err != nil {
		log.WithContext(ctx).Debugf("failed to get externalCache for key: %s, error: %s", key, err)
	}

	return ud, nil
}

func (am *DefaultAccountManager) refreshCache(ctx context.Context, accountID string) ([]*idp.UserData, error) {
	return am.getAccountFromCache(ctx, accountID, true)
}

// getAccountFromCache returns user data for a given account ensuring that cache load happens only once
func (am *DefaultAccountManager) getAccountFromCache(ctx context.Context, accountID string, forceReload bool) ([]*idp.UserData, error) {
	am.cacheMux.Lock()
	loadingChan := am.cacheLoading[accountID]
	if loadingChan == nil {
		loadingChan = make(chan struct{})
		am.cacheLoading[accountID] = loadingChan
		am.cacheMux.Unlock()

		defer func() {
			am.cacheMux.Lock()
			delete(am.cacheLoading, accountID)
			close(loadingChan)
			am.cacheMux.Unlock()
		}()

		if forceReload {
			err := am.cacheManager.Delete(am.ctx, accountID)
			if err != nil {
				return nil, err
			}
		}

		return am.cacheManager.Get(am.ctx, accountID)
	}
	am.cacheMux.Unlock()

	log.WithContext(ctx).Debugf("one request to get account %s is already running", accountID)

	select {
	case <-loadingChan:
		// channel has been closed meaning cache was loaded => simply return from cache
		return am.cacheManager.Get(am.ctx, accountID)
	case <-time.After(5 * time.Second):
		return nil, fmt.Errorf("timeout while waiting for account %s cache to reload", accountID)
	}
}

func (am *DefaultAccountManager) lookupCache(ctx context.Context, accountUsers map[string]userLoggedInOnce, accountID string) ([]*idp.UserData, error) {
	var data []*idp.UserData
	var err error

	maxAttempts := 2

	data, err = am.getAccountFromCache(ctx, accountID, false)
	if err != nil {
		return nil, err
	}

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if am.isCacheFresh(ctx, accountUsers, data) {
			return data, nil
		}

		if attempt > 1 {
			time.Sleep(200 * time.Millisecond)
		}

		log.WithContext(ctx).Infof("refreshing cache for account %s", accountID)
		data, err = am.refreshCache(ctx, accountID)
		if err != nil {
			return nil, err
		}

		if attempt == maxAttempts {
			log.WithContext(ctx).Warnf("cache for account %s reached maximum refresh attempts (%d)", accountID, maxAttempts)
		}
	}

	return data, nil
}

// isCacheFresh checks if the cache is refreshed already by comparing the accountUsers with the cache data by user count and user invite status
func (am *DefaultAccountManager) isCacheFresh(ctx context.Context, accountUsers map[string]userLoggedInOnce, data []*idp.UserData) bool {
	userDataMap := make(map[string]*idp.UserData, len(data))
	for _, datum := range data {
		userDataMap[datum.ID] = datum
	}

	// the accountUsers ID list of non integration users from store, we check if cache has all of them
	// as result of for loop knownUsersCount will have number of users are not presented in the cashed
	knownUsersCount := len(accountUsers)
	for user, loggedInOnce := range accountUsers {
		if datum, ok := userDataMap[user]; ok {
			// check if the matching user data has a pending invite and if the user has logged in once, forcing the cache to be refreshed
			if datum.AppMetadata.WTPendingInvite != nil && *datum.AppMetadata.WTPendingInvite && loggedInOnce == true { //nolint
				log.WithContext(ctx).Infof("user %s has a pending invite and has logged in once, cache invalid", user)
				return false
			}
			knownUsersCount--
			continue
		}
		log.WithContext(ctx).Debugf("cache doesn't know about %s user", user)
	}

	// if we know users that are not yet in cache more likely cache is outdated
	if knownUsersCount > 0 {
		log.WithContext(ctx).Infof("cache invalid. Users unknown to the cache: %d", knownUsersCount)
		return false
	}

	return true
}

func (am *DefaultAccountManager) removeUserFromCache(ctx context.Context, accountID, userID string) error {
	if IsEmbeddedIdp(am.idpManager) {
		return nil
	}
	data, err := am.getAccountFromCache(ctx, accountID, false)
	if err != nil {
		return err
	}

	for i, datum := range data {
		if datum.ID == userID {
			data = append(data[:i], data[i+1:]...)
			break
		}
	}

	return am.cacheManager.Set(am.ctx, accountID, data, cacheEntryExpiration())
}

// updateAccountDomainAttributesIfNotUpToDate updates the account domain attributes if they are not up to date and then, saves the account changes
func (am *DefaultAccountManager) updateAccountDomainAttributesIfNotUpToDate(ctx context.Context, accountID string, userAuth auth.UserAuth,
	primaryDomain bool,
) error {
	if userAuth.Domain == "" {
		log.WithContext(ctx).Errorf("claims don't contain a valid domain, skipping domain attributes update. Received claims: %v", userAuth)
		return nil
	}

	accountDomain, domainCategory, err := am.Store.GetAccountDomainAndCategory(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		log.WithContext(ctx).Errorf("error getting account domain and category: %v", err)
		return err
	}

	if domainIsUpToDate(accountDomain, domainCategory, userAuth) {
		return nil
	}

	user, err := am.Store.GetUserByUserID(ctx, store.LockingStrengthNone, userAuth.UserId)
	if err != nil {
		log.WithContext(ctx).Errorf("error getting user: %v", err)
		return err
	}

	newDomain := accountDomain
	newCategoty := domainCategory

	lowerDomain := strings.ToLower(userAuth.Domain)
	if accountDomain != lowerDomain && user.HasAdminPower() {
		newDomain = lowerDomain
	}

	if accountDomain == lowerDomain {
		newCategoty = userAuth.DomainCategory
	}

	return am.Store.UpdateAccountDomainAttributes(ctx, accountID, newDomain, newCategoty, primaryDomain)
}

// handleExistingUserAccount handles existing User accounts and update its domain attributes.
// If there is no primary domain account yet, we set the account as primary for the domain. Otherwise,
// we compare the account's ID with the domain account ID, and if they don't match, we set the account as
// non-primary account for the domain. We don't merge accounts at this stage, because of cases when a domain
// was previously unclassified or classified as public so N users that logged int that time, has they own account
// and peers that shouldn't be lost.
func (am *DefaultAccountManager) handleExistingUserAccount(
	ctx context.Context,
	userAccountID string,
	domainAccountID string,
	userAuth auth.UserAuth,
) error {
	primaryDomain := domainAccountID == "" || userAccountID == domainAccountID
	err := am.updateAccountDomainAttributesIfNotUpToDate(ctx, userAccountID, userAuth, primaryDomain)
	if err != nil {
		return err
	}

	// we should register the account ID to this user's metadata in our IDP manager
	err = am.addAccountIDToIDPAppMeta(ctx, userAuth.UserId, userAccountID)
	if err != nil {
		return err
	}

	return nil
}

// addNewPrivateAccount validates if there is an existing primary account for the domain, if so it adds the new user to that account,
// otherwise it will create a new account and make it primary account for the domain.
func (am *DefaultAccountManager) addNewPrivateAccount(ctx context.Context, domainAccountID string, userAuth auth.UserAuth) (string, error) {
	if userAuth.UserId == "" {
		return "", fmt.Errorf("user ID is empty")
	}

	lowerDomain := strings.ToLower(userAuth.Domain)

	newAccount, err := am.newAccount(ctx, userAuth.UserId, lowerDomain, userAuth.Email, userAuth.Name)
	if err != nil {
		return "", err
	}

	newAccount.Domain = lowerDomain
	newAccount.DomainCategory = userAuth.DomainCategory
	newAccount.IsDomainPrimaryAccount = true

	err = am.Store.SaveAccount(ctx, newAccount)
	if err != nil {
		return "", err
	}

	err = am.addAccountIDToIDPAppMeta(ctx, userAuth.UserId, newAccount.Id)
	if err != nil {
		return "", err
	}

	am.StoreEvent(ctx, userAuth.UserId, userAuth.UserId, newAccount.Id, activity.UserJoined, nil)

	return newAccount.Id, nil
}

func (am *DefaultAccountManager) addNewUserToDomainAccount(ctx context.Context, domainAccountID string, userAuth auth.UserAuth) (string, error) {
	newUser := types.NewRegularUser(userAuth.UserId, userAuth.Email, userAuth.Name)
	newUser.AccountID = domainAccountID

	settings, err := am.Store.GetAccountSettings(ctx, store.LockingStrengthNone, domainAccountID)
	if err != nil {
		return "", err
	}

	if settings != nil && settings.Extra != nil && settings.Extra.UserApprovalRequired {
		newUser.Blocked = true
		newUser.PendingApproval = true
	}

	err = am.Store.SaveUser(ctx, newUser)
	if err != nil {
		return "", err
	}

	err = am.addAccountIDToIDPAppMeta(ctx, userAuth.UserId, domainAccountID)
	if err != nil {
		return "", err
	}

	if newUser.PendingApproval {
		am.StoreEvent(ctx, userAuth.UserId, userAuth.UserId, domainAccountID, activity.UserJoined, map[string]any{"pending_approval": true})
	} else {
		am.StoreEvent(ctx, userAuth.UserId, userAuth.UserId, domainAccountID, activity.UserJoined, nil)
	}

	return domainAccountID, nil
}

// redeemInvite checks whether user has been invited and redeems the invite
func (am *DefaultAccountManager) redeemInvite(ctx context.Context, accountID string, userID string) error {
	// only possible with the enabled IdP manager
	if am.idpManager == nil {
		log.WithContext(ctx).Warnf("invites only work with enabled IdP manager")
		return nil
	}

	user, err := am.lookupUserInCache(ctx, userID, accountID)
	if err != nil {
		return err
	}

	if user == nil {
		return status.Errorf(status.NotFound, "user %s not found in the IdP", userID)
	}

	if user.AppMetadata.WTPendingInvite != nil && *user.AppMetadata.WTPendingInvite {
		log.WithContext(ctx).Infof("redeeming invite for user %s account %s", userID, accountID)
		// User has already logged in, meaning that IdP should have set wt_pending_invite to false.
		// Our job is to just reload cache.
		go func() {
			_, err = am.refreshCache(ctx, accountID)
			if err != nil {
				log.WithContext(ctx).Warnf("failed reloading cache when redeeming user %s under account %s", userID, accountID)
				return
			}
			log.WithContext(ctx).Debugf("user %s of account %s redeemed invite", user.ID, accountID)
			am.StoreEvent(ctx, userID, userID, accountID, activity.UserJoined, nil)
		}()
	}

	return nil
}

// GetAccount returns an account associated with this account ID.
func (am *DefaultAccountManager) GetAccount(ctx context.Context, accountID string) (*types.Account, error) {
	return am.Store.GetAccount(ctx, accountID)
}

// GetAccountByID returns an account associated with this account ID.
func (am *DefaultAccountManager) GetAccountByID(ctx context.Context, accountID string, userID string) (*types.Account, error) {
	allowed, ctx, err := am.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Accounts, operations.Read)
	if err != nil {
		return nil, status.NewPermissionValidationError(err)
	}
	if !allowed {
		return nil, status.NewPermissionDeniedError()
	}

	return am.Store.GetAccount(ctx, accountID)
}

// GetAccountMeta returns the account metadata associated with this account ID.
func (am *DefaultAccountManager) GetAccountMeta(ctx context.Context, accountID string, userID string) (*types.AccountMeta, error) {
	allowed, ctx, err := am.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Accounts, operations.Read)
	if err != nil {
		return nil, status.NewPermissionValidationError(err)
	}
	if !allowed {
		return nil, status.NewPermissionDeniedError()
	}

	return am.Store.GetAccountMeta(ctx, store.LockingStrengthNone, accountID)
}

// GetAccountOnboarding retrieves the onboarding information for a specific account.
func (am *DefaultAccountManager) GetAccountOnboarding(ctx context.Context, accountID string, userID string) (*types.AccountOnboarding, error) {
	allowed, ctx, err := am.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Accounts, operations.Read)
	if err != nil {
		return nil, status.NewPermissionValidationError(err)
	}

	if !allowed {
		return nil, status.NewPermissionDeniedError()
	}

	onboarding, err := am.Store.GetAccountOnboarding(ctx, accountID)
	if err != nil && err.Error() != status.NewAccountOnboardingNotFoundError(accountID).Error() {
		log.Errorf("failed to get account onboarding for account %s: %v", accountID, err)
		return nil, err
	}

	if onboarding == nil {
		onboarding = &types.AccountOnboarding{
			AccountID: accountID,
		}
	}

	return onboarding, nil
}

func (am *DefaultAccountManager) UpdateAccountOnboarding(ctx context.Context, accountID, userID string, newOnboarding *types.AccountOnboarding) (*types.AccountOnboarding, error) {
	allowed, ctx, err := am.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Settings, operations.Update)
	if err != nil {
		return nil, fmt.Errorf("failed to validate user permissions: %w", err)
	}

	if !allowed {
		return nil, status.NewPermissionDeniedError()
	}

	oldOnboarding, err := am.Store.GetAccountOnboarding(ctx, accountID)
	if err != nil && err.Error() != status.NewAccountOnboardingNotFoundError(accountID).Error() {
		return nil, fmt.Errorf("failed to get account onboarding: %w", err)
	}

	if oldOnboarding == nil {
		oldOnboarding = &types.AccountOnboarding{
			AccountID: accountID,
		}
	}

	if newOnboarding == nil {
		return oldOnboarding, nil
	}

	if oldOnboarding.IsEqual(*newOnboarding) {
		log.WithContext(ctx).Debugf("no changes in onboarding for account %s", accountID)
		return oldOnboarding, nil
	}

	newOnboarding.AccountID = accountID
	err = am.Store.SaveAccountOnboarding(ctx, newOnboarding)
	if err != nil {
		return nil, fmt.Errorf("failed to update account onboarding: %w", err)
	}

	return newOnboarding, nil
}

func (am *DefaultAccountManager) GetAccountIDFromUserAuth(ctx context.Context, userAuth auth.UserAuth) (string, string, error) {
	if userAuth.UserId == "" {
		return "", "", errors.New(emptyUserID)
	}
	if am.singleAccountMode && am.singleAccountModeDomain != "" {
		// This section is mostly related to self-hosted installations.
		// We override incoming domain claims to group users under a single account.
		err := am.updateUserAuthWithSingleMode(ctx, &userAuth)
		if err != nil {
			return "", "", err
		}
	}

	accountID, err := am.getAccountIDWithAuthorizationClaims(ctx, userAuth)
	if err != nil {
		return "", "", err
	}

	user, err := am.Store.GetUserByUserID(ctx, store.LockingStrengthNone, userAuth.UserId)
	if err != nil {
		// this is not really possible because we got an account by user ID
		log.Errorf("failed to get user by ID %s: %v", userAuth.UserId, err)
		return "", "", status.Errorf(status.NotFound, "user %s not found", userAuth.UserId)
	}

	ctx, err = am.permissionsManager.ValidateAccountAccess(ctx, accountID, user, false)
	if err != nil {
		return "", "", err
	}

	if !user.IsServiceUser && userAuth.Invited {
		err = am.redeemInvite(ctx, accountID, user.Id)
		if err != nil {
			return "", "", err
		}
	}

	return accountID, user.Id, nil
}

// updateUserAuthWithSingleMode modifies the userAuth with the single account domain, or if there is an existing account, with the domain of that account
func (am *DefaultAccountManager) updateUserAuthWithSingleMode(ctx context.Context, userAuth *auth.UserAuth) error {
	userAuth.DomainCategory = types.PrivateCategory
	userAuth.Domain = am.singleAccountModeDomain

	accountID, err := am.Store.GetAnyAccountID(ctx)
	if err != nil {
		if e, ok := status.FromError(err); !ok || e.Type() != status.NotFound {
			return err
		}
		log.WithContext(ctx).Debugf("using singleAccountModeDomain to override JWT Domain and DomainCategory claims in single account mode")
		return nil
	}

	if accountID == "" {
		log.WithContext(ctx).Debugf("using singleAccountModeDomain to override JWT Domain and DomainCategory claims in single account mode")
		return nil
	}

	domain, _, err := am.Store.GetAccountDomainAndCategory(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return err
	}
	// Keep the configured single account domain when the existing account has none
	if domain != "" {
		userAuth.Domain = domain
	}

	log.WithContext(ctx).Debugf("overriding JWT Domain and DomainCategory claims since single account mode is enabled")
	return nil
}

// syncJWTGroups processes the JWT groups for a user, updates the account based on the groups,
// and propagates changes to peers if group propagation is enabled.
// requires userAuth to have been ValidateAndParseToken and EnsureUserAccessByJWTGroups by the AuthManager
func (am *DefaultAccountManager) SyncUserJWTGroups(ctx context.Context, userAuth auth.UserAuth) error {
	// PAT-authenticated requests do not sync JWT groups.
	// Embedded-Dex local users also skip sync because local password authentication
	// does not provide external IdP group claims.
	if userAuth.IsPAT || dex.IsLocalUserID(userAuth.UserId) {
		return nil
	}

	settings, err := am.Store.GetAccountSettings(ctx, store.LockingStrengthNone, userAuth.AccountId)
	if err != nil {
		return err
	}

	if settings == nil || !settings.JWTGroupsEnabled {
		return nil
	}

	if settings.JWTGroupsClaimName == "" {
		log.WithContext(ctx).Debugf("JWT groups are enabled but no claim name is set")
		return nil
	}

	var addNewGroups []string
	var removeOldGroups []string
	var hasChanges bool
	var user *types.User
	var change affectedpeers.Change
	var snap *affectedpeers.Snapshot
	err = am.Store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		user, err = transaction.GetUserByUserID(ctx, store.LockingStrengthNone, userAuth.UserId)
		if err != nil {
			return fmt.Errorf("error getting user: %w", err)
		}

		groups, err := transaction.GetAccountGroups(ctx, store.LockingStrengthNone, userAuth.AccountId)
		if err != nil {
			return fmt.Errorf("error getting account groups: %w", err)
		}

		changed, updatedAutoGroups, newGroupsToCreate, err := am.getJWTGroupsChanges(user, groups, userAuth.Groups)
		if err != nil {
			return fmt.Errorf("error getting JWT groups changes: %w", err)
		}

		hasChanges = changed
		// skip update if no changes
		if !changed {
			return nil
		}

		for _, g := range newGroupsToCreate {
			g.PublicID = xid.New().String()
		}

		if err = transaction.CreateGroups(ctx, userAuth.AccountId, newGroupsToCreate); err != nil {
			return fmt.Errorf("error saving groups: %w", err)
		}

		addNewGroups = util.Difference(updatedAutoGroups, user.AutoGroups)
		removeOldGroups = util.Difference(user.AutoGroups, updatedAutoGroups)

		user.AutoGroups = updatedAutoGroups
		if err = transaction.SaveUser(ctx, user); err != nil {
			return fmt.Errorf("error saving user: %w", err)
		}

		allGroupChanges := slices.Concat(addNewGroups, removeOldGroups)
		// The user's auto-groups changed, so the SSH rules authorizing them ship a new
		// group -> user mapping even when no peer moves between groups.
		change.UserGroupIDs = allGroupChanges

		// The user's peers are the changed entity in every scenario the sync can
		// produce — group membership, IPv6 assignment, SSH mappings — so they refresh
		// together with every peer they can connect to, like on a regular peer update.
		userPeers, err := transaction.GetUserPeers(ctx, store.LockingStrengthNone, userAuth.AccountId, userAuth.UserId)
		if err != nil {
			return fmt.Errorf("error getting user peers: %w", err)
		}
		for _, peer := range userPeers {
			change.ChangedPeerIDs = append(change.ChangedPeerIDs, peer.ID)
		}

		// Propagate changes to peers if group propagation is enabled
		if settings.GroupsPropagationEnabled {
			for _, peer := range userPeers {
				for _, g := range addNewGroups {
					if err := transaction.AddPeerToGroup(ctx, userAuth.AccountId, peer.ID, g); err != nil {
						return fmt.Errorf("error adding peer %s to group %s: %w", peer.ID, g, err)
					}
				}
				for _, g := range removeOldGroups {
					if err := transaction.RemovePeerFromGroup(ctx, peer.ID, g); err != nil {
						return fmt.Errorf("error removing peer %s from group %s: %w", peer.ID, g, err)
					}
				}
			}

			change.LinkGroups = allGroupChanges

			ipv6Changed, err := am.reconcileIPv6ForGroupChanges(ctx, transaction, userAuth.AccountId, allGroupChanges)
			if err != nil {
				return fmt.Errorf("reconcile IPv6 for group changes: %w", err)
			}
			change.ChangedPeerIDs = append(change.ChangedPeerIDs, ipv6Changed...)
		}

		if err = transaction.IncrementNetworkSerial(ctx, userAuth.AccountId); err != nil {
			return fmt.Errorf("error incrementing network serial: %w", err)
		}

		if snap, err = affectedpeers.Load(ctx, transaction, userAuth.AccountId, change); err != nil {
			return err
		}

		return nil
	})
	if err != nil {
		return err
	}

	if !hasChanges {
		return nil
	}

	for _, g := range addNewGroups {
		group, err := am.Store.GetGroupByID(ctx, store.LockingStrengthNone, userAuth.AccountId, g)
		if err != nil {
			log.WithContext(ctx).Debugf("group %s not found while saving user activity event of account %s", g, userAuth.AccountId)
		} else {
			meta := map[string]any{
				"group": group.Name, "group_id": group.ID,
				"is_service_user": user.IsServiceUser, "user_name": user.ServiceUserName,
			}
			am.StoreEvent(ctx, user.Id, user.Id, userAuth.AccountId, activity.GroupAddedToUser, meta)
		}
	}

	for _, g := range removeOldGroups {
		group, err := am.Store.GetGroupByID(ctx, store.LockingStrengthNone, userAuth.AccountId, g)
		if err != nil {
			log.WithContext(ctx).Debugf("group %s not found while saving user activity event of account %s", g, userAuth.AccountId)
		} else {
			meta := map[string]any{
				"group": group.Name, "group_id": group.ID,
				"is_service_user": user.IsServiceUser, "user_name": user.ServiceUserName,
			}
			am.StoreEvent(ctx, user.Id, user.Id, userAuth.AccountId, activity.GroupRemovedFromUser, meta)
		}
	}

	log.WithContext(ctx).Tracef("user %s: JWT group membership changed, updating affected peers", userAuth.UserId)
	bgCtx := context.WithoutCancel(ctx)
	go func() {
		affectedPeerIDs := snap.Expand(bgCtx, userAuth.AccountId, change)
		if len(affectedPeerIDs) == 0 {
			return
		}
		if err := am.networkMapController.BufferUpdateAffectedPeers(bgCtx, userAuth.AccountId, affectedPeerIDs, types.UpdateReason{Resource: types.UpdateResourceUser, Operation: types.UpdateOperationUpdate}); err != nil {
			log.WithContext(bgCtx).Errorf("failed to update affected peers after JWT group sync for account %s: %v", userAuth.AccountId, err)
		}
	}()

	return nil
}

// getAccountIDWithAuthorizationClaims retrieves an account ID using JWT Claims.
// if domain is not private or domain is invalid, it will return the account ID by user ID.
// if domain is of the PrivateCategory category, it will evaluate
// if account is new, existing or if there is another account with the same domain
//
// Use cases:
//
// New user + New account + New domain -> create account, user role = owner (if private domain, index domain)
//
// New user + New account + Existing Private Domain -> add user to the existing account, user role = user (not admin)
//
// New user + New account + Existing Public Domain -> create account, user role = owner
//
// Existing user + Existing account + Existing Domain -> Nothing changes (if private, index domain)
//
// Existing user + Existing account + Existing Indexed Domain -> Nothing changes
//
// Existing user + Existing account + Existing domain reclassified Domain as private -> Nothing changes (index domain)
func (am *DefaultAccountManager) getAccountIDWithAuthorizationClaims(ctx context.Context, userAuth auth.UserAuth) (string, error) {
	log.WithContext(ctx).Tracef("getting account with authorization claims. User ID: \"%s\", Account ID: \"%s\", Domain: \"%s\", Domain Category: \"%s\"",
		userAuth.UserId, userAuth.AccountId, userAuth.Domain, userAuth.DomainCategory)

	if userAuth.UserId == "" {
		return "", errors.New(emptyUserID)
	}

	if userAuth.DomainCategory != types.PrivateCategory || !isDomainValid(userAuth.Domain) {
		return am.GetAccountIDByUserID(ctx, userAuth)
	}

	if userAuth.AccountId != "" {
		return am.handlePrivateAccountWithIDFromClaim(ctx, userAuth)
	}

	// We checked if the domain has a primary account already
	domainAccountID, cancel, err := am.getPrivateDomainWithGlobalLock(ctx, userAuth.Domain)
	if cancel != nil {
		defer cancel()
	}
	if err != nil {
		return "", err
	}

	userAccountID, err := am.Store.GetAccountIDByUserID(ctx, store.LockingStrengthNone, userAuth.UserId)
	if handleNotFound(err) != nil {
		log.WithContext(ctx).Errorf("error getting account ID by user ID: %v", err)
		return "", err
	}

	if userAccountID != "" {
		if err = am.handleExistingUserAccount(ctx, userAccountID, domainAccountID, userAuth); err != nil {
			return "", err
		}

		return userAccountID, nil
	}

	userAuth = am.fillEmailAndNameFromIdP(ctx, userAuth)
	if domainAccountID != "" {
		return am.addNewUserToDomainAccount(ctx, domainAccountID, userAuth)
	}

	return am.addNewPrivateAccount(ctx, domainAccountID, userAuth)
}

func (am *DefaultAccountManager) getPrivateDomainWithGlobalLock(ctx context.Context, domain string) (string, context.CancelFunc, error) {
	domainAccountID, err := am.Store.GetAccountIDByPrivateDomain(ctx, store.LockingStrengthNone, domain)
	if handleNotFound(err) != nil {

		log.WithContext(ctx).Errorf(errorGettingDomainAccIDFmt, err)
		return "", nil, err
	}

	if domainAccountID != "" {
		return domainAccountID, nil, nil
	}

	log.WithContext(ctx).Debugf("no primary account found for domain %s, acquiring global lock", domain)
	cancel := am.Store.AcquireGlobalLock(ctx)

	// check again if the domain has a primary account because of simultaneous requests
	domainAccountID, err = am.Store.GetAccountIDByPrivateDomain(ctx, store.LockingStrengthNone, domain)
	if handleNotFound(err) != nil {
		cancel()
		log.WithContext(ctx).Errorf(errorGettingDomainAccIDFmt, err)
		return "", nil, err
	}

	return domainAccountID, cancel, nil
}

func (am *DefaultAccountManager) handlePrivateAccountWithIDFromClaim(ctx context.Context, userAuth auth.UserAuth) (string, error) {
	userAccountID, err := am.Store.GetAccountIDByUserID(ctx, store.LockingStrengthNone, userAuth.UserId)
	if err != nil {
		log.WithContext(ctx).Errorf("error getting account ID by user ID: %v", err)
		return "", err
	}

	if userAccountID != userAuth.AccountId {
		return "", fmt.Errorf("user %s is not part of the account id %s", userAuth.UserId, userAuth.AccountId)
	}

	accountDomain, domainCategory, err := am.Store.GetAccountDomainAndCategory(ctx, store.LockingStrengthNone, userAuth.AccountId)
	if handleNotFound(err) != nil {
		log.WithContext(ctx).Errorf("error getting account domain and category: %v", err)
		return "", err
	}

	if domainIsUpToDate(accountDomain, domainCategory, userAuth) {
		return userAuth.AccountId, nil
	}

	// We checked if the domain has a primary account already
	domainAccountID, err := am.Store.GetAccountIDByPrivateDomain(ctx, store.LockingStrengthNone, userAuth.Domain)
	if handleNotFound(err) != nil {
		log.WithContext(ctx).Errorf(errorGettingDomainAccIDFmt, err)
		return "", err
	}

	err = am.handleExistingUserAccount(ctx, userAuth.AccountId, domainAccountID, userAuth)
	if err != nil {
		return "", err
	}

	return userAuth.AccountId, nil
}

func handleNotFound(err error) error {
	if err == nil {
		return nil
	}

	e, ok := status.FromError(err)
	if !ok || e.Type() != status.NotFound {
		return err
	}
	return nil
}

func domainIsUpToDate(domain string, domainCategory string, userAuth auth.UserAuth) bool {
	return domainCategory == types.PrivateCategory || userAuth.DomainCategory != types.PrivateCategory || domain != userAuth.Domain
}

// SyncAndMarkPeer is the per-Sync entry point: it refreshes the peer's
// network map and then marks the peer connected with a session token
// derived from syncTime (the moment the gRPC stream opened). Any
// concurrent stream that started earlier loses the optimistic-lock race
// in MarkPeerConnected and bails without writing.
func (am *DefaultAccountManager) SyncAndMarkPeer(ctx context.Context, accountID string, peerPubKey string, meta nbpeer.PeerSystemMeta, realIP net.IP, syncTime time.Time, settings *types.Settings) (*nbpeer.Peer, *types.NetworkMap, []*nmdata.PostureChecks, int64, error) {
	peer, netMap, postureChecks, dnsfwdPort, err := am.SyncPeer(ctx, types.PeerSync{WireGuardPubKey: peerPubKey, Meta: meta, RealIP: realIP, Settings: settings}, accountID)
	if err != nil {
		return nil, nil, nil, 0, fmt.Errorf("error syncing peer: %w", err)
	}

	if err := am.markPeerConnected(ctx, peerPubKey, accountID, syncTime.UnixNano(), netMap, settings); err != nil {
		log.WithContext(ctx).Warnf("failed marking peer as connected %s %v", peerPubKey, err)
	}

	return peer, netMap, postureChecks, dnsfwdPort, nil
}

// OnPeerDisconnected is invoked when a sync stream ends. It releases the
// peer's connection only when the stored session matches the nanosecond
// token derived from streamStartTime — i.e. only when this is the stream
// that currently owns the peer's session. A mismatch means a newer stream
// has already replaced us, so the disconnect is dropped.
func (am *DefaultAccountManager) OnPeerDisconnected(ctx context.Context, accountID string, peerPubKey string, streamStartTime time.Time) error {
	if err := am.MarkPeerDisconnected(ctx, peerPubKey, accountID, streamStartTime.UnixNano()); err != nil {
		log.WithContext(ctx).Warnf("failed marking peer as disconnected %s %v", peerPubKey, err)
	}
	return nil
}

func (am *DefaultAccountManager) SyncPeerMeta(ctx context.Context, peerPubKey string, meta nbpeer.PeerSystemMeta, realIP net.IP) error {
	accountID, err := am.Store.GetAccountIDByPeerPubKey(ctx, peerPubKey)
	if err != nil {
		return err
	}

	_, _, _, _, err = am.SyncPeer(ctx, types.PeerSync{WireGuardPubKey: peerPubKey, Meta: meta, RealIP: realIP, UpdateAccountPeers: true}, accountID)
	if err != nil {
		return err
	}
	return nil
}

// isDomainValid validates public/IDP domains using stricter rules than internal DNS domains.
// Requires at least 2-char alphabetic TLD and no single-label domains.
var publicDomainRegexp = regexp.MustCompile(`^([a-z0-9]+(-[a-z0-9]+)*\.)+[a-z]{2,}$`)

func isDomainValid(domain string) bool {
	return publicDomainRegexp.MatchString(domain)
}

func (am *DefaultAccountManager) onPeersInvalidated(ctx context.Context, accountID string, peerIDs []string) {
	peers := []*nbpeer.Peer{}
	log.WithContext(ctx).Debugf("invalidating peers %v for account %s", peerIDs, accountID)
	for _, peerID := range peerIDs {
		peer, err := am.GetPeer(ctx, accountID, peerID, activity.SystemInitiator)
		if err != nil {
			log.WithContext(ctx).Errorf("failed to get invalidated peer %s for account %s: %v", peerID, accountID, err)
			continue
		}
		if peer.UserID != "" {
			peers = append(peers, peer)
		}
	}
	if len(peers) > 0 {
		err := am.expireAndUpdatePeers(ctx, accountID, peers, peerExpirationValidationFailed)
		if err != nil {
			log.WithContext(ctx).Errorf("failed to expire and update invalidated peers for account %s: %v", accountID, err)
			return
		}
	} else {
		log.WithContext(ctx).Debugf("running invalidation with no invalid peers")
	}
	log.WithContext(ctx).Debugf("invalidated peers have been expired for account %s", accountID)
}

// onPeerValidationChanged pushes fresh network maps to peers whose validation state
// changed in the background, and to the peers that can reach them.
func (am *DefaultAccountManager) onPeerValidationChanged(ctx context.Context, accountID string, peerIDs []string) {
	if len(peerIDs) == 0 {
		return
	}
	affected := am.resolveAffectedPeersForPeerChanges(ctx, am.Store, accountID, peerIDs)
	if len(affected) == 0 {
		// Resolution failed or found nothing; the changed peers' own maps still differ.
		affected = peerIDs
	}
	if err := am.networkMapController.OnPeersUpdated(ctx, accountID, peerIDs, affected); err != nil {
		log.WithContext(ctx).Errorf("failed to update peers after validation change for account %s: %v", accountID, err)
	}
}

func (am *DefaultAccountManager) FindExistingPostureCheck(accountID string, checks *posture.ChecksDefinition) (*posture.Checks, error) {
	return am.Store.GetPostureCheckByChecksDefinition(accountID, checks)
}

func (am *DefaultAccountManager) GetAccountIDForPeerKey(ctx context.Context, peerKey string) (string, error) {
	return am.Store.GetAccountIDByPeerPubKey(ctx, peerKey)
}

func (am *DefaultAccountManager) handleUserPeer(ctx context.Context, transaction store.Store, peer *nbpeer.Peer, settings *types.Settings) (bool, error) {
	user, err := transaction.GetUserByUserID(ctx, store.LockingStrengthNone, peer.UserID)
	if err != nil {
		return false, err
	}

	err = checkIfPeerOwnerIsBlocked(peer, user)
	if err != nil {
		return false, err
	}

	if peerLoginExpired(ctx, peer, settings) {
		err = am.handleExpiredPeer(ctx, transaction, user, peer)
		if err != nil {
			return false, err
		}
		return true, nil
	}

	return false, nil
}

func (am *DefaultAccountManager) GetAccountSettings(ctx context.Context, accountID string, userID string) (*types.Settings, error) {
	allowed, ctx, err := am.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Settings, operations.Read)
	if err != nil {
		return nil, status.NewPermissionValidationError(err)
	}
	if !allowed {
		return nil, status.NewPermissionDeniedError()
	}
	return am.Store.GetAccountSettings(ctx, store.LockingStrengthNone, accountID)
}

// newAccountWithId creates a new Account with a default SetupKey (doesn't store in a Store) and provided id
func newAccountWithId(ctx context.Context, accountID, userID, domain, email, name string, disableDefaultPolicy bool) *types.Account {
	log.WithContext(ctx).Debugf("creating new account")

	network := types.NewNetwork()
	peers := make(map[string]*nbpeer.Peer)
	users := make(map[string]*types.User)
	routes := make(map[route.ID]*route.Route)
	setupKeys := map[string]*types.SetupKey{}
	nameServersGroups := make(map[string]*nbdns.NameServerGroup)

	owner := types.NewOwnerUser(userID, email, name)
	owner.AccountID = accountID
	users[userID] = owner

	dnsSettings := types.DNSSettings{
		DisabledManagementGroups: make([]string, 0),
	}
	log.WithContext(ctx).Debugf("created new account %s", accountID)

	acc := &types.Account{
		Id:               accountID,
		CreatedAt:        time.Now().UTC(),
		SetupKeys:        setupKeys,
		Network:          network,
		Peers:            peers,
		Users:            users,
		CreatedBy:        userID,
		Domain:           domain,
		Routes:           routes,
		NameServerGroups: nameServersGroups,
		DNSSettings:      dnsSettings,
		Settings: &types.Settings{
			PeerLoginExpirationEnabled: true,
			PeerLoginExpiration:        types.DefaultPeerLoginExpiration,
			GroupsPropagationEnabled:   true,
			RegularUsersViewBlocked:    true,

			PeerInactivityExpirationEnabled: false,
			PeerInactivityExpiration:        types.DefaultPeerInactivityExpiration,
			RoutingPeerDNSResolutionEnabled: true,
			Extra: &types.ExtraSettings{
				UserApprovalRequired: true,
			},
			LazyConnectionEnabled: true,
		},
		Onboarding: types.AccountOnboarding{
			OnboardingFlowPending: true,
			SignupFormPending:     true,
		},
	}

	if err := acc.AddAllGroup(disableDefaultPolicy); err != nil {
		log.WithContext(ctx).Errorf("error adding all group to account %s: %v", acc.Id, err)
	}

	if allGroup, err := acc.GetGroupAll(); err == nil {
		acc.Settings.IPv6EnabledGroups = []string{allGroup.ID}
	}

	return acc
}

// separateGroups separates user's auto groups into non-JWT and JWT groups.
// Returns the list of standard auto groups and a map of JWT auto groups,
// where the keys are the group names and the values are the group IDs.
func separateGroups(autoGroups []string, allGroups []*types.Group) ([]string, map[string]string) {
	newAutoGroups := make([]string, 0)
	jwtAutoGroups := make(map[string]string) // map of group name to group ID

	allGroupsMap := make(map[string]*types.Group, len(allGroups))
	for _, group := range allGroups {
		allGroupsMap[group.ID] = group
	}

	for _, id := range autoGroups {
		if group, ok := allGroupsMap[id]; ok {
			if group.Issued == types.GroupIssuedJWT {
				jwtAutoGroups[group.Name] = id
			} else {
				newAutoGroups = append(newAutoGroups, id)
			}
		}
	}

	return newAutoGroups, jwtAutoGroups
}

func (am *DefaultAccountManager) GetStore() store.Store {
	return am.Store
}

func (am *DefaultAccountManager) GetOrCreateAccountByPrivateDomain(ctx context.Context, initiatorId, domain string) (*types.Account, bool, error) {
	cancel := am.Store.AcquireGlobalLock(ctx)
	defer cancel()

	existingPrimaryAccountID, err := am.Store.GetAccountIDByPrivateDomain(ctx, store.LockingStrengthNone, domain)
	if handleNotFound(err) != nil {
		return nil, false, err
	}

	// a primary account already exists for this private domain
	if err == nil {
		existingAccount, err := am.Store.GetAccount(ctx, existingPrimaryAccountID)
		if err != nil {
			return nil, false, err
		}

		return existingAccount, false, nil
	}

	// create a new account for this private domain
	// retry twice for new ID clashes
	for range 2 {
		accountId := xid.New().String()

		exists, err := am.Store.AccountExists(ctx, store.LockingStrengthNone, accountId)
		if err != nil || exists {
			continue
		}

		network := types.NewNetwork()
		peers := make(map[string]*nbpeer.Peer)
		users := make(map[string]*types.User)
		routes := make(map[route.ID]*route.Route)
		setupKeys := map[string]*types.SetupKey{}
		nameServersGroups := make(map[string]*nbdns.NameServerGroup)

		dnsSettings := types.DNSSettings{
			DisabledManagementGroups: make([]string, 0),
		}

		newAccount := &types.Account{
			Id:        accountId,
			CreatedAt: time.Now().UTC(),
			SetupKeys: setupKeys,
			Network:   network,
			Peers:     peers,
			Users:     users,
			// @todo check if using the MSP owner id here is ok
			CreatedBy:              initiatorId,
			Domain:                 strings.ToLower(domain),
			DomainCategory:         types.PrivateCategory,
			IsDomainPrimaryAccount: false,
			Routes:                 routes,
			NameServerGroups:       nameServersGroups,
			DNSSettings:            dnsSettings,
			Settings: &types.Settings{
				PeerLoginExpirationEnabled: true,
				PeerLoginExpiration:        types.DefaultPeerLoginExpiration,
				GroupsPropagationEnabled:   true,
				RegularUsersViewBlocked:    true,

				PeerInactivityExpirationEnabled: false,
				PeerInactivityExpiration:        types.DefaultPeerInactivityExpiration,
				RoutingPeerDNSResolutionEnabled: true,
				Extra: &types.ExtraSettings{
					UserApprovalRequired: true,
				},
			},
		}

		if err := newAccount.AddAllGroup(am.disableDefaultPolicy); err != nil {
			return nil, false, status.Errorf(status.Internal, "failed to add all group to new account by private domain")
		}

		if allGroup, err := newAccount.GetGroupAll(); err == nil {
			newAccount.Settings.IPv6EnabledGroups = []string{allGroup.ID}
		}

		if err := am.Store.SaveAccount(ctx, newAccount); err != nil {
			log.WithContext(ctx).WithFields(log.Fields{
				"accountId": newAccount.Id,
				"domain":    domain,
			}).Errorf("failed to create new account: %v", err)
			return nil, false, err
		}

		am.StoreEvent(ctx, initiatorId, newAccount.Id, accountId, activity.AccountCreated, nil)
		return newAccount, true, nil
	}

	return nil, false, status.Errorf(status.Internal, "failed to get or create new account by private domain")
}

func (am *DefaultAccountManager) UpdateToPrimaryAccount(ctx context.Context, accountId string) error {
	err := am.Store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		var err error
		ok, domain, err := transaction.IsPrimaryAccount(ctx, accountId)
		if err != nil {
			return err
		}

		if ok {
			return nil
		}

		existingPrimaryAccountID, err := transaction.GetAccountIDByPrivateDomain(ctx, store.LockingStrengthNone, domain)

		// error is not a not found error
		if handleNotFound(err) != nil {
			return err
		}

		// a primary account already exists for this private domain
		if err == nil {
			log.WithContext(ctx).WithFields(log.Fields{
				"accountId":         accountId,
				"existingAccountId": existingPrimaryAccountID,
			}).Errorf("cannot update account to primary, another account already exists as primary for the same domain")
			return status.Errorf(status.Internal, "cannot update account to primary")
		}

		if err := transaction.MarkAccountPrimary(ctx, accountId); err != nil {
			log.WithContext(ctx).WithFields(log.Fields{
				"accountId": accountId,
			}).Errorf("failed to update account to primary: %v", err)
			return status.Errorf(status.Internal, "failed to update account to primary")
		}

		return nil
	})
	if err != nil {
		return err
	}

	return nil
}

// propagateUserGroupMemberships propagates all account users' group memberships to their peers.
// Returns true if any groups were modified, true if those updates affect peers and an error.
func (am *DefaultAccountManager) propagateUserGroupMemberships(ctx context.Context, transaction store.Store, accountID string) (groupsUpdated bool, peersAffected bool, err error) {
	users, err := transaction.GetAccountUsers(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return false, false, err
	}

	accountGroupPeers, err := transaction.GetAccountGroupPeers(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return false, false, fmt.Errorf("error getting account group peers: %w", err)
	}

	accountGroups, err := transaction.GetAccountGroups(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return false, false, fmt.Errorf("error getting account groups: %w", err)
	}

	for _, group := range accountGroups {
		if _, exists := accountGroupPeers[group.ID]; !exists {
			accountGroupPeers[group.ID] = make(map[string]struct{})
		}
	}

	updatedGroups, err := propagateAutoGroupsForUsers(ctx, transaction, accountID, users, accountGroupPeers)
	if err != nil {
		return false, false, err
	}

	ipv6Changed, err := am.reconcileIPv6ForGroupChanges(ctx, transaction, accountID, updatedGroups)
	if err != nil {
		return false, false, fmt.Errorf("reconcile IPv6 for group changes: %w", err)
	}

	peersAffected, err = areGroupChangesAffectPeers(ctx, transaction, accountID, updatedGroups)
	if err != nil {
		return false, false, fmt.Errorf("error checking if group changes affect peers: %w", err)
	}

	return len(updatedGroups) > 0, peersAffected || len(ipv6Changed) > 0, nil
}

// propagateAutoGroupsForUsers adds each user's peers to their AutoGroups where not already present.
// Returns the list of group IDs that were modified.
func propagateAutoGroupsForUsers(ctx context.Context, transaction store.Store, accountID string, users []*types.User, accountGroupPeers map[string]map[string]struct{}) ([]string, error) {
	var updatedGroups []string
	for _, user := range users {
		userPeers, err := transaction.GetUserPeers(ctx, store.LockingStrengthNone, accountID, user.Id)
		if err != nil {
			return nil, err
		}

		for _, peer := range userPeers {
			for _, groupID := range user.AutoGroups {
				if _, exists := accountGroupPeers[groupID]; !exists {
					log.WithContext(ctx).Warnf("group %s does not exist for user group propagation", groupID)
					continue
				}
				if _, exists := accountGroupPeers[groupID][peer.ID]; exists {
					continue
				}
				if err := transaction.AddPeerToGroup(ctx, accountID, peer.ID, groupID); err != nil {
					return nil, fmt.Errorf("error adding peer %s to group %s: %w", peer.ID, groupID, err)
				}
				updatedGroups = append(updatedGroups, groupID)
			}
		}
	}
	return updatedGroups, nil
}

// reallocateAccountPeerIPs re-allocates all peer IPs when the network range changes
func (am *DefaultAccountManager) reallocateAccountPeerIPs(ctx context.Context, transaction store.Store, accountID string, newNetworkRange netip.Prefix) error {
	if !newNetworkRange.IsValid() {
		return nil
	}

	newIPNet := net.IPNet{
		IP:   newNetworkRange.Masked().Addr().AsSlice(),
		Mask: net.CIDRMask(newNetworkRange.Bits(), newNetworkRange.Addr().BitLen()),
	}

	err := transaction.UpdateAccountNetwork(ctx, accountID, newIPNet)
	if err != nil {
		return err
	}

	peers, err := transaction.GetAccountPeers(ctx, store.LockingStrengthUpdate, accountID, "", "", "")
	if err != nil {
		return err
	}

	var takenIPs []netip.Addr

	for _, peer := range peers {
		newIP, err := types.AllocatePeerIP(newNetworkRange, takenIPs)
		if err != nil {
			return status.Errorf(status.Internal, "allocate IP for peer %s: %v", peer.ID, err)
		}

		log.WithContext(ctx).Infof("reallocating peer %s IP from %s to %s due to network range change",
			peer.ID, peer.IP.String(), newIP.String())

		peer.IP = newIP
		takenIPs = append(takenIPs, newIP)
	}

	for _, peer := range peers {
		if err = transaction.SavePeer(ctx, accountID, peer); err != nil {
			return status.Errorf(status.Internal, "save updated peer %s: %v", peer.ID, err)
		}
	}

	log.WithContext(ctx).Infof("successfully re-allocated IPs for %d peers in account %s to network range %s",
		len(peers), accountID, newNetworkRange.String())

	return nil
}

// updatePeerIPv6Addresses assigns or removes IPv6 addresses for all peers
// based on the current IPv6 settings. When IPv6 is enabled, peers without a
// v6 address get one allocated. When disabled, all v6 addresses are cleared.
// When the v6 range changes, all v6 addresses are reallocated.
func (am *DefaultAccountManager) checkIPv6Collision(ctx context.Context, transaction store.Store, accountID, peerID string, newIPv6 netip.Addr) error {
	peers, err := transaction.GetAccountPeers(ctx, store.LockingStrengthShare, accountID, "", "", "")
	if err != nil {
		return fmt.Errorf("get peers: %w", err)
	}
	for _, p := range peers {
		if p.ID != peerID && p.IPv6.IsValid() && p.IPv6 == newIPv6 {
			return status.Errorf(status.InvalidArgument, "IPv6 %s is already assigned to peer %s", newIPv6, p.Name)
		}
	}
	return nil
}

// ipv6Reassignment reports the outcome of an IPv6 address reconciliation.
type ipv6Reassignment struct {
	// changed are the peers whose IPv6 address was assigned, removed or reallocated.
	changed []string
	// withIPv6 are all peers holding an IPv6 address after the reconciliation.
	withIPv6 []string
}

func (am *DefaultAccountManager) updatePeerIPv6Addresses(ctx context.Context, transaction store.Store, accountID string, settings *types.Settings) (ipv6Reassignment, error) {
	peers, err := transaction.GetAccountPeers(ctx, store.LockingStrengthUpdate, accountID, "", "", "")
	if err != nil {
		return ipv6Reassignment{}, fmt.Errorf("get peers: %w", err)
	}

	network, err := transaction.GetAccountNetwork(ctx, store.LockingStrengthUpdate, accountID)
	if err != nil {
		return ipv6Reassignment{}, fmt.Errorf("get network: %w", err)
	}

	if err := am.ensureIPv6Subnet(ctx, transaction, accountID, settings, network); err != nil {
		return ipv6Reassignment{}, err
	}

	allowedPeers, err := am.buildIPv6AllowedPeers(ctx, transaction, accountID, settings)
	if err != nil {
		return ipv6Reassignment{}, err
	}

	v6Prefix, err := netip.ParsePrefix(network.NetV6.String())
	if err != nil {
		return ipv6Reassignment{}, fmt.Errorf("parse IPv6 prefix: %w", err)
	}

	changed, err := am.assignPeerIPv6Addresses(ctx, transaction, accountID, peers, network, allowedPeers, v6Prefix)
	if err != nil {
		return ipv6Reassignment{}, err
	}

	result := ipv6Reassignment{changed: changed}
	for _, peer := range peers {
		if peer.IPv6.IsValid() {
			result.withIPv6 = append(result.withIPv6, peer.ID)
		}
	}

	log.WithContext(ctx).Infof("updated IPv6 addresses for %d of %d peers in account %s (groups=%d)",
		len(changed), len(peers), accountID, len(settings.IPv6EnabledGroups))

	return result, nil
}

// reconcileIPv6ForGroupChanges checks whether the given group IDs overlap with
// the account's IPv6EnabledGroups. If they do, it runs a full IPv6 address
// reconciliation so that peers gaining or losing membership in an IPv6-enabled
// group get their addresses assigned or removed. It returns the peers whose IPv6
// address changed, which callers pass as changed peers so every peer that can
// reach them refreshes.
func (am *DefaultAccountManager) reconcileIPv6ForGroupChanges(ctx context.Context, transaction store.Store, accountID string, groupIDs []string) ([]string, error) {
	settings, err := transaction.GetAccountSettings(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return nil, fmt.Errorf("get account settings: %w", err)
	}

	if !ipv6ReconcileNeeded(settings, groupIDs) {
		return nil, nil
	}

	result, err := am.updatePeerIPv6Addresses(ctx, transaction, accountID, settings)
	if err != nil {
		return nil, err
	}
	return result.changed, nil
}

// ipv6ReconcileNeeded reports whether changes to the given groups trigger an IPv6
// reconciliation.
func ipv6ReconcileNeeded(settings *types.Settings, groupIDs []string) bool {
	for _, groupID := range groupIDs {
		if slices.Contains(settings.IPv6EnabledGroups, groupID) {
			return true
		}
	}
	return false
}

func (am *DefaultAccountManager) ensureIPv6Subnet(ctx context.Context, transaction store.Store, accountID string, settings *types.Settings, network *types.Network) error {
	if settings.NetworkRangeV6.IsValid() {
		network.NetV6 = net.IPNet{
			IP:   settings.NetworkRangeV6.Masked().Addr().AsSlice(),
			Mask: net.CIDRMask(settings.NetworkRangeV6.Bits(), 128),
		}
		return transaction.UpdateAccountNetworkV6(ctx, accountID, network.NetV6)
	}
	if network.NetV6.IP == nil {
		network.NetV6 = types.AllocateIPv6Subnet()

		// Sync settings to match the allocated subnet so SaveAccountSettings persists it.
		ones, _ := network.NetV6.Mask.Size()
		addr, _ := netip.AddrFromSlice(network.NetV6.IP)
		settings.NetworkRangeV6 = netip.PrefixFrom(addr.Unmap(), ones)

		return transaction.UpdateAccountNetworkV6(ctx, accountID, network.NetV6)
	}
	return nil
}

func (am *DefaultAccountManager) assignPeerIPv6Addresses(
	ctx context.Context, transaction store.Store, accountID string,
	peers []*nbpeer.Peer, network *types.Network,
	allowedPeers map[string]struct{}, v6Prefix netip.Prefix,
) ([]string, error) {
	takenV6 := make(map[netip.Addr]struct{})
	for _, peer := range peers {
		if _, ok := allowedPeers[peer.ID]; ok && peer.IPv6.IsValid() && network.NetV6.Contains(peer.IPv6.AsSlice()) {
			takenV6[peer.IPv6] = struct{}{}
		}
	}

	var changed []string
	for _, peer := range peers {
		_, allowed := allowedPeers[peer.ID]
		oldIPv6 := peer.IPv6

		if !allowed {
			peer.IPv6 = netip.Addr{}
		} else if !peer.IPv6.IsValid() || !network.NetV6.Contains(peer.IPv6.AsSlice()) {
			newIP, err := allocateIPv6WithRetry(v6Prefix, takenV6, peer.ID)
			if err != nil {
				return nil, err
			}
			peer.IPv6 = newIP
		}

		if peer.IPv6 == oldIPv6 {
			continue
		}

		if err := transaction.SavePeer(ctx, accountID, peer); err != nil {
			return nil, fmt.Errorf("save peer %s: %w", peer.ID, err)
		}
		changed = append(changed, peer.ID)
	}
	return changed, nil
}

func allocateIPv6WithRetry(prefix netip.Prefix, taken map[netip.Addr]struct{}, peerID string) (netip.Addr, error) {
	for attempts := 0; attempts < 10; attempts++ {
		newIP, err := types.AllocateRandomPeerIPv6(prefix)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("allocate v6 for peer %s: %w", peerID, err)
		}
		if _, ok := taken[newIP]; !ok {
			taken[newIP] = struct{}{}
			return newIP, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("allocate v6 for peer %s: exhausted 10 attempts", peerID)
}

func (am *DefaultAccountManager) buildIPv6AllowedPeers(ctx context.Context, transaction store.Store, accountID string, settings *types.Settings) (map[string]struct{}, error) {
	if len(settings.IPv6EnabledGroups) == 0 {
		return make(map[string]struct{}), nil
	}

	groups, err := transaction.GetAccountGroups(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return nil, fmt.Errorf("get groups: %w", err)
	}

	enabledSet := make(map[string]struct{}, len(settings.IPv6EnabledGroups))
	for _, gid := range settings.IPv6EnabledGroups {
		enabledSet[gid] = struct{}{}
	}

	allowedPeers := make(map[string]struct{})
	for _, group := range groups {
		if _, ok := enabledSet[group.ID]; !ok {
			continue
		}
		for _, peerID := range group.Peers {
			allowedPeers[peerID] = struct{}{}
		}
	}

	// Embedded proxy peers sit outside regular group membership but must
	// participate in any v6-enabled overlay to reach v6-only peers.
	peers, err := transaction.GetAccountPeers(ctx, store.LockingStrengthNone, accountID, "", "", "")
	if err != nil {
		return nil, fmt.Errorf("get peers: %w", err)
	}
	for _, p := range peers {
		if p.ProxyMeta.Embedded {
			allowedPeers[p.ID] = struct{}{}
		}
	}
	return allowedPeers, nil
}

func (am *DefaultAccountManager) validateIPForUpdate(account *types.Account, peers []*nbpeer.Peer, peerID string, newIP netip.Addr) error {
	if !account.Network.Net.Contains(newIP.AsSlice()) {
		return status.Errorf(status.InvalidArgument, "IP %s is not within the account network range %s", newIP.String(), account.Network.Net.String())
	}

	prefix, err := netip.ParsePrefix(account.Network.Net.String())
	if err != nil {
		return fmt.Errorf("parse account network %s: %w", account.Network.Net.String(), err)
	}
	if types.IsReservedPeerIP(prefix, newIP) {
		return status.Errorf(status.InvalidArgument, "IP %s is reserved in the account network range %s", newIP.String(), account.Network.Net.String())
	}

	for _, peer := range peers {
		if peer.ID != peerID && peer.IP == newIP {
			return status.Errorf(status.InvalidArgument, "IP %s is already assigned to peer %s", newIP.String(), peer.ID)
		}
	}
	return nil
}

func (am *DefaultAccountManager) UpdatePeerIP(ctx context.Context, accountID, userID, peerID string, newIP netip.Addr) error {
	allowed, ctx, err := am.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Peers, operations.Update)
	if err != nil {
		return fmt.Errorf("validate user permissions: %w", err)
	}
	if !allowed {
		return status.NewPermissionDeniedError()
	}

	updateNetworkMap, err := am.updatePeerIPInTransaction(ctx, accountID, userID, peerID, newIP)
	if err != nil {
		return fmt.Errorf("update peer IP transaction: %w", err)
	}

	if updateNetworkMap {
		am.reloadServicesTargetingPeer(context.WithoutCancel(ctx), accountID, peerID)

		peer, err := am.Store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peerID)
		if err != nil {
			return err
		}
		changedPeerIDs := []string{peerID}
		affectedPeerIDs := am.resolveAffectedPeersForPeerChanges(ctx, am.Store, accountID, changedPeerIDs)
		err = am.networkMapController.OnPeersUpdated(ctx, peer.AccountID, changedPeerIDs, affectedPeerIDs)
		if err != nil {
			return fmt.Errorf("notify network map controller of peer update: %w", err)
		}
	}
	return nil
}

// reloadServicesTargetingPeer resends the account's reverse proxy services unless none of them targets the peer.
func (am *DefaultAccountManager) reloadServicesTargetingPeer(ctx context.Context, accountID, peerID string) {
	serviceID, err := am.serviceManager.GetServiceIDByTargetID(ctx, accountID, peerID)
	if err != nil {
		log.WithContext(ctx).Warnf("failed to look up services targeting peer %s, reloading all: %v", peerID, err)
	} else if serviceID == "" {
		return
	}
	if err := am.serviceManager.ReloadAllServicesForAccount(ctx, accountID); err != nil {
		log.WithContext(ctx).Warnf("failed to reload services for account %s: %v", accountID, err)
	}
}

func (am *DefaultAccountManager) updatePeerIPInTransaction(ctx context.Context, accountID, userID, peerID string, newIP netip.Addr) (bool, error) {
	var updateNetworkMap bool
	err := am.Store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		account, err := transaction.GetAccount(ctx, accountID)
		if err != nil {
			return fmt.Errorf("get account: %w", err)
		}

		existingPeer, err := transaction.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peerID)
		if err != nil {
			return fmt.Errorf("get peer: %w", err)
		}

		if existingPeer.IP == newIP {
			return nil
		}

		peers, err := transaction.GetAccountPeers(ctx, store.LockingStrengthShare, accountID, "", "", "")
		if err != nil {
			return fmt.Errorf("get account peers: %w", err)
		}

		if err := am.validateIPForUpdate(account, peers, peerID, newIP); err != nil {
			return err
		}

		if err := am.savePeerIPUpdate(ctx, transaction, accountID, userID, existingPeer, newIP); err != nil {
			return err
		}

		updateNetworkMap = true
		return nil
	})
	return updateNetworkMap, err
}

func (am *DefaultAccountManager) savePeerIPUpdate(ctx context.Context, transaction store.Store, accountID, userID string, peer *nbpeer.Peer, newIP netip.Addr) error {
	log.WithContext(ctx).Infof("updating peer %s IP from %s to %s", peer.ID, peer.IP, newIP)

	settings, err := transaction.GetAccountSettings(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return fmt.Errorf("get account settings: %w", err)
	}
	dnsDomain := am.networkMapController.GetDNSDomain(settings)

	eventMeta := peer.EventMeta(dnsDomain)
	oldIP := peer.IP.String()

	peer.IP = newIP
	err = transaction.SavePeer(ctx, accountID, peer)
	if err != nil {
		return fmt.Errorf("save peer: %w", err)
	}

	if err = transaction.IncrementNetworkSerial(ctx, accountID); err != nil {
		return fmt.Errorf("increment network serial: %w", err)
	}

	eventMeta["old_ip"] = oldIP
	eventMeta["ip"] = newIP.String()
	am.StoreEvent(ctx, userID, peer.ID, accountID, activity.PeerIPUpdated, eventMeta)

	return nil
}

// UpdatePeerIPv6 updates the IPv6 overlay address of a peer, validating it's
// within the account's v6 network range and not already taken.
func (am *DefaultAccountManager) UpdatePeerIPv6(ctx context.Context, accountID, userID, peerID string, newIPv6 netip.Addr) error {
	allowed, ctx, err := am.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Peers, operations.Update)
	if err != nil {
		return fmt.Errorf("validate user permissions: %w", err)
	}
	if !allowed {
		return status.NewPermissionDeniedError()
	}

	var updateNetworkMap bool
	err = am.Store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		var txErr error
		updateNetworkMap, txErr = am.updatePeerIPv6InTransaction(ctx, transaction, accountID, peerID, newIPv6)
		return txErr
	})
	if err != nil {
		return err
	}

	if updateNetworkMap {
		changedPeerIDs := []string{peerID}
		affectedPeerIDs := am.resolveAffectedPeersForPeerChanges(ctx, am.Store, accountID, changedPeerIDs)
		if err := am.networkMapController.OnPeersUpdated(ctx, accountID, changedPeerIDs, affectedPeerIDs); err != nil {
			return fmt.Errorf("notify network map controller: %w", err)
		}
	}
	return nil
}

// updatePeerIPv6InTransaction validates and applies an IPv6 address change within a store transaction.
func (am *DefaultAccountManager) updatePeerIPv6InTransaction(ctx context.Context, transaction store.Store, accountID, peerID string, newIPv6 netip.Addr) (bool, error) {
	// Locked for update because the serial increment below writes the same row.
	network, err := transaction.GetAccountNetwork(ctx, store.LockingStrengthUpdate, accountID)
	if err != nil {
		return false, fmt.Errorf("get network: %w", err)
	}

	if network.NetV6.IP == nil {
		return false, status.Errorf(status.PreconditionFailed, "IPv6 is not configured for this account")
	}

	if !network.NetV6.Contains(newIPv6.AsSlice()) {
		return false, status.Errorf(status.InvalidArgument, "IP %s is not within the account IPv6 range %s", newIPv6, network.NetV6.String())
	}

	settings, err := transaction.GetAccountSettings(ctx, store.LockingStrengthShare, accountID)
	if err != nil {
		return false, fmt.Errorf("get settings: %w", err)
	}

	allowedPeers, err := am.buildIPv6AllowedPeers(ctx, transaction, accountID, settings)
	if err != nil {
		return false, err
	}
	if _, ok := allowedPeers[peerID]; !ok {
		return false, status.Errorf(status.PreconditionFailed, "peer is not in any IPv6-enabled group")
	}

	peer, err := transaction.GetPeerByID(ctx, store.LockingStrengthUpdate, accountID, peerID)
	if err != nil {
		return false, fmt.Errorf("get peer: %w", err)
	}

	if peer.IPv6.IsValid() && peer.IPv6 == newIPv6 {
		return false, nil
	}

	if err := am.checkIPv6Collision(ctx, transaction, accountID, peerID, newIPv6); err != nil {
		return false, err
	}

	peer.IPv6 = newIPv6
	if err := transaction.SavePeer(ctx, accountID, peer); err != nil {
		return false, fmt.Errorf("save peer: %w", err)
	}

	if err := transaction.IncrementNetworkSerial(ctx, accountID); err != nil {
		return false, fmt.Errorf("increment network serial: %w", err)
	}

	return true, nil
}

func (am *DefaultAccountManager) GetUserIDByPeerKey(ctx context.Context, peerKey string) (string, error) {
	return am.Store.GetUserIDByPeerKey(ctx, store.LockingStrengthNone, peerKey)
}
