package accounts

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/gorilla/mux"

	goversion "github.com/hashicorp/go-version"

	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/modules"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/operations"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

const (
	// PeerBufferPercentage is the percentage of peers to add as buffer for network range calculations
	PeerBufferPercentage = 0.5
	// MinRequiredAddresses is the minimum number of addresses required in a network range
	MinRequiredAddresses = 10
	// MinNetworkBits is the minimum prefix length for IPv4 network ranges (e.g., /29 gives 8 addresses, /28 gives 16)
	MinNetworkBitsIPv4 = 28
	// MinNetworkBitsIPv6 is the minimum prefix length for IPv6 network ranges
	MinNetworkBitsIPv6 = 120
	// MaxNetworkSizeIPv6 is the largest allowed IPv6 prefix (smallest number)
	MaxNetworkSizeIPv6      = 48
	disableAutoUpdate       = "disabled"
	autoUpdateLatestVersion = "latest"
)

// handler is a handler that handles the server.Account HTTP endpoints
type handler struct {
	accountManager     account.Manager
	settingsManager    settings.Manager
	permissionsManager permissions.Manager
}

func AddEndpoints(accountManager account.Manager, settingsManager settings.Manager, router *mux.Router, permissionsManager permissions.Manager) {
	accountsHandler := newHandler(accountManager, settingsManager, permissionsManager)
	router.HandleFunc("/accounts/{accountId}", permissionsManager.WithPermission(modules.Settings, operations.Update, accountsHandler.updateAccount)).Methods("PUT", "OPTIONS")
	router.HandleFunc("/accounts/{accountId}", permissionsManager.WithPermission(modules.Accounts, operations.Delete, accountsHandler.deleteAccount)).Methods("DELETE", "OPTIONS")
	router.HandleFunc("/accounts", permissionsManager.WithPermission(modules.Accounts, operations.Read, accountsHandler.getAllAccounts)).Methods("GET", "OPTIONS")
}

// newHandler creates a new handler HTTP handler
func newHandler(accountManager account.Manager, settingsManager settings.Manager, permissionsManager permissions.Manager) *handler {
	return &handler{
		accountManager:     accountManager,
		settingsManager:    settingsManager,
		permissionsManager: permissionsManager,
	}
}

func validateIPAddress(addr netip.Addr) error {
	if addr.IsLoopback() {
		return status.Errorf(status.InvalidArgument, "loopback address range not allowed")
	}

	if addr.IsMulticast() {
		return status.Errorf(status.InvalidArgument, "multicast address range not allowed")
	}

	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return status.Errorf(status.InvalidArgument, "link-local address range not allowed")
	}

	return nil
}

func validateMinimumSize(prefix netip.Prefix) error {
	addr := prefix.Addr()
	if addr.Is4() && prefix.Bits() > MinNetworkBitsIPv4 {
		return status.Errorf(status.InvalidArgument, "network range too small: minimum size is /%d for IPv4", MinNetworkBitsIPv4)
	}
	if addr.Is6() {
		if prefix.Bits() > MinNetworkBitsIPv6 {
			return status.Errorf(status.InvalidArgument, "network range too small: minimum size is /%d for IPv6", MinNetworkBitsIPv6)
		}
		if prefix.Bits() < MaxNetworkSizeIPv6 {
			return status.Errorf(status.InvalidArgument, "network range too large: maximum size is /%d for IPv6", MaxNetworkSizeIPv6)
		}
	}
	return nil
}

func (h *handler) parseAndValidateNetworkRange(ctx context.Context, accountID, userID, rangeStr string, requireV6 bool) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(rangeStr)
	if err != nil {
		return netip.Prefix{}, status.Errorf(status.InvalidArgument, "invalid CIDR format: %v", err)
	}
	prefix = prefix.Masked()
	if requireV6 && !prefix.Addr().Is6() {
		return netip.Prefix{}, status.Errorf(status.InvalidArgument, "network range must be an IPv6 address")
	}
	if !requireV6 && prefix.Addr().Is6() {
		return netip.Prefix{}, status.Errorf(status.InvalidArgument, "network range must be an IPv4 address")
	}
	if err := h.validateNetworkRange(ctx, accountID, userID, prefix); err != nil {
		return netip.Prefix{}, err
	}
	return prefix, nil
}

func (h *handler) validateNetworkRange(ctx context.Context, accountID, userID string, networkRange netip.Prefix) error {
	if !networkRange.IsValid() {
		return nil
	}

	if err := validateIPAddress(networkRange.Addr()); err != nil {
		return err
	}

	if err := validateMinimumSize(networkRange); err != nil {
		return err
	}

	return h.validateCapacity(ctx, accountID, userID, networkRange)
}

func (h *handler) validateCapacity(ctx context.Context, accountID, userID string, prefix netip.Prefix) error {
	peers, err := h.accountManager.GetPeers(ctx, accountID, userID, "", "", "", true)
	if err != nil {
		return status.Errorf(status.Internal, "get peer count: %v", err)
	}

	maxHosts := calculateMaxHosts(prefix)
	requiredAddresses := calculateRequiredAddresses(len(peers))

	if maxHosts < requiredAddresses {
		return status.Errorf(status.InvalidArgument,
			"network range too small: need at least %d addresses for %d peers + buffer, but range provides %d",
			requiredAddresses, len(peers), maxHosts)
	}

	return nil
}

func calculateMaxHosts(prefix netip.Prefix) int64 {
	hostBits := prefix.Addr().BitLen() - prefix.Bits()
	if hostBits >= 63 {
		return math.MaxInt64
	}

	maxHosts := int64(1) << hostBits
	if prefix.Addr().Is4() {
		maxHosts -= 3 // network, client DNS resolver and broadcast addresses
	}

	return maxHosts
}

func calculateRequiredAddresses(peerCount int) int64 {
	requiredAddresses := int64(peerCount) + int64(float64(peerCount)*PeerBufferPercentage)
	if requiredAddresses < MinRequiredAddresses {
		requiredAddresses = MinRequiredAddresses
	}
	return requiredAddresses
}

// getAllAccounts is HTTP GET handler that returns a list of accounts. Effectively returns just a single account.
func (h *handler) getAllAccounts(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) {
	if _, err := permissions.Require(r.Context(), h.permissionsManager, userAuth.AccountId, userAuth.UserId, modules.Settings, operations.Read); err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	meta, err := h.accountManager.GetAccountMeta(r.Context(), userAuth.AccountId, userAuth.UserId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	settings, err := h.settingsManager.GetSettings(r.Context(), userAuth.AccountId, userAuth.UserId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	onboarding, err := h.accountManager.GetAccountOnboarding(r.Context(), userAuth.AccountId, userAuth.UserId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	resp := toAccountResponse(userAuth.AccountId, settings, meta, onboarding)

	// Populate effective network ranges when settings don't have explicit overrides.
	if resp.Settings.NetworkRange == nil || resp.Settings.NetworkRangeV6 == nil {
		v4, v6, err := h.settingsManager.GetEffectiveNetworkRanges(r.Context(), userAuth.AccountId)
		if err != nil {
			log.WithContext(r.Context()).Warnf("get effective network ranges: %v", err)
		} else {
			if resp.Settings.NetworkRange == nil && v4.IsValid() {
				s := v4.String()
				resp.Settings.NetworkRange = &s
			}
			if resp.Settings.NetworkRangeV6 == nil && v6.IsValid() {
				s := v6.String()
				resp.Settings.NetworkRangeV6 = &s
			}
		}
	}

	util.WriteJSONObject(r.Context(), w, []*api.Account{resp})
}

func (h *handler) updateAccountRequestSettings(req api.PutApiAccountsAccountIdJSONRequestBody) (*types.Settings, error) {
	if req.Settings.PeerExposeEnabled && len(req.Settings.PeerExposeGroups) == 0 {
		return nil, status.Errorf(status.InvalidArgument, "peer expose requires at least one group")
	}

	returnSettings := &types.Settings{
		PeerLoginExpirationEnabled: req.Settings.PeerLoginExpirationEnabled,
		PeerLoginExpiration:        time.Duration(float64(time.Second.Nanoseconds()) * float64(req.Settings.PeerLoginExpiration)),
		RegularUsersViewBlocked:    req.Settings.RegularUsersViewBlocked,

		PeerInactivityExpirationEnabled: req.Settings.PeerInactivityExpirationEnabled,
		PeerInactivityExpiration:        time.Duration(float64(time.Second.Nanoseconds()) * float64(req.Settings.PeerInactivityExpiration)),

		PeerExposeEnabled: req.Settings.PeerExposeEnabled,
		PeerExposeGroups:  req.Settings.PeerExposeGroups,
	}

	if req.Settings.Extra != nil {
		returnSettings.Extra = &types.ExtraSettings{
			PeerApprovalEnabled:      req.Settings.Extra.PeerApprovalEnabled,
			UserApprovalRequired:     req.Settings.Extra.UserApprovalRequired,
			FlowEnabled:              req.Settings.Extra.NetworkTrafficLogsEnabled,
			FlowGroups:               req.Settings.Extra.NetworkTrafficLogsGroups,
			FlowPacketCounterEnabled: req.Settings.Extra.NetworkTrafficPacketCounterEnabled,
		}
		if req.Settings.Extra.UserEmailMappingEnabled != nil {
			returnSettings.Extra.UserEmailMappingEnabled = *req.Settings.Extra.UserEmailMappingEnabled
		}
	}

	if req.Settings.JwtGroupsEnabled != nil {
		returnSettings.JWTGroupsEnabled = *req.Settings.JwtGroupsEnabled
	}
	if req.Settings.GroupsPropagationEnabled != nil {
		returnSettings.GroupsPropagationEnabled = *req.Settings.GroupsPropagationEnabled
	}
	if req.Settings.JwtGroupsClaimName != nil {
		returnSettings.JWTGroupsClaimName = *req.Settings.JwtGroupsClaimName
	}
	if req.Settings.JwtAllowGroups != nil {
		returnSettings.JWTAllowGroups = *req.Settings.JwtAllowGroups
	}
	if req.Settings.RoutingPeerDnsResolutionEnabled != nil {
		returnSettings.RoutingPeerDNSResolutionEnabled = *req.Settings.RoutingPeerDnsResolutionEnabled
	}
	if req.Settings.DnsDomain != nil {
		returnSettings.DNSDomain = *req.Settings.DnsDomain
	}
	if req.Settings.LazyConnectionEnabled != nil {
		returnSettings.LazyConnectionEnabled = *req.Settings.LazyConnectionEnabled
	}
	if req.Settings.AutoUpdateVersion != nil {
		_, err := goversion.NewSemver(*req.Settings.AutoUpdateVersion)
		if *req.Settings.AutoUpdateVersion == autoUpdateLatestVersion ||
			*req.Settings.AutoUpdateVersion == disableAutoUpdate ||
			err == nil {
			returnSettings.AutoUpdateVersion = *req.Settings.AutoUpdateVersion
		} else if *req.Settings.AutoUpdateVersion != "" {
			return nil, fmt.Errorf("invalid AutoUpdateVersion")
		}
	}
	if req.Settings.AutoUpdateAlways != nil {
		returnSettings.AutoUpdateAlways = *req.Settings.AutoUpdateAlways
	}
	if req.Settings.LocalMfaEnabled != nil {
		returnSettings.LocalMfaEnabled = *req.Settings.LocalMfaEnabled
	}
	if req.Settings.Ipv6EnabledGroups != nil {
		returnSettings.IPv6EnabledGroups = *req.Settings.Ipv6EnabledGroups
	}
	if req.Settings.MetricsPushEnabled != nil {
		returnSettings.MetricsPushEnabled = *req.Settings.MetricsPushEnabled
	}
	if req.Settings.PqMlkemMode != nil {
		if !req.Settings.PqMlkemMode.Valid() {
			return nil, status.Errorf(status.InvalidArgument, "invalid pq_mlkem_mode %q", *req.Settings.PqMlkemMode)
		}
		returnSettings.PQMLKEMMode = types.PQMLKEMMode(*req.Settings.PqMlkemMode)
	}
	if req.Settings.PeerHostnameCollisionRejected != nil {
		returnSettings.PeerHostnameCollisionRejected = *req.Settings.PeerHostnameCollisionRejected
	}
	if req.Settings.PeerLoginSelectAccountEnabled != nil {
		returnSettings.PeerLoginSelectAccountEnabled = *req.Settings.PeerLoginSelectAccountEnabled
	}
	if req.Settings.AgentNetworkOnly != nil {
		returnSettings.AgentNetworkOnly = *req.Settings.AgentNetworkOnly
	}
	if req.Settings.SecurityKeySelfManagementEnabled != nil {
		returnSettings.SecurityKeySelfManagementEnabled = *req.Settings.SecurityKeySelfManagementEnabled
	}
	if req.Settings.DashboardFeatures != nil {
		returnSettings.DashboardFeatures = &types.DashboardFeatures{
			AgentNetwork: req.Settings.DashboardFeatures.AgentNetwork,
		}
	}

	if returnSettings.AgentNetworkOnly &&
		(returnSettings.DashboardFeatures == nil ||
			returnSettings.DashboardFeatures.AgentNetwork == nil ||
			!*returnSettings.DashboardFeatures.AgentNetwork) {
		return nil, status.Errorf(status.InvalidArgument, "agent network only mode requires dashboard_features.agent_network to be enabled")
	}

	return returnSettings, nil
}

// updateAccount is HTTP PUT handler that updates the provided account. Updates only account settings (server.Settings)
func (h *handler) updateAccount(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) {
	accountID := mux.Vars(r)["accountId"]
	if accountID != userAuth.AccountId {
		util.WriteError(r.Context(), status.Errorf(status.PermissionDenied, "account ID mismatch"), w)
		return
	}

	if _, err := permissions.Require(r.Context(), h.permissionsManager, accountID, userAuth.UserId, modules.Accounts, operations.Read); err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	var req api.PutApiAccountsAccountIdJSONRequestBody
	err := json.NewDecoder(r.Body).Decode(&req)
	if err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return
	}

	settings, err := h.updateAccountRequestSettings(req)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	if req.Settings.NetworkRange != nil && *req.Settings.NetworkRange != "" {
		prefix, err := h.parseAndValidateNetworkRange(r.Context(), accountID, userAuth.UserId, *req.Settings.NetworkRange, false)
		if err != nil {
			util.WriteError(r.Context(), err, w)
			return
		}
		settings.NetworkRange = prefix
	}

	if req.Settings.NetworkRangeV6 != nil && *req.Settings.NetworkRangeV6 != "" {
		prefix, err := h.parseAndValidateNetworkRange(r.Context(), accountID, userAuth.UserId, *req.Settings.NetworkRangeV6, true)
		if err != nil {
			util.WriteError(r.Context(), err, w)
			return
		}
		settings.NetworkRangeV6 = prefix
	}

	var onboarding *types.AccountOnboarding
	if req.Onboarding != nil {
		onboarding = &types.AccountOnboarding{
			OnboardingFlowPending: req.Onboarding.OnboardingFlowPending,
			SignupFormPending:     req.Onboarding.SignupFormPending,
		}
	}

	updatedOnboarding, err := h.accountManager.UpdateAccountOnboarding(r.Context(), accountID, userAuth.UserId, onboarding)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	updatedSettings, err := h.accountManager.UpdateAccountSettings(r.Context(), accountID, userAuth.UserId, settings)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	meta, err := h.accountManager.GetAccountMeta(r.Context(), accountID, userAuth.UserId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	resp := toAccountResponse(accountID, updatedSettings, meta, updatedOnboarding)

	util.WriteJSONObject(r.Context(), w, &resp)
}

// deleteAccount is a HTTP DELETE handler to delete an account
func (h *handler) deleteAccount(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) {
	accountID := mux.Vars(r)["accountId"]
	if accountID != userAuth.AccountId {
		util.WriteError(r.Context(), status.Errorf(status.PermissionDenied, "account ID mismatch"), w)
		return
	}

	err := h.accountManager.DeleteAccount(r.Context(), userAuth.AccountId, userAuth.UserId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	util.WriteJSONObject(r.Context(), w, util.EmptyObject{})
}

func toAccountResponse(accountID string, settings *types.Settings, meta *types.AccountMeta, onboarding *types.AccountOnboarding) *api.Account {
	jwtAllowGroups := settings.JWTAllowGroups
	if jwtAllowGroups == nil {
		jwtAllowGroups = []string{}
	}

	apiSettings := api.AccountSettings{
		PeerLoginExpiration:              int(settings.PeerLoginExpiration.Seconds()),
		PeerLoginExpirationEnabled:       settings.PeerLoginExpirationEnabled,
		PeerInactivityExpiration:         int(settings.PeerInactivityExpiration.Seconds()),
		PeerInactivityExpirationEnabled:  settings.PeerInactivityExpirationEnabled,
		GroupsPropagationEnabled:         &settings.GroupsPropagationEnabled,
		JwtGroupsEnabled:                 &settings.JWTGroupsEnabled,
		JwtGroupsClaimName:               &settings.JWTGroupsClaimName,
		JwtAllowGroups:                   &jwtAllowGroups,
		RegularUsersViewBlocked:          settings.RegularUsersViewBlocked,
		RoutingPeerDnsResolutionEnabled:  &settings.RoutingPeerDNSResolutionEnabled,
		PeerExposeEnabled:                settings.PeerExposeEnabled,
		PeerExposeGroups:                 settings.PeerExposeGroups,
		LazyConnectionEnabled:            &settings.LazyConnectionEnabled,
		DnsDomain:                        &settings.DNSDomain,
		AutoUpdateVersion:                &settings.AutoUpdateVersion,
		AutoUpdateAlways:                 &settings.AutoUpdateAlways,
		Ipv6EnabledGroups:                &settings.IPv6EnabledGroups,
		MetricsPushEnabled:               &settings.MetricsPushEnabled,
		PeerHostnameCollisionRejected:    &settings.PeerHostnameCollisionRejected,
		PeerLoginSelectAccountEnabled:    &settings.PeerLoginSelectAccountEnabled,
		AgentNetworkOnly:                 &settings.AgentNetworkOnly,
		EmbeddedIdpEnabled:               &settings.EmbeddedIdpEnabled,
		LocalAuthDisabled:                &settings.LocalAuthDisabled,
		LocalMfaEnabled:                  &settings.LocalMfaEnabled,
		PqMlkemMode:                      toAPIPQMLKEMMode(settings.PQMLKEMMode),
		SecurityKeySelfManagementEnabled: &settings.SecurityKeySelfManagementEnabled,
	}

	if settings.NetworkRange.IsValid() {
		networkRangeStr := settings.NetworkRange.String()
		apiSettings.NetworkRange = &networkRangeStr
	}
	if settings.NetworkRangeV6.IsValid() {
		networkRangeV6Str := settings.NetworkRangeV6.String()
		apiSettings.NetworkRangeV6 = &networkRangeV6Str
	}
	if settings.DashboardFeatures != nil {
		apiSettings.DashboardFeatures = &api.AccountDashboardFeatures{
			AgentNetwork: settings.DashboardFeatures.AgentNetwork,
		}
	}

	apiOnboarding := api.AccountOnboarding{
		OnboardingFlowPending: onboarding.OnboardingFlowPending,
		SignupFormPending:     onboarding.SignupFormPending,
	}

	if settings.Extra != nil {
		apiSettings.Extra = &api.AccountExtraSettings{
			PeerApprovalEnabled:                settings.Extra.PeerApprovalEnabled,
			UserApprovalRequired:               settings.Extra.UserApprovalRequired,
			NetworkTrafficLogsEnabled:          settings.Extra.FlowEnabled,
			NetworkTrafficLogsGroups:           settings.Extra.FlowGroups,
			NetworkTrafficPacketCounterEnabled: settings.Extra.FlowPacketCounterEnabled,
			UserEmailMappingEnabled:            &settings.Extra.UserEmailMappingEnabled,
		}
	}

	return &api.Account{
		Id:             accountID,
		Settings:       apiSettings,
		CreatedAt:      meta.CreatedAt,
		CreatedBy:      meta.CreatedBy,
		Domain:         meta.Domain,
		DomainCategory: meta.DomainCategory,
		Onboarding:     apiOnboarding,
	}
}

func toAPIPQMLKEMMode(mode types.PQMLKEMMode) *api.AccountSettingsPqMlkemMode {
	if mode == "" {
		mode = types.PQMLKEMModeOff
	}
	apiMode := api.AccountSettingsPqMlkemMode(mode)
	return &apiMode
}
