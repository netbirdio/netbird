package types

import (
	"net/netip"
	"slices"
	"time"

	"github.com/netbirdio/netbird/shared/management/networkmap"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// Settings represents Account settings structure that can be modified via API and Dashboard
type Settings struct {
	// PeerLoginExpirationEnabled globally enables or disables peer login expiration
	PeerLoginExpirationEnabled bool

	// PeerLoginExpiration is a setting that indicates when peer login expires.
	// Applies to all peers that have Peer.LoginExpirationEnabled set to true.
	PeerLoginExpiration time.Duration

	// PeerInactivityExpirationEnabled globally enables or disables peer inactivity expiration
	PeerInactivityExpirationEnabled bool

	// PeerInactivityExpiration is a setting that indicates when peer inactivity expires.
	// Applies to all peers that have Peer.PeerInactivityExpirationEnabled set to true.
	PeerInactivityExpiration time.Duration

	// RegularUsersViewBlocked allows to block regular users from viewing even their own peers and some UI elements
	RegularUsersViewBlocked bool

	// GroupsPropagationEnabled allows to propagate auto groups from the user to the peer
	GroupsPropagationEnabled bool

	// JWTGroupsEnabled allows extract groups from JWT claim, which name defined in the JWTGroupsClaimName
	// and add it to account groups.
	JWTGroupsEnabled bool

	// JWTGroupsClaimName from which we extract groups name to add it to account groups
	JWTGroupsClaimName string

	// JWTAllowGroups list of groups to which users are allowed access
	JWTAllowGroups []string `gorm:"serializer:json"`

	// RoutingPeerDNSResolutionEnabled enabled the DNS resolution on the routing peers
	RoutingPeerDNSResolutionEnabled bool

	// DNSDomain is the custom domain for that account
	DNSDomain string

	// NetworkRange is the custom network range for that account
	NetworkRange netip.Prefix `gorm:"serializer:json"`
	// NetworkRangeV6 is the custom IPv6 network range for that account
	NetworkRangeV6 netip.Prefix `gorm:"serializer:json"`

	// PeerExposeEnabled enables or disables peer-initiated service expose
	PeerExposeEnabled bool
	// PeerExposeGroups list of peer group IDs allowed to expose services
	PeerExposeGroups []string `gorm:"serializer:json"`

	// Extra is a dictionary of Account settings
	Extra *ExtraSettings `gorm:"embedded;embeddedPrefix:extra_"`

	// LazyConnectionEnabled indicates if the experimental feature is enabled or disabled
	LazyConnectionEnabled bool `gorm:"default:false"`

	// AutoUpdateVersion client auto-update version
	AutoUpdateVersion string `gorm:"default:'disabled'"`

	// AutoUpdateAlways when true, updates are installed automatically in the background;
	// when false, updates require user interaction from the UI
	AutoUpdateAlways bool `gorm:"default:false"`

	// IPv6EnabledGroups is the list of group IDs whose peers receive IPv6 overlay addresses.
	// Peers not in any of these groups will not be allocated an IPv6 address.
	// Empty list means IPv6 is disabled for the account.
	// For new accounts this defaults to the All group.
	IPv6EnabledGroups []string `gorm:"serializer:json"`

	// MetricsPushEnabled globally enables or disables client metrics push for the account
	MetricsPushEnabled bool `gorm:"default:false"`

	// PeerHostnameCollisionRejected rejects registering or renaming a peer to a hostname
	// already used by another peer of the account instead of suffixing it
	PeerHostnameCollisionRejected bool `gorm:"default:false"`

	// AgentNetworkOnly limits the dashboard to the Agent Network surface for this account.
	// Set for accounts created via netbird.ai signups; users can disable it later.
	AgentNetworkOnly bool `gorm:"default:false"`

	// PQMLKEMMode is the minimum ML-KEM post-quantum mode Management requires of peers
	// that support it. An empty value means PQMLKEMModeOff.
	PQMLKEMMode PQMLKEMMode `gorm:"column:pq_mlkem_mode;default:'off'"`

	// PQMLKEMGroups limits PQMLKEMMode to peers in these group IDs. Empty applies it to
	// every peer.
	PQMLKEMGroups []string `gorm:"column:pq_mlkem_groups;serializer:json"`

	// DashboardFeatures holds per-account dashboard section visibility overrides.
	// It serializes to a single JSON column so new sections can be added without
	// a schema change.
	DashboardFeatures *DashboardFeatures `gorm:"serializer:json"`

	// EmbeddedIdpEnabled indicates if the embedded identity provider is enabled.
	// This is a runtime-only field, not stored in the database.
	EmbeddedIdpEnabled bool `gorm:"-"`

	// LocalAuthDisabled indicates if local (email/password) authentication is disabled.
	// This is a runtime-only field, not stored in the database.
	LocalAuthDisabled bool `gorm:"-"`

	// LocalMfaEnabled indicates if TOTP MFA is enabled for local users.
	// Only applicable when the embedded IDP is enabled.
	LocalMfaEnabled bool
}

// Copy copies the Settings struct
func (s *Settings) Copy() *Settings {
	settings := &Settings{
		PeerLoginExpirationEnabled: s.PeerLoginExpirationEnabled,
		PeerLoginExpiration:        s.PeerLoginExpiration,
		JWTGroupsEnabled:           s.JWTGroupsEnabled,
		JWTGroupsClaimName:         s.JWTGroupsClaimName,
		GroupsPropagationEnabled:   s.GroupsPropagationEnabled,
		JWTAllowGroups:             s.JWTAllowGroups,
		RegularUsersViewBlocked:    s.RegularUsersViewBlocked,

		PeerInactivityExpirationEnabled: s.PeerInactivityExpirationEnabled,
		PeerInactivityExpiration:        s.PeerInactivityExpiration,

		RoutingPeerDNSResolutionEnabled: s.RoutingPeerDNSResolutionEnabled,
		PeerExposeEnabled:               s.PeerExposeEnabled,
		PeerExposeGroups:                slices.Clone(s.PeerExposeGroups),
		LazyConnectionEnabled:           s.LazyConnectionEnabled,
		DNSDomain:                       s.DNSDomain,
		NetworkRange:                    s.NetworkRange,
		NetworkRangeV6:                  s.NetworkRangeV6,
		AutoUpdateVersion:               s.AutoUpdateVersion,
		AutoUpdateAlways:                s.AutoUpdateAlways,
		IPv6EnabledGroups:               slices.Clone(s.IPv6EnabledGroups),
		MetricsPushEnabled:              s.MetricsPushEnabled,
		PeerHostnameCollisionRejected:   s.PeerHostnameCollisionRejected,
		AgentNetworkOnly:                s.AgentNetworkOnly,
		PQMLKEMMode:                     s.PQMLKEMMode,
		PQMLKEMGroups:                   slices.Clone(s.PQMLKEMGroups),
		EmbeddedIdpEnabled:              s.EmbeddedIdpEnabled,
		LocalAuthDisabled:               s.LocalAuthDisabled,
		LocalMfaEnabled:                 s.LocalMfaEnabled,
	}
	if s.Extra != nil {
		settings.Extra = s.Extra.Copy()
	}
	if s.DashboardFeatures != nil {
		settings.DashboardFeatures = s.DashboardFeatures.Copy()
	}
	return settings
}

// DashboardFeatures holds per-account dashboard section visibility overrides.
// Nil fields are unset and follow the default dashboard behavior; an explicit
// value forces that section shown or hidden for the account.
type DashboardFeatures struct {
	// AgentNetwork, when set, forces the Agent Network menu shown (true) or
	// hidden (false) regardless of the deployment feature flag.
	AgentNetwork *bool `json:"agent_network,omitempty"`
}

// Copy returns a deep copy of the DashboardFeatures struct.
func (d *DashboardFeatures) Copy() *DashboardFeatures {
	c := &DashboardFeatures{}
	if d.AgentNetwork != nil {
		v := *d.AgentNetwork
		c.AgentNetwork = &v
	}
	return c
}

type ExtraSettings struct {
	// PeerApprovalEnabled enables or disables the need for peers bo be approved by an administrator
	PeerApprovalEnabled bool

	// UserApprovalRequired enables or disables the need for users joining via domain matching to be approved by an administrator
	UserApprovalRequired bool

	// IntegratedValidator is the string enum for the integrated validator type
	IntegratedValidator string
	// IntegratedValidatorGroups list of group IDs to be used with integrated approval configurations
	IntegratedValidatorGroups []string `gorm:"serializer:json"`

	FlowEnabled              bool     `gorm:"-"`
	FlowGroups               []string `gorm:"-"`
	FlowPacketCounterEnabled bool     `gorm:"-"`
	FlowENCollectionEnabled  bool     `gorm:"-"`
	FlowDnsCollectionEnabled bool     `gorm:"-"`

	// UserEmailMappingEnabled opts in to resolving user IDs to emails in streamed
	// activity events and network traffic events.
	UserEmailMappingEnabled bool `gorm:"-"`
}

// Copy copies the ExtraSettings struct
func (e *ExtraSettings) Copy() *ExtraSettings {
	return &ExtraSettings{
		PeerApprovalEnabled:       e.PeerApprovalEnabled,
		UserApprovalRequired:      e.UserApprovalRequired,
		IntegratedValidatorGroups: slices.Clone(e.IntegratedValidatorGroups),
		IntegratedValidator:       e.IntegratedValidator,
		FlowEnabled:               e.FlowEnabled,
		FlowGroups:                slices.Clone(e.FlowGroups),
		FlowPacketCounterEnabled:  e.FlowPacketCounterEnabled,
		FlowENCollectionEnabled:   e.FlowENCollectionEnabled,
		FlowDnsCollectionEnabled:  e.FlowDnsCollectionEnabled,
		UserEmailMappingEnabled:   e.UserEmailMappingEnabled,
	}
}

// CopyIntegrationFieldsFrom overwrites the integration-owned fields, which are not
// persisted with the account settings, with the values from src.
func (e *ExtraSettings) CopyIntegrationFieldsFrom(src *ExtraSettings) {
	e.FlowEnabled = src.FlowEnabled
	e.FlowGroups = slices.Clone(src.FlowGroups)
	e.FlowPacketCounterEnabled = src.FlowPacketCounterEnabled
	e.FlowENCollectionEnabled = src.FlowENCollectionEnabled
	e.FlowDnsCollectionEnabled = src.FlowDnsCollectionEnabled
	e.UserEmailMappingEnabled = src.UserEmailMappingEnabled
}

// PQMLKEMMode is the minimum ML-KEM post-quantum mode Management requires of a peer.
// A peer runs the stricter of this mode and its local setting.
type PQMLKEMMode string

const (
	// PQMLKEMModeOff sets no requirement: the peer's local setting alone decides.
	PQMLKEMModeOff PQMLKEMMode = "off"
	// PQMLKEMModePermissive runs ML-KEM with peers that support it and connects classically to the others.
	PQMLKEMModePermissive PQMLKEMMode = "permissive"
	// PQMLKEMModeStrict blocks traffic to a peer until the ML-KEM key with it is established.
	PQMLKEMModeStrict PQMLKEMMode = "strict"
)

// IsValid reports whether m is a known mode. The empty mode is valid and means PQMLKEMModeOff.
func (m PQMLKEMMode) IsValid() bool {
	switch m {
	case "", PQMLKEMModeOff, PQMLKEMModePermissive, PQMLKEMModeStrict:
		return true
	default:
		return false
	}
}

// ProtoPQMLKEMMode returns the minimum ML-KEM mode peer has to run under the account mode. A peer
// without PeerCapabilityPQMLKEM gets none, and an embedded proxy peer at most permissive, because
// strict would block it from every peer that does not run ML-KEM.
func ProtoPQMLKEMMode(peer *nmdata.Peer, mode PQMLKEMMode) proto.PQMLKEMMode {
	if !peer.HasCapability(nmdata.PeerCapabilityPQMLKEM) {
		return proto.PQMLKEMMode_PQMLKEMModeUnspecified
	}
	switch mode {
	case PQMLKEMModeStrict:
		if peer.ProxyMeta.Embedded {
			return proto.PQMLKEMMode_PQMLKEMModePermissive
		}
		return proto.PQMLKEMMode_PQMLKEMModeStrict
	case PQMLKEMModePermissive:
		return proto.PQMLKEMMode_PQMLKEMModePermissive
	default:
		return proto.PQMLKEMMode_PQMLKEMModeUnspecified
	}
}

// RunningPQMLKEMMode returns the ML-KEM mode peer runs: the stricter of its local setting and the
// mode the account requires of it. A peer without PeerCapabilityPQMLKEM runs none.
func RunningPQMLKEMMode(peer *nmdata.Peer, mode PQMLKEMMode) proto.PQMLKEMMode {
	if !peer.HasCapability(nmdata.PeerCapabilityPQMLKEM) {
		return proto.PQMLKEMMode_PQMLKEMModeUnspecified
	}
	local := proto.PQMLKEMMode_PQMLKEMModeUnspecified
	switch {
	case peer.Meta.Flags.PQMLKEMStrict:
		local = proto.PQMLKEMMode_PQMLKEMModeStrict
	case peer.Meta.Flags.PQMLKEMEnabled:
		local = proto.PQMLKEMMode_PQMLKEMModePermissive
	}
	return max(local, ProtoPQMLKEMMode(peer, mode))
}

// PQMLKEMModeForPeer returns the account mode that applies to a peer in peerGroups: mode when
// groups is empty or shares a group with peerGroups, PQMLKEMModeOff otherwise.
func PQMLKEMModeForPeer(mode PQMLKEMMode, groups, peerGroups []string) PQMLKEMMode {
	if len(groups) == 0 {
		return mode
	}
	for _, groupID := range peerGroups {
		if slices.Contains(groups, groupID) {
			return mode
		}
	}
	return PQMLKEMModeOff
}

// SetRunningPQMLKEMModes sets PQMLKEMMode on every peer of data to the mode it runs under the
// account's mode, so remote peer configs carry it.
func SetRunningPQMLKEMModes(data *networkmap.NetworkMapData) {
	var mode PQMLKEMMode
	var scoped map[string]struct{}
	if data.AccountSettings != nil {
		mode = PQMLKEMMode(data.AccountSettings.PQMLKEMMode)
		scoped = pqMLKEMScopedPeers(data.AccountSettings.PQMLKEMGroups, data.Groups)
	}
	for peerID, peer := range data.Peers {
		if peer == nil {
			continue
		}
		peerMode := mode
		if _, ok := scoped[peerID]; scoped != nil && !ok {
			peerMode = PQMLKEMModeOff
		}
		peer.PQMLKEMMode = int32(RunningPQMLKEMMode(peer, peerMode))
	}
}

// pqMLKEMScopedPeers returns the IDs of the peers in groups, or nil when groups is empty and the
// account mode applies to every peer.
func pqMLKEMScopedPeers(groups []string, accountGroups map[string]*nmdata.Group) map[string]struct{} {
	if len(groups) == 0 {
		return nil
	}
	scoped := make(map[string]struct{})
	for _, groupID := range groups {
		group := accountGroups[groupID]
		if group == nil {
			continue
		}
		for _, peerID := range group.Peers {
			scoped[peerID] = struct{}{}
		}
	}
	return scoped
}
