package types

import (
	"context"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	sharedtypes "github.com/netbirdio/netbird/shared/management/types"
)

// Type aliases for types relocated to shared/management/types so that the
// client-side compute path can depend on them

type FirewallRule = sharedtypes.FirewallRule

type NetworkMap = sharedtypes.NetworkMap

type PolicyTrafficActionType = sharedtypes.PolicyTrafficActionType
type PolicyRuleProtocolType = sharedtypes.PolicyRuleProtocolType
type RulePortRange = sharedtypes.RulePortRange

type ResourceType = sharedtypes.ResourceType

type RouteFirewallRule = sharedtypes.RouteFirewallRule

type NetworkMapComponents = sharedtypes.NetworkMapComponents

var EmptyNetworkMapComponents = sharedtypes.EmptyNetworkMapComponents

type AccountSettingsInfo = sharedtypes.AccountSettingsInfo

type GroupCompact = sharedtypes.GroupCompact
type NetworkMapComponentsCompact = sharedtypes.NetworkMapComponentsCompact

type LookupMap = sharedtypes.LookupMap

type VNCSessionPubKey = sharedtypes.VNCSessionPubKey

// Function forwarders preserve types.X(...) call sites that previously
// resolved to package-local funcs. Plain forwarders (not var aliases) keep
// the symbol immutable and allow the inliner to flatten the call.

func ParseRuleString(rule string) (PolicyRuleProtocolType, RulePortRange, error) {
	return sharedtypes.ParseRuleString(rule)
}

func PolicyRuleImpliesLegacySSH(rule *PolicyRule) bool {
	return nmdata.PolicyRuleImpliesLegacySSH(twinRule(rule))
}

func MergeWildcardUsers(dst map[string]map[string]struct{}, users map[string]struct{}) {
	sharedtypes.MergeWildcardUsers(dst, users)
}

// ExpandPortsAndRanges forwards to the shared twin-typed helper, converting the real types
// to nmdata twins at this boundary.

func ExpandPortsAndRanges(base FirewallRule, rule *PolicyRule, peer *nbpeer.Peer) []*FirewallRule {
	return sharedtypes.ExpandPortsAndRanges(base, twinRule(rule), twinPeer(peer))
}

func CalculateNetworkMapFromComponents(ctx context.Context, components *NetworkMapComponents) *NetworkMap {
	return sharedtypes.CalculateNetworkMapFromComponents(ctx, components)
}

const (
	FirewallRuleDirectionIN  = sharedtypes.FirewallRuleDirectionIN
	FirewallRuleDirectionOUT = sharedtypes.FirewallRuleDirectionOUT
)

const (
	AllowedIPsFormat   = sharedtypes.AllowedIPsFormat
	AllowedIPsV6Format = sharedtypes.AllowedIPsV6Format
)

const (
	ResourceTypePeer   = sharedtypes.ResourceTypePeer
	ResourceTypeDomain = sharedtypes.ResourceTypeDomain
	ResourceTypeHost   = sharedtypes.ResourceTypeHost
	ResourceTypeSubnet = sharedtypes.ResourceTypeSubnet
)

const (
	PolicyTrafficActionAccept = sharedtypes.PolicyTrafficActionAccept
	PolicyTrafficActionDrop   = sharedtypes.PolicyTrafficActionDrop
)

const (
	PolicyRuleProtocolALL        = sharedtypes.PolicyRuleProtocolALL
	PolicyRuleProtocolTCP        = sharedtypes.PolicyRuleProtocolTCP
	PolicyRuleProtocolUDP        = sharedtypes.PolicyRuleProtocolUDP
	PolicyRuleProtocolICMP       = sharedtypes.PolicyRuleProtocolICMP
	PolicyRuleProtocolNetbirdSSH = sharedtypes.PolicyRuleProtocolNetbirdSSH
	PolicyRuleProtocolNetbirdVNC = sharedtypes.PolicyRuleProtocolNetbirdVNC
)
