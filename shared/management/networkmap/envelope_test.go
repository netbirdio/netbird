package networkmap_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	goproto "google.golang.org/protobuf/proto"

	mgmtgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	"github.com/netbirdio/netbird/management/server/types"
	nbnetworkmap "github.com/netbirdio/netbird/shared/management/networkmap"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/shared/management/proto"
	sharedtypes "github.com/netbirdio/netbird/shared/management/types"
)

// TestEnvelopeToNetworkMap_RoundTrip exercises the full client-side pipeline:
// build a small components struct, encode an envelope, marshal/unmarshal the
// wire bytes, decode back via EnvelopeToNetworkMap, and verify the result is
// non-empty and consistent.
func TestEnvelopeToNetworkMap_RoundTrip(t *testing.T) {
	c, localPeerKey := buildSmokeComponents(t)

	envelope := mgmtgrpc.EncodeNetworkMapEnvelope(mgmtgrpc.ComponentsEnvelopeInput{
		Components: c,
		DNSDomain:  "netbird.cloud",
	})

	wire, err := goproto.Marshal(envelope)
	require.NoError(t, err, "marshal envelope")

	var decoded proto.NetworkMapEnvelope
	require.NoError(t, goproto.Unmarshal(wire, &decoded), "unmarshal envelope")

	result, err := nbnetworkmap.EnvelopeToNetworkMap(context.Background(), &decoded, localPeerKey, "netbird.cloud", false)
	require.NoError(t, err, "EnvelopeToNetworkMap")
	require.NotNil(t, result)
	require.NotNil(t, result.NetworkMap, "decoded NetworkMap must be non-nil")
	require.NotNil(t, result.Components, "Components must be retained for future delta updates")
	require.NotNil(t, result.Components.AccountSettings)
	require.NotEmpty(t, result.NetworkMap.RemotePeers, "two-peer allow policy should produce one remote peer")
	require.NotEmpty(t, result.NetworkMap.FirewallRules, "two-peer allow policy should produce firewall rules")
}

// TestCalculate_FirewallRuleProtocol_NeverNetbirdSSH guards against the
// scenario where a rule with Protocol=NetbirdSSH leaks the enum value into
// proto.FirewallRule.Protocol. Calculate() must rewrite NetbirdSSH → TCP
// before forming firewall rules. Without that rewrite, agents fall into
// UNKNOWN-protocol handling, which on some platforms downgrades to
// allow-all — a real security regression.
func TestCalculate_FirewallRuleProtocol_NeverNetbirdSSH(t *testing.T) {
	c, localPeerKey := buildSmokeComponents(t)
	// Replace the smoke policy with a NetbirdSSH-protocol allow.
	c.Policies = []*nmdata.Policy{{
		ID: "pol-ssh", PublicID: "2", Enabled: true,
		Rules: []*nmdata.PolicyRule{{
			ID:            "rule-ssh",
			Enabled:       true,
			Action:        string(types.PolicyTrafficActionAccept),
			Protocol:      string(types.PolicyRuleProtocolNetbirdSSH),
			Bidirectional: true,
			Sources:       []string{"group-all"},
			Destinations:  []string{"group-all"},
		}},
	}}

	envelope := mgmtgrpc.EncodeNetworkMapEnvelope(mgmtgrpc.ComponentsEnvelopeInput{
		Components: c,
		DNSDomain:  "netbird.cloud",
	})
	wire, err := goproto.Marshal(envelope)
	require.NoError(t, err)
	var decoded proto.NetworkMapEnvelope
	require.NoError(t, goproto.Unmarshal(wire, &decoded))

	result, err := nbnetworkmap.EnvelopeToNetworkMap(context.Background(), &decoded, localPeerKey, "netbird.cloud", false)
	require.NoError(t, err)
	require.NotEmpty(t, result.NetworkMap.FirewallRules, "ssh policy should produce firewall rules")
	for i, fr := range result.NetworkMap.FirewallRules {
		require.NotEqualf(t, proto.RuleProtocol_NETBIRD_SSH, fr.Protocol,
			"FirewallRules[%d].Protocol must be the rewritten TCP, not NETBIRD_SSH", i)
	}
}

// A netbird-vnc policy must survive the components round trip and come out as
// VncAuth on the client side. The daemon's VNC authorizer reads only that
// field, so a components-path peer without it refuses every VNC connection —
// the feature would be silently dead for capability-advertising peers while
// working fine on the legacy path.
func TestEnvelopeToNetworkMap_VNCPolicyProducesVncAuth(t *testing.T) {
	c, localPeerKey := buildSmokeComponents(t)
	c.GroupIDToUserIDs = map[string][]string{"1": {"user-1"}}
	c.Policies = []*nmdata.Policy{{
		ID: "pol-vnc", PublicID: "2", Enabled: true,
		Rules: []*nmdata.PolicyRule{{
			ID:                 "rule-vnc",
			Enabled:            true,
			Action:             string(types.PolicyTrafficActionAccept),
			Protocol:           string(types.PolicyRuleProtocolNetbirdVNC),
			Bidirectional:      true,
			Sources:            []string{"group-all"},
			Destinations:       []string{"group-all"},
			AuthorizedUser:     "user-1",
			SessionPubKey:      base64.StdEncoding.EncodeToString(make([]byte, 32)),
			SessionDisplayName: "Alice",
		}},
	}}

	result := roundTripComponents(t, c, localPeerKey)

	require.NotNil(t, result.NetworkMap.VncAuth, "netbird-vnc policy must produce VncAuth")
	require.NotEmpty(t, result.NetworkMap.VncAuth.AuthorizedUsers, "authorized users must survive the round trip")
	require.Len(t, result.NetworkMap.VncAuth.SessionPubKeys, 1, "the session pubkey must survive the round trip")
	pk := result.NetworkMap.VncAuth.SessionPubKeys[0]
	require.Len(t, pk.PubKey, 32, "pubkey must be decoded to raw 32 bytes")
	require.NotEmpty(t, pk.UserIdHash, "user id must be hashed for the authorizer")
	require.Equal(t, "Alice", pk.DisplayName)

	// The VNC marker protocol must not reach the firewall rules, for the same
	// reason NetbirdSSH must not: agents fall into UNKNOWN-protocol handling.
	// And the rewrite must stay scoped to the VNC port: a portless netbird-vnc
	// rule that degraded into plain TCP would open every port on the peer.
	// Requiring rules at all is what keeps the loop from passing vacuously.
	require.NotEmpty(t, result.NetworkMap.FirewallRules, "a netbird-vnc policy must produce firewall rules")
	wantPort := strconv.Itoa(sharedtypes.VNCInternalPort)
	for i, fr := range result.NetworkMap.FirewallRules {
		require.Equalf(t, proto.RuleProtocol_TCP, fr.Protocol,
			"FirewallRules[%d].Protocol must be the rewritten TCP, not NETBIRD_VNC", i)
		require.Equalf(t, wantPort, firewallRulePort(fr),
			"FirewallRules[%d] must be scoped to the VNC port", i)
	}
}

// firewallRulePort returns the single port a firewall rule opens, from either
// the legacy Port field or a single-port PortInfo, or "" when it opens a range
// or every port.
func firewallRulePort(fr *proto.FirewallRule) string {
	if fr.Port != "" {
		return fr.Port
	}
	if p, ok := fr.GetPortInfo().GetPortSelection().(*proto.PortInfo_Port); ok {
		return strconv.FormatUint(uint64(p.Port), 10)
	}
	return ""
}

// A policy that authorizes nothing VNC-related must leave VncAuth unset, so the
// authorizer keeps refusing rather than being handed an empty allow-list to
// interpret.
func TestEnvelopeToNetworkMap_NoVNCPolicyLeavesVncAuthUnset(t *testing.T) {
	c, localPeerKey := buildSmokeComponents(t)
	result := roundTripComponents(t, c, localPeerKey)
	require.Nil(t, result.NetworkMap.VncAuth, "a non-VNC policy set must not produce VncAuth")
}

// roundTripComponents encodes c as an envelope, pushes it through the wire, and
// decodes it the way a client does.
func roundTripComponents(t *testing.T, c *types.NetworkMapComponents, localPeerKey string) *nbnetworkmap.EnvelopeResult {
	t.Helper()
	envelope := mgmtgrpc.EncodeNetworkMapEnvelope(mgmtgrpc.ComponentsEnvelopeInput{
		Components: c,
		DNSDomain:  "netbird.cloud",
	})
	wire, err := goproto.Marshal(envelope)
	require.NoError(t, err, "marshal envelope")
	var decoded proto.NetworkMapEnvelope
	require.NoError(t, goproto.Unmarshal(wire, &decoded), "unmarshal envelope")

	result, err := nbnetworkmap.EnvelopeToNetworkMap(context.Background(), &decoded, localPeerKey, "netbird.cloud", false)
	require.NoError(t, err, "EnvelopeToNetworkMap")
	require.NotNil(t, result)
	require.NotNil(t, result.NetworkMap)
	return result
}

func TestEnvelopeToNetworkMap_NilEnvelope(t *testing.T) {
	_, err := nbnetworkmap.EnvelopeToNetworkMap(context.Background(), nil, "key", "netbird.cloud", false)
	require.Error(t, err, "nil envelope must produce an error rather than panic")
}

func TestEnvelopeToNetworkMap_FullPayloadMissing(t *testing.T) {
	env := &proto.NetworkMapEnvelope{}
	_, err := nbnetworkmap.EnvelopeToNetworkMap(context.Background(), env, "key", "netbird.cloud", false)
	require.Error(t, err, "envelope with no Full payload must produce an error")
}

// TestDecodeEnvelope_MalformedWgKeyPeerSkipped feeds an envelope where one
// peer has a wg_pub_key that is not 32 bytes long. The decoder must skip
// that peer (keeping the rest of the snapshot usable) instead of aborting
// the whole sync — mirrors legacy behaviour that tolerates an occasional
// bad row.
func TestDecodeEnvelope_MalformedWgKeyPeerSkipped(t *testing.T) {
	c, localPeerKey := buildSmokeComponents(t)
	envelope := mgmtgrpc.EncodeNetworkMapEnvelope(mgmtgrpc.ComponentsEnvelopeInput{
		Components: c,
		DNSDomain:  "netbird.cloud",
	})
	require.NotNil(t, envelope.GetFull())

	full := envelope.GetFull()
	require.Len(t, full.Peers, 2, "smoke fixture should have two peers")

	// Truncate the second peer's wg_pub_key so it fails the length gate.
	for _, p := range full.Peers {
		if base64.StdEncoding.EncodeToString(p.WgPubKey) != localPeerKey {
			p.WgPubKey = p.WgPubKey[:31]
		}
	}

	wire, err := goproto.Marshal(envelope)
	require.NoError(t, err, "marshal envelope")
	var decoded proto.NetworkMapEnvelope
	require.NoError(t, goproto.Unmarshal(wire, &decoded), "unmarshal envelope")

	result, err := nbnetworkmap.EnvelopeToNetworkMap(context.Background(), &decoded, localPeerKey, "netbird.cloud", false)
	require.NoError(t, err, "EnvelopeToNetworkMap must tolerate one bad peer key")
	require.NotNil(t, result)
	require.NotNil(t, result.Components)
	require.Len(t, result.Components.Peers, 1, "the well-formed peer survives, the malformed one is dropped")
}

// TestEnvelopeToNetworkMap_LoginExpiredFlagPeerIsOffline checks that a peer
// carrying only the persisted login-expired flag, with the account's login
// expiration disabled, survives the wire and is listed offline by the
// receiving peer's local Calculate.
func TestEnvelopeToNetworkMap_LoginExpiredFlagPeerIsOffline(t *testing.T) {
	c, localPeerKey := buildSmokeComponents(t)
	c.Peers["peer-B"].StatusLoginExpired = true
	expiredKey := c.Peers["peer-B"].Key

	envelope := mgmtgrpc.EncodeNetworkMapEnvelope(mgmtgrpc.ComponentsEnvelopeInput{
		Components: c,
		DNSDomain:  "netbird.cloud",
	})
	wire, err := goproto.Marshal(envelope)
	require.NoError(t, err)
	var decoded proto.NetworkMapEnvelope
	require.NoError(t, goproto.Unmarshal(wire, &decoded))

	result, err := nbnetworkmap.EnvelopeToNetworkMap(context.Background(), &decoded, localPeerKey, "netbird.cloud", false)
	require.NoError(t, err)

	require.Len(t, result.NetworkMap.OfflinePeers, 1)
	assert.Equal(t, expiredKey, result.NetworkMap.OfflinePeers[0].WgPubKey)
	assert.Empty(t, result.NetworkMap.RemotePeers, "the flagged peer must not be connectable")
}

func TestEnvelopeToNetworkMap_CarriesRemotePeerPQMLKEMMode(t *testing.T) {
	c, localPeerKey := buildSmokeComponents(t)
	c.Peers["peer-B"].PQMLKEMMode = int32(proto.PQMLKEMMode_PQMLKEMModeStrict)
	strictKey := c.Peers["peer-B"].Key

	envelope := mgmtgrpc.EncodeNetworkMapEnvelope(mgmtgrpc.ComponentsEnvelopeInput{
		Components: c,
		DNSDomain:  "netbird.cloud",
	})
	wire, err := goproto.Marshal(envelope)
	require.NoError(t, err)
	var decoded proto.NetworkMapEnvelope
	require.NoError(t, goproto.Unmarshal(wire, &decoded))

	result, err := nbnetworkmap.EnvelopeToNetworkMap(context.Background(), &decoded, localPeerKey, "netbird.cloud", false)
	require.NoError(t, err)

	modes := map[string]proto.PQMLKEMMode{}
	for _, rp := range result.NetworkMap.RemotePeers {
		modes[rp.WgPubKey] = rp.PqMlkemMode
	}
	require.Contains(t, modes, strictKey)
	for key, mode := range modes {
		if key == strictKey {
			assert.Equal(t, proto.PQMLKEMMode_PQMLKEMModeStrict, mode)
		} else {
			assert.Equal(t, proto.PQMLKEMMode_PQMLKEMModeUnspecified, mode, "peer %s runs no ML-KEM", key)
		}
	}
}

func TestEnvelopeToNetworkMap_CarriesRemotePeerSignalMessageVersion(t *testing.T) {
	c, localPeerKey := buildSmokeComponents(t)
	c.Peers["peer-B"].Meta.SignalMessageVersion = 1
	upgradedKey := c.Peers["peer-B"].Key

	envelope := mgmtgrpc.EncodeNetworkMapEnvelope(mgmtgrpc.ComponentsEnvelopeInput{
		Components: c,
		DNSDomain:  "netbird.cloud",
	})
	wire, err := goproto.Marshal(envelope)
	require.NoError(t, err)
	var decoded proto.NetworkMapEnvelope
	require.NoError(t, goproto.Unmarshal(wire, &decoded))

	result, err := nbnetworkmap.EnvelopeToNetworkMap(context.Background(), &decoded, localPeerKey, "netbird.cloud", false)
	require.NoError(t, err)

	versions := map[string]int32{}
	for _, rp := range result.NetworkMap.RemotePeers {
		versions[rp.WgPubKey] = rp.GetSignalMessageVersion()
	}
	require.Contains(t, versions, upgradedKey)
	for key, version := range versions {
		if key == upgradedKey {
			assert.Equal(t, int32(1), version, "the upgraded peer's version must survive the envelope")
		} else {
			assert.Equal(t, int32(0), version, "peer %s reported no version", key)
		}
	}
}

// TestEnvelopeRoundTrip_AllGroupShortCircuitParity reproduces prod accounts
// with several groups literally named "All" where the "All"-named group does
// not contain every peer. Server-side Calculate short-circuits destination
// expansion at the first group named "All" (getUniquePeerIDsFromGroupsIDs),
// ignoring the remaining destination groups. The wire must preserve enough
// group identity for the decoded components to short-circuit identically —
// otherwise the client unions all destination groups and emits extra
// firewall rules the server never produced.
func TestEnvelopeRoundTrip_AllGroupShortCircuitParity(t *testing.T) {
	ctx := context.Background()

	peers := map[string]*nmdata.Peer{}
	for i, id := range []string{"peer-T", "peer-S", "peer-ALL", "peer-O"} {
		peers[id] = &nmdata.Peer{
			ID:       id,
			Key:      randomWgKey(t),
			IP:       netip.AddrFrom4([4]byte{100, 64, 0, byte(i + 1)}),
			DNSLabel: id,
			Meta:     nmdata.PeerSystemMeta{WtVersion: "0.40.0"},
		}
	}

	c := &types.NetworkMapComponents{
		PeerID: "peer-T",
		Network: &nmdata.Network{
			Identifier: "net-all-groups",
			Net:        net.IPNet{IP: net.IP{100, 64, 0, 0}, Mask: net.CIDRMask(10, 32)},
			Serial:     1,
		},
		AccountSettings: &nmdata.AccountSettingsInfo{},
		DNSSettings:     &nmdata.DNSSettings{},
		Peers:           peers,
		Groups: map[string]*nmdata.Group{
			"g-src": {PublicID: "1", Name: "staff", Peers: []string{"peer-T", "peer-S"}},
			"g-all": {PublicID: "2", Name: "All", Peers: []string{"peer-ALL"}},
			"g-two": {PublicID: "3", Name: "second", Peers: []string{"peer-T", "peer-O"}},
		},
		Policies: []*nmdata.Policy{{
			ID: "pol-multi-dest", PublicID: "10", Enabled: true,
			Rules: []*nmdata.PolicyRule{{
				ID:           "rule-multi-dest",
				Enabled:      true,
				Action:       string(types.PolicyTrafficActionAccept),
				Protocol:     string(types.PolicyRuleProtocolALL),
				Sources:      []string{"g-src"},
				Destinations: []string{"g-all", "g-two"},
			}},
		}},
	}

	serverNM := c.Calculate(ctx)
	require.NotNil(t, serverNM)

	envelope := mgmtgrpc.EncodeNetworkMapEnvelope(mgmtgrpc.ComponentsEnvelopeInput{
		Components: c,
		DNSDomain:  "netbird.cloud",
	})
	wire, err := goproto.Marshal(envelope)
	require.NoError(t, err, "marshal envelope")
	var decodedEnv proto.NetworkMapEnvelope
	require.NoError(t, goproto.Unmarshal(wire, &decodedEnv), "unmarshal envelope")

	result, err := nbnetworkmap.EnvelopeToNetworkMap(ctx, &decodedEnv, peers["peer-T"].Key, "netbird.cloud", false)
	require.NoError(t, err, "EnvelopeToNetworkMap")
	clientNM := result.NetworkMap

	serverRules := make([]string, 0, len(serverNM.FirewallRules))
	for _, r := range serverNM.FirewallRules {
		serverRules = append(serverRules, fmt.Sprintf("%s/%d", r.PeerIP, r.Direction))
	}
	clientRules := make([]string, 0, len(clientNM.FirewallRules))
	for _, r := range clientNM.FirewallRules {
		clientRules = append(clientRules, fmt.Sprintf("%s/%d", r.PeerIP, r.Direction)) //nolint:staticcheck
	}
	require.ElementsMatch(t, serverRules, clientRules,
		"client-side Calculate must expand destination groups exactly like the server")

	serverPeers := make([]string, 0, len(serverNM.Peers))
	for _, p := range serverNM.Peers {
		serverPeers = append(serverPeers, p.Key)
	}
	clientPeers := make([]string, 0, len(clientNM.RemotePeers))
	for _, p := range clientNM.RemotePeers {
		clientPeers = append(clientPeers, p.WgPubKey)
	}
	require.ElementsMatch(t, serverPeers, clientPeers,
		"client-side Calculate must connect the same remote peers as the server")
}

// TestEnvelopeToNetworkMap_EmptyComponents covers the graceful-degrade path
// the server takes for a peer that is missing from the account or absent from
// the validated-peers map. The legacy server short-circuited before
// Calculate() and shipped a NetworkMap carrying only the account Network; the
// components path runs Calculate() on the client instead, so the envelope must
// carry Network or the client panics dereferencing a nil *types.Network.
func TestEnvelopeToNetworkMap_EmptyComponents(t *testing.T) {
	localPeerKey := randomWgKey(t)
	c := types.EmptyNetworkMapComponents(&types.NetworkMapComponents{
		PeerID: "peer-A",
		Network: &nmdata.Network{
			Identifier: "net-empty",
			Net:        net.IPNet{IP: net.IP{100, 64, 0, 0}, Mask: net.CIDRMask(10, 32)},
			Serial:     7,
		},
		Peers: map[string]*nmdata.Peer{
			"peer-A": {ID: "peer-A", Key: localPeerKey, IP: netip.AddrFrom4([4]byte{100, 64, 0, 1})},
		},
	})

	envelope := mgmtgrpc.EncodeNetworkMapEnvelope(mgmtgrpc.ComponentsEnvelopeInput{
		Peer:       &nmdata.Peer{ID: "peer-A", Key: localPeerKey, IP: netip.AddrFrom4([4]byte{100, 64, 0, 1})},
		Components: c,
		DNSDomain:  "netbird.cloud",
	})
	require.NotNil(t, envelope.GetFull().Network, "empty envelope must carry the account Network")

	wire, err := goproto.Marshal(envelope)
	require.NoError(t, err, "marshal envelope")
	var decoded proto.NetworkMapEnvelope
	require.NoError(t, goproto.Unmarshal(wire, &decoded), "unmarshal envelope")

	result, err := nbnetworkmap.EnvelopeToNetworkMap(context.Background(), &decoded, localPeerKey, "netbird.cloud", false)
	require.NoError(t, err, "EnvelopeToNetworkMap must degrade gracefully on empty components")
	require.Equal(t, uint64(7), result.NetworkMap.Serial)
	require.Empty(t, result.NetworkMap.RemotePeers, "unvalidated peer connects to nobody")
}

// TestEnvelopeToNetworkMap_MissingNetwork simulates a server that omits
// AccountNetwork from the envelope. Clients must degrade rather than panic, so
// they survive talking to a management server that predates the encoder fix.
func TestEnvelopeToNetworkMap_MissingNetwork(t *testing.T) {
	c, localPeerKey := buildSmokeComponents(t)

	envelope := mgmtgrpc.EncodeNetworkMapEnvelope(mgmtgrpc.ComponentsEnvelopeInput{
		Components: c,
		DNSDomain:  "netbird.cloud",
	})
	envelope.GetFull().Network = nil

	wire, err := goproto.Marshal(envelope)
	require.NoError(t, err, "marshal envelope")
	var decoded proto.NetworkMapEnvelope
	require.NoError(t, goproto.Unmarshal(wire, &decoded), "unmarshal envelope")

	result, err := nbnetworkmap.EnvelopeToNetworkMap(context.Background(), &decoded, localPeerKey, "netbird.cloud", false)
	require.NoError(t, err, "a missing AccountNetwork must not panic the client")
	require.NotNil(t, result.Components.Network)
	require.NotEmpty(t, result.NetworkMap.RemotePeers, "the rest of the snapshot stays usable")
}

// buildSmokeComponents returns a minimal NetworkMapComponents (2 peers, 1
// group, 1 allow policy) plus the receiving peer's WG public key. Sufficient
// to validate the encode → marshal → decode → Calculate pipeline produces
// non-empty output.
func buildSmokeComponents(t *testing.T) (*types.NetworkMapComponents, string) {
	t.Helper()

	peerAKey := randomWgKey(t)
	peerBKey := randomWgKey(t)

	peerA := &nmdata.Peer{
		ID:       "peer-A",
		Key:      peerAKey,
		IP:       netip.AddrFrom4([4]byte{100, 64, 0, 1}),
		DNSLabel: "peerA",
		Meta:     nmdata.PeerSystemMeta{WtVersion: "0.40.0"},
	}
	peerB := &nmdata.Peer{
		ID:       "peer-B",
		Key:      peerBKey,
		IP:       netip.AddrFrom4([4]byte{100, 64, 0, 2}),
		DNSLabel: "peerB",
		Meta:     nmdata.PeerSystemMeta{WtVersion: "0.40.0"},
	}

	group := &nmdata.Group{
		PublicID: "1", Name: "All",
		Peers: []string{"peer-A", "peer-B"},
	}

	policy := &nmdata.Policy{
		ID: "pol-allow", PublicID: "1", Enabled: true,
		Rules: []*nmdata.PolicyRule{{
			ID:            "rule-allow",
			Enabled:       true,
			Action:        string(types.PolicyTrafficActionAccept),
			Protocol:      string(types.PolicyRuleProtocolALL),
			Bidirectional: true,
			Sources:       []string{"group-all"},
			Destinations:  []string{"group-all"},
		}},
	}

	c := &types.NetworkMapComponents{
		PeerID: "peer-A",
		Network: &nmdata.Network{
			Identifier: "net-smoke",
			Net:        net.IPNet{IP: net.IP{100, 64, 0, 0}, Mask: net.CIDRMask(10, 32)},
			Serial:     1,
		},
		AccountSettings: &nmdata.AccountSettingsInfo{},
		DNSSettings:     &nmdata.DNSSettings{},
		Peers: map[string]*nmdata.Peer{
			"peer-A": peerA,
			"peer-B": peerB,
		},
		Groups: map[string]*nmdata.Group{
			"group-all": group,
		},
		Policies: []*nmdata.Policy{policy},
	}
	return c, peerAKey
}

func randomWgKey(t *testing.T) string {
	t.Helper()
	var raw [32]byte
	_, err := rand.Read(raw[:])
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(raw[:])
}

// TestEnvelopeToNetworkMap_SkipRouteFirewallRules covers the flag end to end,
// through the envelope rather than by poking Calculate directly. The
// RoutesFirewallRulesIsEmpty derivation is the part that matters: the client's
// legacy-management probe reads an empty rule list together with that bit, so
// skipping the rules must set it rather than leave it false.
func TestEnvelopeToNetworkMap_SkipRouteFirewallRules(t *testing.T) {
	ctx := context.Background()
	c, routerKey := buildRoutedResourceComponents(t)

	envelope := mgmtgrpc.EncodeNetworkMapEnvelope(mgmtgrpc.ComponentsEnvelopeInput{
		Components: c,
		DNSDomain:  "netbird.cloud",
	})
	wire, err := goproto.Marshal(envelope)
	require.NoError(t, err, "marshal envelope")
	var decoded proto.NetworkMapEnvelope
	require.NoError(t, goproto.Unmarshal(wire, &decoded), "unmarshal envelope")

	full, err := nbnetworkmap.EnvelopeToNetworkMap(ctx, &decoded, routerKey, "netbird.cloud", false)
	require.NoError(t, err, "EnvelopeToNetworkMap without skip")
	require.NotEmpty(t, full.NetworkMap.RoutesFirewallRules,
		"baseline: the router peer must receive route firewall rules")
	require.False(t, full.NetworkMap.RoutesFirewallRulesIsEmpty,
		"baseline: the empty bit must be false when rules are present")

	var decodedSkip proto.NetworkMapEnvelope
	require.NoError(t, goproto.Unmarshal(wire, &decodedSkip), "unmarshal envelope")
	skipped, err := nbnetworkmap.EnvelopeToNetworkMap(ctx, &decodedSkip, routerKey, "netbird.cloud", true)
	require.NoError(t, err, "EnvelopeToNetworkMap with skip")

	assert.Empty(t, skipped.NetworkMap.RoutesFirewallRules,
		"route firewall rules must not be computed when skipped")
	assert.True(t, skipped.NetworkMap.RoutesFirewallRulesIsEmpty,
		"the empty bit must be derived from the skipped list, or the client misreads it as legacy management")
	assert.Len(t, skipped.NetworkMap.Routes, len(full.NetworkMap.Routes),
		"skipping route firewall rules must not change the routes")
	assert.Len(t, skipped.NetworkMap.RemotePeers, len(full.NetworkMap.RemotePeers),
		"skipping route firewall rules must not change the remote peers")
}

// buildRoutedResourceComponents returns components in which the local peer is
// the routing peer for one enabled network resource, reachable by a second
// peer through a resource policy — the minimum shape that yields a non-empty
// RoutesFirewallRules. It also returns the local peer's WG key.
func buildRoutedResourceComponents(t *testing.T) (*types.NetworkMapComponents, string) {
	t.Helper()

	routerKey := randomWgKey(t)
	peers := map[string]*nmdata.Peer{
		"peer-R": {
			ID: "peer-R", Key: routerKey, DNSLabel: "router",
			IP:   netip.AddrFrom4([4]byte{100, 64, 0, 1}),
			Meta: nmdata.PeerSystemMeta{WtVersion: "0.40.0"},
		},
		"peer-S": {
			ID: "peer-S", Key: randomWgKey(t), DNSLabel: "source",
			IP:   netip.AddrFrom4([4]byte{100, 64, 0, 2}),
			Meta: nmdata.PeerSystemMeta{WtVersion: "0.40.0"},
		},
	}

	resourcePolicy := &nmdata.Policy{
		ID: "pol-res", PublicID: "10", Enabled: true,
		Rules: []*nmdata.PolicyRule{{
			ID:       "rule-res",
			Enabled:  true,
			Action:   string(types.PolicyTrafficActionAccept),
			Protocol: string(types.PolicyRuleProtocolALL),
			Sources:  []string{"g-src"},
		}},
	}

	c := &types.NetworkMapComponents{
		PeerID: "peer-R",
		Network: &nmdata.Network{
			Identifier: "net-routed-resource",
			Net:        net.IPNet{IP: net.IP{100, 64, 0, 0}, Mask: net.CIDRMask(10, 32)},
			Serial:     1,
		},
		AccountSettings: &nmdata.AccountSettingsInfo{},
		DNSSettings:     &nmdata.DNSSettings{},
		Peers:           peers,
		Groups: map[string]*nmdata.Group{
			"g-src":     {PublicID: "1", Name: "sources", Peers: []string{"peer-S"}},
			"g-routers": {PublicID: "2", Name: "routers", Peers: []string{"peer-R"}},
		},
		NetworkResources: []*nmdata.NetworkResource{{
			ID: "res-1", NetworkID: "netid-1", PublicID: "100", Name: "res1",
			Type:    "subnet",
			Prefix:  netip.MustParsePrefix("10.200.0.0/24"),
			Enabled: true,
		}},
		RoutersMap: map[string]map[string]*nmdata.NetworkRouter{
			"netid-1": {"peer-R": {
				PublicID: "200", PeerGroups: []string{"g-routers"}, Metric: 9999, Enabled: true,
			}},
		},
		ResourcePoliciesMap: map[string][]*nmdata.Policy{
			"res-1": {resourcePolicy},
		},
		Policies:             []*nmdata.Policy{resourcePolicy},
		NetworkXIDToPublicID: map[string]string{"netid-1": "1"},
	}

	return c, routerKey
}
