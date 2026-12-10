package grpc

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	goproto "google.golang.org/protobuf/proto"

	nbdns "github.com/netbirdio/netbird/dns"
	resourceTypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
	routerTypes "github.com/netbirdio/netbird/management/server/networks/routers/types"
	networkTypes "github.com/netbirdio/netbird/management/server/networks/types"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/networkmap"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/shared/management/proto"
)

const testWgKeyA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq="
const testWgKeyB = "BBCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq="
const testWgKeyC = "CBCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq="

// canonicalize rewrites a NetworkMapComponentsFull in place into a canonical
// form: peers reordered by wg_pub_key, with the rest of the message rewritten
// to reference the new peer indexes. Groups, policies, and router indexes are
// also sorted. After canonicalize, two envelopes built from the same logical
// input compare byte-equal via proto.Equal.
//
// This lives on the test side — the encoder itself emits in map-iteration
// order. Test-side normalization is the contract for "two encodes are
// equivalent".
func canonicalize(full *proto.NetworkMapComponentsFull) {
	if full == nil {
		return
	}

	type peerEntry struct {
		peer   *proto.PeerCompact
		oldIdx uint32
	}
	entries := make([]peerEntry, len(full.Peers))
	for i, p := range full.Peers {
		entries[i] = peerEntry{peer: p, oldIdx: uint32(i)}
	}
	// DnsLabel is unique per peer; it tiebreaks on equal WgPubKey (e.g. both
	// nil from malformed keys, or both empty for placeholders).
	slices.SortFunc(entries, func(a, b peerEntry) int {
		if c := bytes.Compare(a.peer.WgPubKey, b.peer.WgPubKey); c != 0 {
			return c
		}
		return cmp.Compare(a.peer.DnsLabel, b.peer.DnsLabel)
	})

	remap := make(map[uint32]uint32, len(entries))
	newPeers := make([]*proto.PeerCompact, len(entries))
	for newIdx, e := range entries {
		remap[e.oldIdx] = uint32(newIdx)
		newPeers[newIdx] = e.peer
	}
	full.Peers = newPeers

	full.RouterPeerIndexes = remapAndSort(full.RouterPeerIndexes, remap)
	for _, g := range full.Groups {
		g.PeerIndexes = remapAndSort(g.PeerIndexes, remap)
	}
	slices.SortFunc(full.Groups, func(a, b *proto.GroupCompact) int { return cmp.Compare(a.Id, b.Id) })

	for _, r := range full.Routes {
		if r.PeerIndexSet {
			if newIdx, ok := remap[r.PeerIndex]; ok {
				r.PeerIndex = newIdx
			}
		}
		slices.Sort(r.GroupIds)
		slices.Sort(r.AccessControlGroupIds)
		slices.Sort(r.PeerGroupIds)
	}
	slices.SortFunc(full.Routes, func(a, b *proto.RouteRaw) int { return cmp.Compare(a.Id, b.Id) })

	for _, list := range full.RoutersMap {
		for _, entry := range list.Entries {
			if entry.PeerIndexSet {
				if newIdx, ok := remap[entry.PeerIndex]; ok {
					entry.PeerIndex = newIdx
				}
			}
			slices.Sort(entry.PeerGroupIds)
		}
		slices.SortFunc(list.Entries, func(a, b *proto.NetworkRouterEntry) int { return cmp.Compare(a.Id, b.Id) })
	}

	for _, set := range full.PostureFailedPeers {
		set.PeerIndexes = remapAndSort(set.PeerIndexes, remap)
	}

	for _, p := range full.Policies {
		slices.Sort(p.SourceGroupIds)
		slices.Sort(p.DestinationGroupIds)
	}
	// Sort policies by (Id, source_group_ids, destination_group_ids) so that
	// multiple PolicyCompact entries sharing the same Id (one per rule, when
	// a Policy has multiple rules) still get a deterministic order. After
	// sorting we remap indexes in ResourcePoliciesMap.
	policyOldOrder := make(map[*proto.PolicyCompact]uint32, len(full.Policies))
	for i, p := range full.Policies {
		policyOldOrder[p] = uint32(i)
	}
	slices.SortFunc(full.Policies, func(a, b *proto.PolicyCompact) int {
		if c := cmp.Compare(a.Id, b.Id); c != 0 {
			return c
		}
		if c := slices.Compare(a.SourceGroupIds, b.SourceGroupIds); c != 0 {
			return c
		}
		return slices.Compare(a.DestinationGroupIds, b.DestinationGroupIds)
	})
	policyRemap := make(map[uint32]uint32, len(full.Policies))
	for newIdx, p := range full.Policies {
		policyRemap[policyOldOrder[p]] = uint32(newIdx)
	}
	for _, idxs := range full.ResourcePoliciesMap {
		slices.Sort(idxs.Ids)
	}
	for _, list := range full.GroupIdToUserIds {
		slices.Sort(list.UserIds)
	}
	slices.Sort(full.AllowedUserIds)
}

func remapAndSort(idxs []uint32, remap map[uint32]uint32) []uint32 {
	out := make([]uint32, 0, len(idxs))
	for _, i := range idxs {
		if newIdx, ok := remap[i]; ok {
			out = append(out, newIdx)
		}
	}
	slices.Sort(out)
	return out
}

// envelopesEquivalent decodes both envelopes, canonicalizes them, and reports
// whether they're proto.Equal. Use instead of byte-comparing marshaled output:
// the encoder is intentionally non-deterministic.
func envelopesEquivalent(a, b *proto.NetworkMapEnvelope) bool {
	canonicalize(a.GetFull())
	canonicalize(b.GetFull())
	return goproto.Equal(a, b)
}

func newTestComponents() *types.NetworkMapComponents {
	peerA := &nmdata.Peer{
		ID:       "peer-a",
		Key:      testWgKeyA,
		IP:       netip.AddrFrom4([4]byte{100, 64, 0, 1}),
		DNSLabel: "peera",
		SSHKey:   "ssh-a",
		Meta:     nmdata.PeerSystemMeta{WtVersion: "0.40.0"},
	}
	peerB := &nmdata.Peer{
		ID:       "peer-b",
		Key:      testWgKeyB,
		IP:       netip.AddrFrom4([4]byte{100, 64, 0, 2}),
		IPv6:     netip.AddrFrom16([16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}),
		DNSLabel: "peerb",
		Meta:     nmdata.PeerSystemMeta{WtVersion: "0.25.0"},
	}
	peerC := &nmdata.Peer{
		ID:       "peer-c",
		Key:      testWgKeyC,
		IP:       netip.AddrFrom4([4]byte{100, 64, 0, 3}),
		DNSLabel: "peerc",
		Meta:     nmdata.PeerSystemMeta{WtVersion: "0.40.0"},
	}

	return &types.NetworkMapComponents{
		PeerID: "peer-a",
		Network: &nmdata.Network{
			Identifier: "net-test",
			Net:        net.IPNet{IP: net.IP{100, 64, 0, 0}, Mask: net.CIDRMask(10, 32)},
			Serial:     7,
		},
		AccountSettings: &nmdata.AccountSettingsInfo{
			PeerLoginExpirationEnabled: true,
			PeerLoginExpiration:        2 * time.Hour,
		},
		Peers: map[string]*nmdata.Peer{
			"peer-a": peerA,
			"peer-b": peerB,
			"peer-c": peerC,
		},
		Groups: map[string]*nmdata.Group{
			"group-src": {PublicID: "1", Name: "Src", Peers: []string{"peer-a"}},
			"group-dst": {PublicID: "2", Name: "Dst", Peers: []string{"peer-b", "peer-c"}},
		},
		Policies: []*nmdata.Policy{
			{
				ID:       "pol-1",
				PublicID: "10",
				Enabled:  true,
				Rules: []*nmdata.PolicyRule{{
					ID: "rule-1", Enabled: true, Action: string(types.PolicyTrafficActionAccept),
					Protocol: string(types.PolicyRuleProtocolTCP), Bidirectional: true,
					Ports:        []string{"22", "80"},
					PortRanges:   []nmdata.RulePortRange{{Start: 8000, End: 8100}},
					Sources:      []string{"group-src"},
					Destinations: []string{"group-dst"},
				}},
			},
		},
		RouterPeers: map[string]*nmdata.Peer{"peer-c": peerC},
	}
}

func TestEncodeNetworkMapEnvelope_Basic(t *testing.T) {
	c := newTestComponents()
	env := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{
		Components: c,
		DNSDomain:  "netbird.cloud",
	})

	require.NotNil(t, env)
	full := env.GetFull()
	require.NotNil(t, full, "envelope must contain Full payload")

	assert.EqualValues(t, 7, full.Serial)
	assert.Equal(t, "netbird.cloud", full.DnsDomain)

	require.NotNil(t, full.Network)
	assert.Equal(t, "net-test", full.Network.Identifier)
	assert.Equal(t, "100.64.0.0/10", full.Network.NetCidr)

	require.NotNil(t, full.AccountSettings)
	assert.True(t, full.AccountSettings.PeerLoginExpirationEnabled)
	assert.EqualValues(t, (2 * time.Hour).Nanoseconds(), full.AccountSettings.PeerLoginExpirationNs)

	require.Len(t, full.Peers, 3)
	byLabel := map[string]*proto.PeerCompact{}
	for _, p := range full.Peers {
		assert.Len(t, p.WgPubKey, 32, "wg key must be raw 32 bytes")
		assert.Len(t, p.Ip, 4, "ipv4 must be raw 4 bytes")
		byLabel[p.DnsLabel] = p
	}
	assert.Len(t, byLabel["peerb"].Ipv6, 16, "peer-b has ipv6 → 16 bytes")
}

func TestEncodeNetworkMapEnvelope_RepeatEncodesEquivalent(t *testing.T) {
	c := newTestComponents()

	expected := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c})

	// Hammer it 100 times — Go map iteration is randomized per call, so each
	// run produces different wire bytes, but the canonicalized form must
	// match.
	for i := 0; i < 100; i++ {
		got := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c})
		require.True(t, envelopesEquivalent(expected, got),
			"encode #%d must be semantically equivalent to first encode", i)
	}
}

func TestEncodeNetworkMapEnvelope_ConcurrentEncodesEquivalent(t *testing.T) {
	c := newTestComponents()

	expected := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c})

	const goroutines = 50
	var wg sync.WaitGroup
	wg.Add(goroutines)
	results := make([]*proto.NetworkMapEnvelope, goroutines)
	for i := 0; i < goroutines; i++ {
		i := i
		go func() {
			defer wg.Done()
			results[i] = EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c})
		}()
	}
	wg.Wait()

	for i, got := range results {
		require.NotNil(t, got, "goroutine %d returned nil", i)
		require.True(t, envelopesEquivalent(expected, got),
			"goroutine %d produced inequivalent envelope", i)
	}
}

func TestEncodeNetworkMapEnvelope_GroupsByAccountPublicId(t *testing.T) {
	c := newTestComponents()

	full := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c}).GetFull()

	require.Len(t, full.Groups, 2)

	groupByID := map[string]*proto.GroupCompact{}
	for _, g := range full.Groups {
		groupByID[g.Id] = g
	}
	require.Contains(t, groupByID, "1")
	require.Contains(t, groupByID, "2")
	assert.Len(t, groupByID["1"].PeerIndexes, 1)
	assert.Len(t, groupByID["2"].PeerIndexes, 2)
}

func TestEncodePolicy(t *testing.T) {
	encoder := componentEncoder{peerOrder: map[string]uint32{"peerId": uint32(1234)}, networkIdToPublicId: map[string]string{"domain": "publicDomain", "host": "publicHost", "subnet": "publicSubnet"}}
	assert.Equal(t,
		encoder.resourceToProto(nmdata.Resource{Type: "peer", ID: "peerId"}),
		&proto.ResourceCompact{Type: "peer", PeerIndexSet: true, PeerIndex: uint32(1234)})
	// verify invalid peer id results in nil
	assert.Nil(t,
		encoder.resourceToProto(nmdata.Resource{Type: "peer", ID: "boom"}))
	assert.Equal(t,
		encoder.resourceToProto(nmdata.Resource{Type: "domain", ID: "domain"}),
		&proto.ResourceCompact{Type: "domain", Id: "publicDomain"})
	assert.Equal(t,
		encoder.resourceToProto(nmdata.Resource{Type: "host", ID: "host"}),
		&proto.ResourceCompact{Type: "host", Id: "publicHost"})
	assert.Equal(t,
		encoder.resourceToProto(nmdata.Resource{Type: "subnet", ID: "subnet"}),
		&proto.ResourceCompact{Type: "subnet", Id: "publicSubnet"})
	// verify invalid resource type results in nil
	assert.Nil(t,
		encoder.resourceToProto(nmdata.Resource{Type: "boom", ID: "boom"}))
	// verify invalid networkresource id results in nil
	assert.Nil(t,
		encoder.resourceToProto(nmdata.Resource{Type: "host", ID: "boom"}))
}

func TestEncodeNetworkMapEnvelope_PolicyExpansion(t *testing.T) {
	c := newTestComponents()

	full := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c}).GetFull()

	require.Len(t, full.Policies, 1)
	pc := full.Policies[0]
	assert.EqualValues(t, "10", pc.Id)
	assert.Equal(t, proto.RuleAction_ACCEPT, pc.Action)
	assert.Equal(t, proto.RuleProtocol_TCP, pc.Protocol)
	assert.True(t, pc.Bidirectional)
	assert.Equal(t, []uint32{22, 80}, pc.Ports)
	require.Len(t, pc.PortRanges, 1)
	assert.EqualValues(t, 8000, pc.PortRanges[0].Start)
	assert.EqualValues(t, 8100, pc.PortRanges[0].End)
	assert.Equal(t, []string{"1"}, pc.SourceGroupIds)
	assert.Equal(t, []string{"2"}, pc.DestinationGroupIds)
}

func TestEncodeNetworkMapEnvelope_RouterIndexes(t *testing.T) {
	c := newTestComponents()

	full := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c}).GetFull()

	require.Len(t, full.RouterPeerIndexes, 1)
	idx := full.RouterPeerIndexes[0]
	require.Less(t, int(idx), len(full.Peers))
	assert.Equal(t, "peerc", full.Peers[idx].DnsLabel)
}

func TestEncodeNetworkMapEnvelope_DisabledPolicySkipped(t *testing.T) {
	c := newTestComponents()
	c.Policies[0].Enabled = false

	full := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c}).GetFull()

	assert.Empty(t, full.Policies)
}

func TestEncodeNetworkMapEnvelope_TwoPeersSameMalformedKey(t *testing.T) {
	// Both peers have nil WgPubKey after decode; canonicalize must still
	// produce a stable order using DnsLabel as a tiebreaker, so 100 encodes
	// canonicalize identically.
	c := newTestComponents()
	c.Peers["peer-a"].Key = "garbage-a-!!!"
	c.Peers["peer-b"].Key = "garbage-b-!!!"

	expected := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c})
	for i := 0; i < 100; i++ {
		got := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c})
		require.True(t, envelopesEquivalent(expected, got),
			"encode #%d with two same-key peers must canonicalize equivalently", i)
	}
}

func TestEncodeNetworkMapEnvelope_MalformedWgKey(t *testing.T) {
	c := newTestComponents()
	c.Peers["peer-a"].Key = "not-base64-!!!"

	full := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c}).GetFull()

	require.Len(t, full.Peers, 3)

	var byLabel = map[string]*proto.PeerCompact{}
	for _, p := range full.Peers {
		byLabel[p.DnsLabel] = p
	}
	assert.Nil(t, byLabel["peera"].WgPubKey, "peer with malformed key encodes nil WgPubKey")
	assert.Len(t, byLabel["peerb"].WgPubKey, 32, "other peers retain their key")
}

func TestEncodeNetworkMapEnvelope_IPv6OnlyPeer(t *testing.T) {
	c := newTestComponents()
	v6Only := &nmdata.Peer{
		ID:       "peer-v6",
		Key:      testWgKeyA,
		IPv6:     netip.AddrFrom16([16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9}),
		DNSLabel: "peerv6",
		Meta:     nmdata.PeerSystemMeta{WtVersion: "0.40.0"},
	}
	c.Peers["peer-v6"] = v6Only

	full := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c}).GetFull()

	var found *proto.PeerCompact
	for _, p := range full.Peers {
		if p.DnsLabel == "peerv6" {
			found = p
		}
	}
	require.NotNil(t, found, "ipv6-only peer must be present")
	assert.Empty(t, found.Ip, "no IPv4 address → empty Ip")
	assert.Len(t, found.Ipv6, 16)
}

func TestEncodeNetworkMapEnvelope_PeerWithoutIP(t *testing.T) {
	c := newTestComponents()
	c.Peers["peer-noip"] = &nmdata.Peer{
		ID:       "peer-noip",
		Key:      testWgKeyA,
		DNSLabel: "peernoip",
		Meta:     nmdata.PeerSystemMeta{WtVersion: "0.40.0"},
	}

	full := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c}).GetFull()

	var found *proto.PeerCompact
	for _, p := range full.Peers {
		if p.DnsLabel == "peernoip" {
			found = p
		}
	}
	require.NotNil(t, found)
	assert.Empty(t, found.Ip)
	assert.Empty(t, found.Ipv6)
}

func TestEncodeNetworkMapEnvelope_EmptyInput(t *testing.T) {
	c := &types.NetworkMapComponents{
		Network: &nmdata.Network{Identifier: "x", Net: net.IPNet{IP: net.IP{100, 64, 0, 0}, Mask: net.CIDRMask(10, 32)}},
	}

	env := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c})

	full := env.GetFull()
	require.NotNil(t, full)
	assert.Empty(t, full.Peers)
	assert.Empty(t, full.Groups)
	assert.Empty(t, full.Policies)
	assert.Empty(t, full.RouterPeerIndexes)
	require.NotNil(t, full.AccountSettings, "AccountSettingsCompact must always be emitted (client dereferences it unconditionally)")
}

func TestEncodeNetworkMapEnvelope_PeerLoginExpirationFields(t *testing.T) {
	c := newTestComponents()
	now := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	c.Peers["peer-a"].UserID = "user-1"
	c.Peers["peer-a"].LoginExpirationEnabled = true
	c.Peers["peer-a"].LastLogin = &now
	c.Peers["peer-a"].StatusLoginExpired = true

	full := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c}).GetFull()

	var pa *proto.PeerCompact
	for _, p := range full.Peers {
		if p.DnsLabel == "peera" {
			pa = p
		}
	}
	require.NotNil(t, pa)
	assert.True(t, pa.AddedWithSsoLogin)
	assert.True(t, pa.LoginExpirationEnabled)
	assert.Equal(t, now.UnixNano(), pa.LastLoginUnixNano)
	assert.True(t, pa.LoginExpired)

	// peer-b has no UserID and no LastLogin → all fields zero-value.
	var pb *proto.PeerCompact
	for _, p := range full.Peers {
		if p.DnsLabel == "peerb" {
			pb = p
		}
	}
	require.NotNil(t, pb)
	assert.False(t, pb.AddedWithSsoLogin)
	assert.False(t, pb.LoginExpirationEnabled)
	assert.Zero(t, pb.LastLoginUnixNano)
	assert.False(t, pb.LoginExpired)
}

func TestEncodeNetworkMapEnvelope_RoutesRoundTrip(t *testing.T) {
	c := newTestComponents()
	c.Routes = []*nmdata.Route{
		{
			ID:                  "route-peer",
			PublicID:            "100",
			NetID:               "net-A",
			Description:         "via peer-c",
			Network:             netip.MustParsePrefix("10.0.0.0/16"),
			Peer:                "peer-c", // peer ID, not WG key
			Groups:              []string{"group-src"},
			AccessControlGroups: []string{"group-dst"},
			Enabled:             true,
		},
		{
			ID:         "route-peergroup",
			PublicID:   "101",
			NetID:      "net-B",
			Network:    netip.MustParsePrefix("10.1.0.0/16"),
			PeerGroups: []string{"group-src", "group-dst"},
			Enabled:    true,
		},
	}

	full := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c}).GetFull()

	require.Len(t, full.Routes, 2)
	byNetID := map[string]*proto.RouteRaw{}
	for _, r := range full.Routes {
		byNetID[r.NetId] = r
	}

	r1 := byNetID["net-A"]
	require.NotNil(t, r1)
	assert.True(t, r1.PeerIndexSet, "route with peer must set peer_index_set")
	require.Less(t, int(r1.PeerIndex), len(full.Peers))
	assert.Equal(t, "peerc", full.Peers[r1.PeerIndex].DnsLabel)
	assert.Equal(t, []string{"1"}, r1.GroupIds, "group-src has AccountSeqID 1")
	assert.Equal(t, []string{"2"}, r1.AccessControlGroupIds, "group-dst has AccountSeqID 2")
	assert.Empty(t, r1.PeerGroupIds)

	r2 := byNetID["net-B"]
	require.NotNil(t, r2)
	assert.False(t, r2.PeerIndexSet, "route with peer_groups must NOT set peer_index_set")
	assert.ElementsMatch(t, []string{"1", "2"}, r2.PeerGroupIds)
}

func TestEncodeNetworkMapEnvelope_RouteWithMissingPeerLeavesIndexUnset(t *testing.T) {
	c := newTestComponents()
	c.Routes = []*nmdata.Route{{
		ID:       "route-x",
		PublicID: "100",
		Peer:     "peer-not-in-components",
		Network:  netip.MustParsePrefix("10.0.0.0/16"),
		Enabled:  true,
	}}

	full := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c}).GetFull()

	require.Len(t, full.Routes, 1)
	assert.False(t, full.Routes[0].PeerIndexSet,
		"missing peer reference must not pretend to point at peer index 0")
}

func TestEncodeNetworkMapEnvelope_ResourceOnlyPolicyShippedAndIndexed(t *testing.T) {
	c := newTestComponents()
	// Policy that exists ONLY in ResourcePoliciesMap, not in c.Policies. This
	// is the I1 case — without unionPolicies the encoder would silently
	// drop it from the wire.
	resourceOnlyPolicy := &nmdata.Policy{
		ID: "pol-resource", PublicID: "99", Enabled: true,
		Rules: []*nmdata.PolicyRule{{
			ID: "rule-r", Enabled: true, Action: string(types.PolicyTrafficActionAccept),
			Protocol:     string(types.PolicyRuleProtocolTCP),
			Sources:      []string{"group-src"},
			Destinations: []string{"group-dst"},
		}},
	}
	c.ResourcePoliciesMap = map[string][]*nmdata.Policy{
		"resource-x": {c.Policies[0], resourceOnlyPolicy}, // shared + resource-only
	}
	// Resource must appear in components.NetworkResources with a seq id —
	// encoder uses that to translate the xid map key to uint32.
	c.NetworkResources = []*nmdata.NetworkResource{
		{ID: "resource-x", PublicID: "77", Name: "res-x", Enabled: true},
	}

	full := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c}).GetFull()

	require.Len(t, full.Policies, 2, "encoded policies must include both peer-traffic and resource-only")

	policyByID := map[string]*proto.PolicyCompact{}
	policyIds := make([]string, 0)
	for _, p := range full.Policies {
		policyByID[p.Id] = p
		policyIds = append(policyIds, p.Id)
	}
	require.Contains(t, policyByID, "10", "original peer-traffic policy id 10")
	require.Contains(t, policyByID, "99", "resource-only policy id 99")

	require.Contains(t, full.ResourcePoliciesMap, "77")
	ids := full.ResourcePoliciesMap["77"].Ids
	require.Len(t, ids, 2)
	assert.ElementsMatch(t, policyIds, ids,
		"resource policies map must reference both wire policy indexes")
}

func TestEncodeNetworkMapEnvelope_NameServerGroups(t *testing.T) {
	c := newTestComponents()
	c.NameServerGroups = []*nmdata.NameServerGroup{{
		ID: "nsg-1", PublicID: "50", Name: "Main", Description: "primary",
		NameServers: []nmdata.NameServer{{
			IP: netip.MustParseAddr("8.8.8.8"), NSType: int(nbdns.UDPNameServerType), Port: 53,
		}},
		Groups:  []string{"group-src", "group-not-persisted"},
		Primary: true, Enabled: true,
		Domains: []string{"corp.example"},
	}}

	full := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c}).GetFull()

	require.Len(t, full.NameserverGroups, 1)
	nsg := full.NameserverGroups[0]
	assert.EqualValues(t, "50", nsg.Id)
	assert.True(t, nsg.Primary)
	require.Len(t, nsg.Nameservers, 1)
	assert.Equal(t, "8.8.8.8", nsg.Nameservers[0].IP)
	assert.Equal(t, []string{"1"}, nsg.GroupIds)
}

func TestEncodeNetworkMapEnvelope_PostureFailedPeers(t *testing.T) {
	c := newTestComponents()
	c.PostureCheckXIDToPublicID = map[string]string{"check-1": "33"}
	c.PostureFailedPeers = map[string]map[string]struct{}{
		"check-1": {
			"peer-a":              {},
			"peer-b":              {},
			"peer-not-in-account": {},
		},
	}

	full := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c}).GetFull()

	require.Contains(t, full.PostureFailedPeers, "33")
	idxs := full.PostureFailedPeers["33"].PeerIndexes
	assert.Len(t, idxs, 2, "missing peer is silently dropped (filterPostureFailedPeers guarantees presence in real data)")
}

func TestEncodeNetworkMapEnvelope_RoutersMap(t *testing.T) {
	c := newTestComponents()
	c.NetworkXIDToPublicID = map[string]string{"net-1": "5"}
	c.RoutersMap = map[string]map[string]*nmdata.NetworkRouter{
		"net-1": {
			"peer-c": {
				PublicID:   "200",
				Masquerade: true, Metric: 10, Enabled: true,
			},
		},
	}

	full := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c}).GetFull()

	require.Contains(t, full.RoutersMap, "5")
	entries := full.RoutersMap["5"].Entries
	require.Len(t, entries, 1)
	e := entries[0]
	assert.EqualValues(t, "200", e.Id)
	assert.True(t, e.PeerIndexSet)
	require.Less(t, int(e.PeerIndex), len(full.Peers))
	assert.Equal(t, "peerc", full.Peers[e.PeerIndex].DnsLabel)
	assert.True(t, e.Masquerade)
	assert.EqualValues(t, 10, e.Metric)
	assert.True(t, e.Enabled)
}

func TestEncodeNetworkMapEnvelope_RouterPeerNotInComponentsPeers(t *testing.T) {
	// Router peer in c.RouterPeers but NOT in c.Peers (validation may have
	// filtered it). indexRouterPeers runs before encodeRoutersMap, so the
	// peer_index reference must still resolve.
	c := newTestComponents()
	delete(c.Peers, "peer-c")
	routerPeer := &nmdata.Peer{
		ID: "peer-c", Key: testWgKeyC, IP: netip.AddrFrom4([4]byte{100, 64, 0, 3}),
		DNSLabel: "peerc", Meta: nmdata.PeerSystemMeta{WtVersion: "0.40.0"},
	}
	c.RouterPeers = map[string]*nmdata.Peer{"peer-c": routerPeer}
	c.NetworkXIDToPublicID = map[string]string{"net-1": "5"}
	c.RoutersMap = map[string]map[string]*nmdata.NetworkRouter{
		"net-1": {"peer-c": {PublicID: "1", Enabled: true}},
	}

	full := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c}).GetFull()

	require.Contains(t, full.RoutersMap, "5")
	require.Len(t, full.RoutersMap["5"].Entries, 1)
	e := full.RoutersMap["5"].Entries[0]
	assert.True(t, e.PeerIndexSet, "router peer must be indexed even when not in c.Peers")
}

func TestEncodeNetworkMapEnvelope_GroupIDToUserIDs(t *testing.T) {
	c := newTestComponents()
	c.GroupIDToUserIDs = map[string][]string{
		"group-src":   {"user-1", "user-2"},
		"group-users": {"user-4"},
	}

	full := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c}).GetFull()

	require.Len(t, full.GroupIdToUserIds, 2,
		"a peer group is keyed by its public id, and a user group — which never appears in "+
			"components.Groups — keeps its own id rather than being dropped, or the peer would "+
			"receive no authorized SSH users at all")
	require.Contains(t, full.GroupIdToUserIds, "1")
	assert.ElementsMatch(t, []string{"user-1", "user-2"}, full.GroupIdToUserIds["1"].UserIds)
	require.Contains(t, full.GroupIdToUserIds, "group-users")
	assert.ElementsMatch(t, []string{"user-4"}, full.GroupIdToUserIds["group-users"].UserIds)
}

func TestEncodeNetworkMapEnvelope_NilComponentsGracefulDegrade(t *testing.T) {
	// nil Components → minimal envelope, no crash. Matches the legacy
	// behaviour for missing/unvalidated peers.
	env := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{
		Peer:       &nmdata.Peer{ID: "missing-peer", SSHKey: "missing-peer-key"},
		Components: emptyNetworkMapComponents(),
		DNSDomain:  "netbird.cloud",
	})

	require.NotNil(t, env)
	full := env.GetFull()
	require.NotNil(t, full)
	require.NotNil(t, full.AccountSettings, "AccountSettings must always be non-nil")
	assert.Equal(t, "netbird.cloud", full.DnsDomain)
	assert.Len(t, full.Peers, 1)
	assert.Empty(t, full.Policies)
	require.NotNil(t, full.Network, "client runs Calculate() over the envelope and dereferences Network unconditionally; a nil here would crash the receiver")
	assert.Equal(t, "net-empty", full.Network.Identifier)
	assert.Equal(t, uint64(9), full.Serial)
	assert.Len(t, env.GetFull().Peers, 1)
	assert.Equal(t, string(env.GetFull().Peers[0].SshPubKey), "missing-peer-key")
}

func TestEncodeNetworkMapEnvelope_AccountSettingsAlwaysEmitted(t *testing.T) {
	c := &types.NetworkMapComponents{
		Network: &nmdata.Network{Identifier: "x", Net: net.IPNet{IP: net.IP{100, 64, 0, 0}, Mask: net.CIDRMask(10, 32)}},
		// AccountSettings deliberately nil
	}

	full := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c}).GetFull()

	require.NotNil(t, full.AccountSettings, "client dereferences AccountSettings unconditionally during Calculate(); a nil here would crash the receiver")
	assert.False(t, full.AccountSettings.PeerLoginExpirationEnabled)
	assert.Zero(t, full.AccountSettings.PeerLoginExpirationNs)
}

func emptyNetworkMapComponents() *types.NetworkMapComponents {
	return types.EmptyNetworkMapComponents(
		&types.NetworkMapComponents{
			PeerID: "peer-id", Peers: map[string]*nmdata.Peer{"peer-id": {}},
			Network: &nmdata.Network{
				Identifier: "net-empty",
				Net:        net.IPNet{IP: net.IP{100, 64, 0, 0}, Mask: net.CIDRMask(10, 32)},
				Serial:     9,
			},
		},
	)
}

// TestEncodeNetworkMapEnvelope_ProxyServiceTargetsOnSamePath covers a
// reverse-proxy service with several targets on the same path and different
// ports. Each target gets its own synthesised proxy-access policy, and the
// routing peer must allow the proxy peer to reach every target on its own port
// after the envelope round trip.
func TestEncodeNetworkMapEnvelope_ProxyServiceTargetsOnSamePath(t *testing.T) {
	ctx := context.Background()

	proxy := &nmdata.Peer{ID: "peer-proxy", Key: testWgKeyA, IP: netip.MustParseAddr("100.64.0.1"), DNSLabel: "proxy",
		ProxyMeta: nmdata.ProxyMeta{Embedded: true, Cluster: "cluster-1"}}
	router := &nmdata.Peer{ID: "peer-router", Key: testWgKeyB, IP: netip.MustParseAddr("100.64.0.2"), DNSLabel: "router"}

	resources := make([]*nmdata.NetworkResource, 0, 3)
	targets := make([]*nmdata.ServiceTarget, 0, 3)
	for i, prefix := range []string{"10.10.0.0/24", "10.20.0.0/24", "10.30.0.0/24"} {
		id := fmt.Sprintf("res-%d", i)
		resources = append(resources, &nmdata.NetworkResource{ID: id, PublicID: fmt.Sprintf("2%d", i), NetworkID: "net-1",
			Name: id, Type: string(types.ResourceTypeSubnet), Prefix: netip.MustParsePrefix(prefix), Enabled: true})
		targets = append(targets, &nmdata.ServiceTarget{ID: uint(i + 1), Enabled: true, Path: "/", Port: uint16(8080 + i), Protocol: "http",
			TargetID: id, TargetType: string(types.ResourceTypeSubnet)})
	}

	nmd := &networkmap.NetworkMapData{
		Peers:            map[string]*nmdata.Peer{proxy.ID: proxy, router.ID: router},
		Groups:           map[string]*nmdata.Group{},
		ValidatedPeers:   map[string]struct{}{proxy.ID: {}, router.ID: {}},
		Network:          &nmdata.Network{Identifier: "network-1", Serial: 1},
		AccountSettings:  &nmdata.AccountSettingsInfo{},
		DNSSettings:      &nmdata.DNSSettings{},
		NetworkResources: resources,
		Routers: map[string]map[string]*nmdata.NetworkRouter{
			"net-1": {router.ID: {PublicID: "30", Metric: 100, Enabled: true}},
		},
		NetworkXIDToPublicID: map[string]string{"net-1": "5"},
		Services:             []*nmdata.Service{{ID: "svc-1", Enabled: true, Mode: "http", ProxyCluster: "cluster-1", Targets: targets}},
	}

	components := nmd.GetPeerNetworkMapComponents(router.ID, nmdata.CustomZone{})
	require.NotNil(t, components)

	wire, err := goproto.Marshal(EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: components}))
	require.NoError(t, err)
	env := &proto.NetworkMapEnvelope{}
	require.NoError(t, goproto.Unmarshal(wire, env))
	res, err := networkmap.EnvelopeToNetworkMap(ctx, env, testWgKeyB, "netbird.test", false)
	require.NoError(t, err)

	allowed := make(map[string]uint32, len(res.NetworkMap.GetRoutesFirewallRules()))
	for _, r := range res.NetworkMap.GetRoutesFirewallRules() {
		assert.Equal(t, []string{"100.64.0.1/32"}, r.GetSourceRanges(), "only the proxy peer may reach %s", r.GetDestination())
		allowed[r.GetDestination()] = r.GetPortInfo().GetRange().GetStart()
	}
	assert.Equal(t, map[string]uint32{"10.10.0.0/24": 8080, "10.20.0.0/24": 8081, "10.30.0.0/24": 8082}, allowed,
		"the routing peer must allow each target on its own port")
}

// TestEncodeNetworkMapEnvelope_AccountPathKeepsGroupResources runs the account
// based components path through the envelope and the client decoder. The
// client rebuilds each resource's policies from the decoded groups, so a group
// that reaches it without its resources loses every policy granted through
// that group as soon as another policy targets the resource directly.
func TestEncodeNetworkMapEnvelope_AccountPathKeepsGroupResources(t *testing.T) {
	ctx := context.Background()
	const accountID = "account-1"

	account := &types.Account{
		Id: accountID,
		Network: &types.Network{
			Identifier: "net",
			Net:        net.IPNet{IP: net.IP{100, 64, 0, 0}, Mask: net.CIDRMask(10, 32)},
			Serial:     1,
		},
		Settings:    &types.Settings{},
		DNSSettings: types.DNSSettings{},
		Peers: map[string]*nbpeer.Peer{
			"peer-client": {ID: "peer-client", AccountID: accountID, Key: testWgKeyA, IP: netip.MustParseAddr("100.64.0.1"), DNSLabel: "client"},
			"peer-admin":  {ID: "peer-admin", AccountID: accountID, Key: testWgKeyB, IP: netip.MustParseAddr("100.64.0.2"), DNSLabel: "admin"},
			"peer-router": {ID: "peer-router", AccountID: accountID, Key: testWgKeyC, IP: netip.MustParseAddr("100.64.0.3"), DNSLabel: "router"},
		},
		Groups: map[string]*types.Group{
			"grp-users":  {ID: "grp-users", AccountID: accountID, PublicID: "1", Name: "users", Peers: []string{"peer-client"}},
			"grp-admins": {ID: "grp-admins", AccountID: accountID, PublicID: "2", Name: "admins", Peers: []string{"peer-admin"}},
			"grp-res": {ID: "grp-res", AccountID: accountID, PublicID: "3", Name: "resources", Resources: []types.Resource{
				{ID: "res-subnet", Type: types.ResourceTypeSubnet},
				{ID: "res-host", Type: types.ResourceTypeHost},
			}},
		},
		Policies: []*types.Policy{
			{
				ID: "pol-group", AccountID: accountID, PublicID: "10", Enabled: true,
				Rules: []*types.PolicyRule{{
					ID: "pol-group", PolicyID: "pol-group", Enabled: true,
					Action: types.PolicyTrafficActionAccept, Protocol: types.PolicyRuleProtocolALL,
					Sources: []string{"grp-users"}, Destinations: []string{"grp-res"},
				}},
			},
			{
				ID: "pol-admin-subnet", AccountID: accountID, PublicID: "11", Enabled: true,
				Rules: []*types.PolicyRule{{
					ID: "pol-admin-subnet", PolicyID: "pol-admin-subnet", Enabled: true,
					Action: types.PolicyTrafficActionAccept, Protocol: types.PolicyRuleProtocolALL,
					Sources:             []string{"grp-admins"},
					DestinationResource: types.Resource{ID: "res-subnet", Type: types.ResourceTypeSubnet},
				}},
			},
		},
		Networks: []*networkTypes.Network{{ID: "net-1", AccountID: accountID, PublicID: "20", Name: "office"}},
		NetworkResources: []*resourceTypes.NetworkResource{
			{ID: "res-subnet", NetworkID: "net-1", AccountID: accountID, PublicID: "30", Name: "subnet",
				Type: resourceTypes.Subnet, Prefix: netip.MustParsePrefix("10.20.0.0/24"), Enabled: true},
			{ID: "res-host", NetworkID: "net-1", AccountID: accountID, PublicID: "31", Name: "host",
				Type: resourceTypes.Host, Prefix: netip.MustParsePrefix("10.30.0.5/32"), Enabled: true},
		},
		NetworkRouters: []*routerTypes.NetworkRouter{
			{ID: "router-1", NetworkID: "net-1", AccountID: accountID, PublicID: "40", Peer: "peer-router", Metric: 100, Enabled: true},
		},
	}

	validated := map[string]struct{}{"peer-client": {}, "peer-admin": {}, "peer-router": {}}
	components := account.GetPeerNetworkMapComponents(ctx, "peer-client", nbdns.CustomZone{}, nil, validated,
		account.GetResourcePoliciesMap(), account.GetResourceRoutersMap(), nil)
	require.NotNil(t, components)

	routeNetIDs := func(routes []*proto.Route) []string {
		ids := make([]string, 0, len(routes))
		for _, r := range routes {
			ids = append(ids, r.GetNetID())
		}
		slices.Sort(ids)
		return ids
	}

	serverRoutes := routeNetIDs(networkmap.ToProtocolRoutes(types.CalculateNetworkMapFromComponents(ctx, components).Routes))
	require.Equal(t, []string{"host", "subnet"}, serverRoutes, "management must grant both group resources to the client")

	wire, err := goproto.Marshal(EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: components}))
	require.NoError(t, err)
	env := &proto.NetworkMapEnvelope{}
	require.NoError(t, goproto.Unmarshal(wire, env))
	res, err := networkmap.EnvelopeToNetworkMap(ctx, env, testWgKeyA, "netbird.test", false)
	require.NoError(t, err)

	assert.Equal(t, serverRoutes, routeNetIDs(res.NetworkMap.GetRoutes()),
		"the client must compute the same routes from the envelope as management computes from the components")
}
