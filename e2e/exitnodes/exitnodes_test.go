//go:build e2e

package exitnodes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/e2e/harness"
	"github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

const (
	// propagationTimeout bounds how long a change takes to reach the peers: the
	// network map update, the route change on the client, and the tunnel to the
	// exit peer.
	propagationTimeout = 90 * time.Second
	pollInterval       = 2 * time.Second
	// denyWindow is how long a peer must keep failing to reach the target, once a
	// peer that has access reaches it, to count as denied rather than not yet
	// updated.
	denyWindow = 15 * time.Second
	// revokedAfter is how many requests in a row must fail before access counts as gone.
	revokedAfter = 3
)

// TestExitNode_RoutesPolicySourcesThroughExitPeer checks the basic path: the policy's
// source peers reach the internet through the exit peer, and no one else does.
func TestExitNode_RoutesPolicySourcesThroughExitPeer(t *testing.T) {
	node := createExitNode(t, "en-basic", true)
	createPolicy(t, "en-basic", node.Id, env.groupA)

	body := requireAccess(t, env.alice, "a peer in the policy's source group should reach the internet through the exit node")
	assert.Equal(t, env.exitPeerTargetIP, body,
		"the target should see the exit peer's address, since the exit peer masquerades what it forwards")
	assertStaysWithoutAccess(t, env.bob, "a peer outside the policy's source groups should not reach the internet")
}

// TestExitNode_PolicySourceChange moves the policy from group A to group B.
func TestExitNode_PolicySourceChange(t *testing.T) {
	node := createExitNode(t, "en-source-change", true)
	policy := createPolicy(t, "en-source-change", node.Id, env.groupA)
	requireAccess(t, env.alice, "group A should have access before the change")

	updatePolicy(t, policy.Id, policyRequest("en-source-change", node.Id, true, env.groupB))

	requireAccess(t, env.bob, "group B should gain access once the policy names it")
	requireNoAccess(t, env.alice, "group A should lose access once the policy no longer names it")
}

// TestExitNode_PolicyMultipleSources gives two groups access, then removes one.
func TestExitNode_PolicyMultipleSources(t *testing.T) {
	node := createExitNode(t, "en-multi-source", true)
	policy := createPolicy(t, "en-multi-source", node.Id, env.groupA, env.groupB)

	requireAccess(t, env.alice, "group A should have access as one of the policy's sources")
	requireAccess(t, env.bob, "group B should have access as one of the policy's sources")

	updatePolicy(t, policy.Id, policyRequest("en-multi-source", node.Id, true, env.groupA))

	requireNoAccess(t, env.bob, "group B should lose access once it is removed from the sources")
	requireAccess(t, env.alice, "group A should keep access when another source is removed")
}

// TestExitNode_SourceGroupMembership changes who is in the source group, leaving the
// policy as it is.
func TestExitNode_SourceGroupMembership(t *testing.T) {
	node := createExitNode(t, "en-membership", true)
	createPolicy(t, "en-membership", node.Id, env.groupA)
	requireAccess(t, env.alice, "group A should have access")

	setGroupPeers(t, env.groupA, env.alicePeerID, env.bobPeerID)
	t.Cleanup(func() { setGroupPeers(t, env.groupA, env.alicePeerID) })
	requireAccess(t, env.bob, "a peer added to the source group should gain access")

	setGroupPeers(t, env.groupA, env.alicePeerID)
	requireNoAccess(t, env.bob, "a peer removed from the source group should lose access")
	requireAccess(t, env.alice, "the peers left in the source group should keep access")
}

// TestExitNode_PolicyDisabled turns the policy off and on again.
func TestExitNode_PolicyDisabled(t *testing.T) {
	node := createExitNode(t, "en-policy-disabled", true)
	policy := createPolicy(t, "en-policy-disabled", node.Id, env.groupA)
	requireAccess(t, env.alice, "group A should have access while the policy is enabled")

	updatePolicy(t, policy.Id, policyRequest("en-policy-disabled", node.Id, false, env.groupA))
	requireNoAccess(t, env.alice, "a disabled policy should grant no access")

	updatePolicy(t, policy.Id, policyRequest("en-policy-disabled", node.Id, true, env.groupA))
	requireAccess(t, env.alice, "re-enabling the policy should restore access")
}

// TestExitNode_PolicyDeleted deletes the only policy that targets the exit node.
func TestExitNode_PolicyDeleted(t *testing.T) {
	node := createExitNode(t, "en-policy-deleted", true)
	policy := createPolicy(t, "en-policy-deleted", node.Id, env.groupA)
	requireAccess(t, env.alice, "group A should have access while the policy exists")

	require.NoError(t, srv.API().Policies.Delete(context.Background(), *policy.Id), "delete policy")

	requireNoAccess(t, env.alice, "deleting the policy should remove access")
	_, err := srv.GetExitNode(context.Background(), node.Id)
	assert.NoError(t, err, "deleting a policy should leave its exit node in place")
}

// TestExitNode_Deleted deletes the exit node, which also deletes its policies.
func TestExitNode_Deleted(t *testing.T) {
	node := createExitNode(t, "en-deleted", true)
	policy := createPolicy(t, "en-deleted", node.Id, env.groupA)
	requireAccess(t, env.alice, "group A should have access while the exit node exists")

	require.NoError(t, srv.DeleteExitNode(context.Background(), node.Id), "delete exit node")

	requireNoAccess(t, env.alice, "deleting the exit node should remove access")
	_, err := srv.API().Policies.Get(context.Background(), *policy.Id)
	assert.True(t, rest.IsNotFound(err), "deleting the exit node should delete the policies that target it, got: %v", err)
}

// TestExitNode_Disabled turns off the exit node, then only its peer.
func TestExitNode_Disabled(t *testing.T) {
	node := createExitNode(t, "en-disabled", true)
	createPolicy(t, "en-disabled", node.Id, env.groupA)
	requireAccess(t, env.alice, "group A should have access while the exit node is enabled")

	updateExitNode(t, node.Id, exitNodeRequest("en-disabled", true, false, true))
	requireNoAccess(t, env.alice, "a disabled exit node should route nothing")

	updateExitNode(t, node.Id, exitNodeRequest("en-disabled", true, true, true))
	requireAccess(t, env.alice, "re-enabling the exit node should restore access")

	updateExitNode(t, node.Id, exitNodeRequest("en-disabled", true, true, false))
	requireNoAccess(t, env.alice, "an exit node whose only peer is disabled should route nothing")
}

// TestExitNode_ExitPeerChange changes the exit peer's overlay address. The peers routing
// through it must get the new address, though no policy, group or exit node changed.
// The default policy is turned off first: it connects every peer, so it would deliver
// the new address to alice whether or not the exit node does.
func TestExitNode_ExitPeerChange(t *testing.T) {
	disableAllToAllPolicies(t)
	node := createExitNode(t, "en-peer-change", true)
	createPolicy(t, "en-peer-change", node.Id, env.groupA)
	requireAccess(t, env.alice, "group A should have access before the exit peer changes")
	oldIP := exitPeerIP(t)
	require.Eventually(t, func() bool {
		return peerSeesAddress(env.alice, oldIP)
	}, propagationTimeout, pollInterval, "alice should list the exit peer before its address changes")

	newIP := setExitPeerIP(t, oldIP)

	require.Eventually(t, func() bool {
		return peerSeesAddress(env.alice, newIP)
	}, propagationTimeout, pollInterval, "alice should learn the exit peer's new address")
	requireAccess(t, env.alice, "group A should keep access once the exit peer's address changes")
}

// TestExitNode_PolicyWithOtherRules checks that a rule targeting an exit node must be its
// policy's only rule, both when the policy is created and when a rule is added later.
func TestExitNode_PolicyWithOtherRules(t *testing.T) {
	ctx := context.Background()
	node := createExitNode(t, "en-mixed", true)

	mixed := policyRequest("en-mixed-new", node.Id, true, env.groupB)
	mixed.Rules = append(mixed.Rules, peerRule("en-mixed-peers", env.groupB))
	created, err := srv.API().Policies.Create(ctx, mixed)
	if err == nil && created.Id != nil {
		t.Cleanup(func() { _ = srv.API().Policies.Delete(context.Background(), *created.Id) })
	}
	requireUnprocessable(t, err, "a new policy mixing an exit node rule with another rule should be rejected")
	assertStaysWithoutAccess(t, env.bob, "a rejected policy should grant no access")

	policy := createPolicy(t, "en-mixed", node.Id, env.groupA)
	requireAccess(t, env.alice, "group A should have access through the exit node only policy")

	extended := policyRequest("en-mixed", node.Id, true, env.groupA)
	extended.Rules = append(extended.Rules, peerRule("en-mixed-peers", env.groupA))
	_, err = srv.API().Policies.Update(ctx, *policy.Id, api.PolicyCreate(extended))
	requireUnprocessable(t, err, "adding a rule to an exit node policy should be rejected")

	stored, err := srv.API().Policies.Get(ctx, *policy.Id)
	require.NoError(t, err, "get policy %s", *policy.Id)
	assert.Len(t, stored.Rules, 1, "a rejected update should leave the policy with its exit node rule only")
	requireAccess(t, env.alice, "a rejected update should leave the exit node access in place")
}

// TestExitNode_PolicyPortRestriction allows only TCP 443 through the exit node, so plain
// HTTP on 80 to the same host stays blocked at the exit peer.
func TestExitNode_PolicyPortRestriction(t *testing.T) {
	node := createExitNode(t, "en-tcp-443", true)
	req := policyRequest("en-tcp-443", node.Id, true, env.groupA)
	req.Rules[0].Protocol = api.PolicyRuleUpdateProtocolTcp
	req.Rules[0].Ports = &[]string{"443"}
	createPolicyFrom(t, req)

	body := requireAccessTo(t, env.alice, env.target.URLOnPort("443"),
		"TCP 443 should reach the internet through the exit node when the policy allows it")
	assert.Equal(t, env.exitPeerTargetIP, body,
		"the target should see the exit peer's address on the allowed port")
	assertStaysWithoutAccessTo(t, env.alice, env.target.URLOnPort("80"),
		"plain HTTP on 80 should be blocked when the policy allows only TCP 443")
}

// TestExitNode_AutoApplyOff checks that an exit node that is not auto applied reaches
// the client unselected, and routes once the user selects it. The client keeps a user's
// selection by network name, so each run uses a new name.
func TestExitNode_AutoApplyOff(t *testing.T) {
	name := "en-manual-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	node := createExitNode(t, name, false)
	createPolicy(t, name, node.Id, env.groupA)

	require.Eventually(t, func() bool {
		status, ok := networkStatus(env.alice, name)
		return ok && status == "Not Selected"
	}, propagationTimeout, pollInterval, "the exit node should reach the client unselected")
	assertStaysWithoutAccess(t, env.alice, "an exit node that is not auto applied should stay unselected")

	code, out, err := env.alice.Exec(context.Background(), "netbird", "networks", "select", name)
	require.NoError(t, err, "select the exit node")
	require.Zerof(t, code, "netbird networks select should succeed: %s", out)

	requireAccess(t, env.alice, "a selected exit node should route the user's internet traffic")
}

// createExitNode creates an exit node routed by the exit peer. Its cleanup deletes it
// and waits for both user peers to lose access, so the next test starts clean.
func createExitNode(t *testing.T, name string, autoApply bool) api.ExitNode {
	t.Helper()
	node, err := srv.CreateExitNode(context.Background(), exitNodeRequest(name, autoApply, true, true))
	require.NoError(t, err, "create exit node %s", name)
	t.Cleanup(func() {
		_ = srv.DeleteExitNode(context.Background(), node.Id)
		requireNoAccess(t, env.alice, "no access should remain once the test's exit node is deleted")
		requireNoAccess(t, env.bob, "no access should remain once the test's exit node is deleted")
	})
	return node
}

func exitNodeRequest(name string, autoApply, enabled, peerEnabled bool) api.ExitNodeRequest {
	return api.ExitNodeRequest{
		Name:      name,
		Enabled:   enabled,
		AutoApply: &autoApply,
		Peers:     []api.ExitNodePeer{{PeerId: env.exitPeerID, Metric: 100, Enabled: peerEnabled}},
	}
}

func updateExitNode(t *testing.T, id string, req api.ExitNodeRequest) {
	t.Helper()
	_, err := srv.UpdateExitNode(context.Background(), id, req)
	require.NoError(t, err, "update exit node %s", id)
}

// createPolicy creates a policy giving the source groups access to the exit node.
func createPolicy(t *testing.T, name, exitNodeID string, sources ...string) *api.Policy {
	t.Helper()
	return createPolicyFrom(t, policyRequest(name, exitNodeID, true, sources...))
}

// createPolicyFrom creates the policy and deletes it when the test ends.
func createPolicyFrom(t *testing.T, req api.PolicyUpdate) *api.Policy {
	t.Helper()
	policy, err := srv.API().Policies.Create(context.Background(), req)
	require.NoError(t, err, "create policy %s", req.Name)
	t.Cleanup(func() {
		if policy.Id != nil {
			_ = srv.API().Policies.Delete(context.Background(), *policy.Id)
		}
	})
	return policy
}

func policyRequest(name, exitNodeID string, enabled bool, sources ...string) api.PolicyUpdate {
	return api.PolicyUpdate{
		Name:    name,
		Enabled: enabled,
		Rules: []api.PolicyRuleUpdate{{
			Name:                name,
			Enabled:             enabled,
			Action:              api.PolicyRuleUpdateActionAccept,
			Protocol:            api.PolicyRuleUpdateProtocolAll,
			Sources:             &sources,
			DestinationResource: &api.Resource{Id: exitNodeID, Type: api.ResourceTypeExitNode},
		}},
	}
}

func updatePolicy(t *testing.T, id *string, req api.PolicyUpdate) {
	t.Helper()
	require.NotNil(t, id, "the policy should have an ID")
	_, err := srv.API().Policies.Update(context.Background(), *id, api.PolicyCreate(req))
	require.NoError(t, err, "update policy %s", *id)
}

// setGroupPeers replaces the group's peers.
func setGroupPeers(t *testing.T, groupID string, peerIDs ...string) {
	t.Helper()
	grp, err := srv.API().Groups.Get(context.Background(), groupID)
	require.NoError(t, err, "get group %s", groupID)
	_, err = srv.API().Groups.Update(context.Background(), groupID, api.PutApiGroupsGroupIdJSONRequestBody{
		Name:  grp.Name,
		Peers: &peerIDs,
	})
	require.NoError(t, err, "update group %s", groupID)
}

// fetch requests the URL from inside the peer. It returns the body, whether the request
// reached the URL, and an error when the request could not be run in the peer at all.
func fetch(cl *harness.Client, url string) (string, bool, error) {
	code, out, err := cl.Exec(context.Background(), "wget", "-q", "-O", "-", "-T", "3", url)
	return strings.TrimSpace(out), err == nil && code == 0, err
}

// requireAccess waits until the peer reaches the target and returns the response body.
func requireAccess(t *testing.T, cl *harness.Client, msg string) string {
	t.Helper()
	return requireAccessTo(t, cl, env.target.URL(), msg)
}

// requireAccessTo waits until the peer reaches the URL and returns the response body.
func requireAccessTo(t *testing.T, cl *harness.Client, url, msg string) string {
	t.Helper()
	var body string
	require.Eventually(t, func() bool {
		var ok bool
		body, ok, _ = fetch(cl, url)
		return ok
	}, propagationTimeout, pollInterval, "%s: %s", cl.Hostname(), msg)
	return body
}

// requireNoAccess waits until the peer can no longer reach the target. One failed request
// can be a dropped packet, and a request that could not run proves nothing, so it takes
// revokedAfter failed requests in a row.
func requireNoAccess(t *testing.T, cl *harness.Client, msg string) {
	t.Helper()
	var failed int
	require.Eventually(t, func() bool {
		_, ok, err := fetch(cl, env.target.URL())
		if ok || err != nil {
			failed = 0
			return false
		}
		failed++
		return failed >= revokedAfter
	}, propagationTimeout, pollInterval, "%s: %s", cl.Hostname(), msg)
}

// assertStaysWithoutAccess checks that the peer cannot reach the target for the whole
// deny window.
func assertStaysWithoutAccess(t *testing.T, cl *harness.Client, msg string) {
	t.Helper()
	assertStaysWithoutAccessTo(t, cl, env.target.URL(), msg)
}

// assertStaysWithoutAccessTo checks that the peer cannot reach the URL for the whole
// deny window.
func assertStaysWithoutAccessTo(t *testing.T, cl *harness.Client, url, msg string) {
	t.Helper()
	assert.Never(t, func() bool {
		_, ok, _ := fetch(cl, url)
		return ok
	}, denyWindow, pollInterval, "%s: %s", cl.Hostname(), msg)
}

// disableAllToAllPolicies turns off the enabled policies that connect the All group to
// itself, and turns them back on when the test ends.
func disableAllToAllPolicies(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	policies, err := srv.API().Policies.List(ctx)
	require.NoError(t, err, "list policies")
	for _, policy := range policies {
		if !policy.Enabled || policy.Id == nil || !connectsAllToAll(policy) {
			continue
		}
		updatePolicy(t, policy.Id, policyUpdateFrom(policy, false))
		t.Cleanup(func() {
			_, err := srv.API().Policies.Update(ctx, *policy.Id, api.PolicyCreate(policyUpdateFrom(policy, true)))
			assert.NoError(t, err, "re-enable policy %s", policy.Name)
		})
	}
}

func connectsAllToAll(policy api.Policy) bool {
	for _, rule := range policy.Rules {
		if rule.Sources == nil || rule.Destinations == nil {
			continue
		}
		for _, src := range *rule.Sources {
			for _, dst := range *rule.Destinations {
				if src.Name == "All" && dst.Name == "All" {
					return true
				}
			}
		}
	}
	return false
}

// policyUpdateFrom rebuilds the policy as an update request with the policy set to
// enabled. Disabling turns every rule off; enabling keeps each rule as it was, so a rule
// that was off on its own stays off.
func policyUpdateFrom(policy api.Policy, enabled bool) api.PolicyUpdate {
	rules := make([]api.PolicyRuleUpdate, 0, len(policy.Rules))
	for _, rule := range policy.Rules {
		rules = append(rules, api.PolicyRuleUpdate{
			Id:                  rule.Id,
			Name:                rule.Name,
			Description:         rule.Description,
			Enabled:             enabled && rule.Enabled,
			Action:              api.PolicyRuleUpdateAction(rule.Action),
			Bidirectional:       rule.Bidirectional,
			Protocol:            api.PolicyRuleUpdateProtocol(rule.Protocol),
			Ports:               rule.Ports,
			PortRanges:          rule.PortRanges,
			Sources:             groupIDs(rule.Sources),
			Destinations:        groupIDs(rule.Destinations),
			SourceResource:      rule.SourceResource,
			DestinationResource: rule.DestinationResource,
			AuthorizedGroups:    rule.AuthorizedGroups,
		})
	}
	return api.PolicyUpdate{
		Name:                policy.Name,
		Description:         policy.Description,
		Enabled:             enabled,
		Rules:               rules,
		SourcePostureChecks: &policy.SourcePostureChecks,
	}
}

func groupIDs(groups *[]api.GroupMinimum) *[]string {
	if groups == nil {
		return nil
	}
	ids := make([]string, 0, len(*groups))
	for _, g := range *groups {
		ids = append(ids, g.Id)
	}
	return &ids
}

// exitPeerIP returns the exit peer's overlay address.
func exitPeerIP(t *testing.T) netip.Addr {
	t.Helper()
	peer, err := srv.API().Peers.Get(context.Background(), env.exitPeerID)
	require.NoError(t, err, "get the exit peer")
	ip, err := netip.ParseAddr(peer.Ip)
	require.NoError(t, err, "parse the exit peer's address")
	return ip
}

// setExitPeerIP moves the exit peer from oldIP to an address no peer uses, restores
// oldIP when the test ends, and returns the new address.
func setExitPeerIP(t *testing.T, oldIP netip.Addr) netip.Addr {
	t.Helper()
	ctx := context.Background()
	peers, err := srv.API().Peers.List(ctx)
	require.NoError(t, err, "list peers")
	used := make(map[netip.Addr]struct{}, len(peers))
	for _, p := range peers {
		if ip, err := netip.ParseAddr(p.Ip); err == nil {
			used[ip] = struct{}{}
		}
	}
	var newIP netip.Addr
	for octets := oldIP.As4(); ; {
		octets[3]++
		if octets[3] == 0 || octets[3] == 255 {
			octets[3] = 1
		}
		newIP = netip.AddrFrom4(octets)
		if _, ok := used[newIP]; !ok {
			break
		}
	}

	peer, err := srv.API().Peers.Get(ctx, env.exitPeerID)
	require.NoError(t, err, "get the exit peer")
	update := func(ip netip.Addr) error {
		addr := ip.String()
		_, err := srv.API().Peers.Update(ctx, env.exitPeerID, api.PeerRequest{
			Name:                        peer.Name,
			Ip:                          &addr,
			SshEnabled:                  peer.SshEnabled,
			LoginExpirationEnabled:      peer.LoginExpirationEnabled,
			InactivityExpirationEnabled: peer.InactivityExpirationEnabled,
		})
		return err
	}
	require.NoError(t, update(newIP), "move the exit peer to %s", newIP)
	t.Cleanup(func() {
		assert.NoError(t, update(oldIP), "restore the exit peer's address")
	})
	return newIP
}

// peerSeesAddress reports whether the client's status lists a peer at the address.
func peerSeesAddress(cl *harness.Client, addr netip.Addr) bool {
	_, out, err := cl.Exec(context.Background(), "netbird", "status", "--json")
	if err != nil {
		return false
	}
	var status struct {
		Peers struct {
			Details []struct {
				IP string `json:"netbirdIp"`
			} `json:"details"`
		} `json:"peers"`
	}
	if err := json.Unmarshal([]byte(out), &status); err != nil {
		return false
	}
	for _, peer := range status.Peers.Details {
		if ip, err := netip.ParseAddr(strings.Split(peer.IP, "/")[0]); err == nil && ip == addr {
			return true
		}
	}
	return false
}

// peerRule is a peer to peer rule between the groups, the kind of rule a policy with an
// exit node rule may not also hold.
func peerRule(name string, groups ...string) api.PolicyRuleUpdate {
	return api.PolicyRuleUpdate{
		Name:          name,
		Enabled:       true,
		Action:        api.PolicyRuleUpdateActionAccept,
		Protocol:      api.PolicyRuleUpdateProtocolAll,
		Bidirectional: true,
		Sources:       &groups,
		Destinations:  &groups,
	}
}

// requireUnprocessable requires the management API to have rejected the request as
// invalid.
func requireUnprocessable(t *testing.T, err error, msg string) {
	t.Helper()
	var apiErr *rest.APIError
	require.ErrorAs(t, err, &apiErr, msg)
	require.Equal(t, http.StatusUnprocessableEntity, apiErr.StatusCode, "%s: %s", msg, apiErr.Message)
}

// networkStatus returns the selection status that `netbird networks list` prints for the
// network with the given ID, and whether the list holds that network.
func networkStatus(cl *harness.Client, id string) (string, bool) {
	_, out, err := cl.Exec(context.Background(), "netbird", "networks", "list")
	if err != nil {
		return "", false
	}
	var inEntry bool
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if entryID, ok := strings.CutPrefix(line, "- ID: "); ok {
			inEntry = entryID == id
			continue
		}
		if status, ok := strings.CutPrefix(line, "Status: "); ok && inEntry {
			return status, true
		}
	}
	return "", false
}
