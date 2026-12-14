package signalguard

import (
	"testing"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	sProto "github.com/netbirdio/netbird/shared/signal/proto"
)

const (
	legacyPeer   = "legacy-peer-key"
	upgradedPeer = "upgraded-peer-key"
)

func remotePeers() []*mgmProto.RemotePeerConfig {
	return []*mgmProto.RemotePeerConfig{
		{WgPubKey: legacyPeer},
		{WgPubKey: upgradedPeer, SignalMessageVersion: int32(sProto.MessageVersion1), PqMlkemMode: mgmProto.PQMLKEMMode_PQMLKEMModePermissive},
	}
}

// message builds a body without (boot, seq), as a legacy peer sends it.
func message(from string, senderKey []byte) *sProto.Message {
	return &sProto.Message{Key: from, Body: &sProto.Body{Type: sProto.Body_OFFER, SenderKey: senderKey}}
}

// stamped builds a body as a version 1 peer sends it.
func stamped(from string, boot, seq uint64) *sProto.Message {
	msg := message(from, []byte("sender"))
	msg.Body.Boot = &boot
	msg.Body.Seq = &seq
	return msg
}

func upgradedGuard() *Guard {
	g := &Guard{}
	g.SetPeerVersions(remotePeers(), true)
	return g
}

func TestGuard_ZeroValueAcceptsLegacyBodies(t *testing.T) {
	var g Guard
	assert.True(t, g.Accept(message(upgradedPeer, nil)), "without a network map every peer is legacy")
}

func TestGuard_SenderKeyRequiredFromVersion1(t *testing.T) {
	var g Guard
	g.SetPeerVersions(remotePeers(), true)

	assert.True(t, g.Accept(message(legacyPeer, nil)), "a legacy peer may omit the sender key")
	assert.False(t, g.Accept(message(upgradedPeer, nil)), "a version 1 peer always sends its sender key")
	assert.False(t, g.Accept(message(upgradedPeer, []byte{})), "an empty sender key is no sender key")
	assert.True(t, g.Accept(stamped(upgradedPeer, 1, 1)), "a version 1 body with sender key passes")
	assert.True(t, g.Accept(message("unknown-peer", nil)), "a peer Management did not list is legacy")
}

func TestGuard_VersionFollowsTheLatestNetworkMap(t *testing.T) {
	var g Guard
	g.SetPeerVersions(remotePeers(), true)
	require.False(t, g.Accept(message(upgradedPeer, nil)))

	// The peer is reported at version 0 again, e.g. after a downgrade.
	g.SetPeerVersions([]*mgmProto.RemotePeerConfig{{WgPubKey: upgradedPeer}}, true)
	assert.True(t, g.Accept(message(upgradedPeer, nil)), "a peer back at version 0 is legacy again")
}

// A replayed or reflected body only matters when it carries ML-KEM material, so
// peers are checked only when both sides run the exchange.
func TestGuard_ChecksOnlyWhenBothSidesRunMLKEM(t *testing.T) {
	var g Guard
	g.SetPeerVersions(remotePeers(), false)
	assert.True(t, g.Accept(message(upgradedPeer, nil)), "without local ML-KEM no peer is checked")

	g.SetPeerVersions([]*mgmProto.RemotePeerConfig{
		{WgPubKey: upgradedPeer, SignalMessageVersion: int32(sProto.MessageVersion1)},
	}, true)
	assert.True(t, g.Accept(message(upgradedPeer, nil)), "a remote without ML-KEM is not checked")

	g.SetPeerVersions(remotePeers(), true)
	assert.False(t, g.Accept(message(upgradedPeer, nil)), "both sides on ML-KEM: the version is enforced")
}

func TestGuard_WarnsOncePerPeer(t *testing.T) {
	hook := logtest.NewGlobal()
	t.Cleanup(hook.Reset)
	level := log.GetLevel()
	log.SetLevel(log.DebugLevel)
	t.Cleanup(func() { log.SetLevel(level) })

	var g Guard
	g.SetPeerVersions(remotePeers(), true)

	for range 3 {
		require.False(t, g.Accept(message(upgradedPeer, nil)))
	}
	assert.Equal(t, 1, countLevel(hook, log.WarnLevel), "repeated drops must warn once")
	assert.Equal(t, 2, countLevel(hook, log.DebugLevel), "later drops log at debug")

	// Forgetting the peer resets the warning, so a peer that comes back warns again.
	g.SetPeerVersions(nil, true)
	g.SetPeerVersions(remotePeers(), true)
	require.False(t, g.Accept(message(upgradedPeer, nil)))
	assert.Equal(t, 2, countLevel(hook, log.WarnLevel), "a peer removed and listed again warns again")
}

func countLevel(hook *logtest.Hook, level log.Level) int {
	n := 0
	for _, e := range hook.AllEntries() {
		if e.Level == level {
			n++
		}
	}
	return n
}

func TestGuard_BootSeqRequiredFromVersion1(t *testing.T) {
	g := upgradedGuard()

	assert.True(t, g.Accept(message(legacyPeer, []byte("sender"))), "a legacy peer may omit boot and seq")
	assert.False(t, g.Accept(message(upgradedPeer, []byte("sender"))), "a version 1 peer always sends boot and seq")
	assert.False(t, g.Accept(stamped(upgradedPeer, 0, 1)), "boot 0 is no boot")
	assert.False(t, g.Accept(stamped(upgradedPeer, 1, 0)), "seq 0 is no seq")
}

func TestGuard_ReplayWindow(t *testing.T) {
	g := upgradedGuard()

	require.True(t, g.Accept(stamped(upgradedPeer, 1, 10)), "the first pair from a peer is trusted")
	assert.False(t, g.Accept(stamped(upgradedPeer, 1, 10)), "a pair seen before is a replay")
	assert.True(t, g.Accept(stamped(upgradedPeer, 1, 12)), "a higher seq is fresh")
	assert.True(t, g.Accept(stamped(upgradedPeer, 1, 11)), "a seq reordered within the window is fresh once")
	assert.False(t, g.Accept(stamped(upgradedPeer, 1, 11)), "a reordered seq is accepted only once")

	require.True(t, g.Accept(stamped(upgradedPeer, 1, 12+replayWindow)))
	assert.False(t, g.Accept(stamped(upgradedPeer, 1, 12)), "a seq a full window below the highest is too old")
	assert.True(t, g.Accept(stamped(upgradedPeer, 1, 13)), "a seq just inside the window and unseen is fresh")

	// A jump of more than a window must clear the bitmap, not keep stale bits.
	require.True(t, g.Accept(stamped(upgradedPeer, 1, 1000)))
	assert.True(t, g.Accept(stamped(upgradedPeer, 1, 999)), "a seq below a large jump is unseen")
	assert.False(t, g.Accept(stamped(upgradedPeer, 1, 1000)), "the highest seq stays seen after the jump")
}

func TestGuard_BootOrdersStarts(t *testing.T) {
	hook := logtest.NewGlobal()
	t.Cleanup(hook.Reset)
	g := upgradedGuard()

	require.True(t, g.Accept(stamped(upgradedPeer, 7, 41)))
	assert.True(t, g.Accept(stamped(upgradedPeer, 8, 1)), "a restarted peer starts over at a newer boot")
	assert.True(t, g.Accept(stamped(upgradedPeer, 8, 2)), "the new boot's sequence continues")
	assert.False(t, g.Accept(stamped(upgradedPeer, 7, 42)), "a body from an older boot is a replay")
	assert.False(t, g.Accept(stamped(upgradedPeer, 7, 43)), "every body from an older boot is dropped")
	assert.Equal(t, 1, countLevel(hook, log.WarnLevel), "an older boot warns once per peer")

	assert.False(t, g.Accept(stamped(upgradedPeer, 8, 2)), "a duplicate is dropped")
	assert.Equal(t, 1, countLevel(hook, log.WarnLevel), "a duplicate from a Signal retry must not warn")
}

// A peer reported below version 1 is no longer checked, so its replay state must not
// outlive that report and pin memory for a peer that may never upgrade again.
func TestGuard_ReplayStateForgottenBelowVersion1(t *testing.T) {
	g := upgradedGuard()
	require.True(t, g.Accept(stamped(upgradedPeer, 7, 41)))

	g.SetPeerVersions([]*mgmProto.RemotePeerConfig{{WgPubKey: upgradedPeer}}, true)
	g.SetPeerVersions(remotePeers(), true)

	assert.True(t, g.Accept(stamped(upgradedPeer, 1, 1)), "a peer back at version 1 starts with no history")
}
