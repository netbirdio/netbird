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

func message(from string, senderKey []byte) *sProto.Message {
	return &sProto.Message{Key: from, Body: &sProto.Body{Type: sProto.Body_OFFER, SenderKey: senderKey}}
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
	assert.True(t, g.Accept(message(upgradedPeer, []byte("sender"))), "a version 1 body with sender key passes")
	assert.True(t, g.Accept(message("unknown-peer", nil)), "a peer Management did not list is legacy")
}

func TestGuard_VersionFollowsTheLatestNetworkMap(t *testing.T) {
	var g Guard
	g.SetPeerVersions(remotePeers(), true)
	require.False(t, g.Accept(message(upgradedPeer, nil)))

	// The peer is reported at version 0 again, e.g. after a downgrade.
	g.SetPeerVersions([]*mgmProto.RemotePeerConfig{{
		WgPubKey:             upgradedPeer,
		SignalMessageVersion: int32(sProto.MessageVersionLegacy),
		PqMlkemMode:          mgmProto.PQMLKEMMode_PQMLKEMModePermissive,
	}}, true)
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
