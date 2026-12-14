package internal

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/iface"
	"github.com/netbirdio/netbird/client/internal/peer"
	"github.com/netbirdio/netbird/client/internal/peerstore"
	"github.com/netbirdio/netbird/client/internal/signalguard"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	signal "github.com/netbirdio/netbird/shared/signal/client"
	sProto "github.com/netbirdio/netbird/shared/signal/proto"
)

// TestEngine_SignalHandlerDropsLegacyBodyFromUpgradedPeer drives the real Signal receive
// handler, for the sender key and replay checks. The engine has no conn for either peer, so a message that passes the guard
// fails with "wrongly addressed", while a dropped one returns nil before the lookup.
func TestEngine_SignalHandlerDropsLegacyBodyFromUpgradedPeer(t *testing.T) {
	const legacyPeer, upgradedPeer = "legacy-peer-key", "upgraded-peer-key"

	ctx, cancel := context.WithCancel(context.Background())
	handlers := make(chan func(*sProto.Message) error, 1)
	e := &Engine{
		ctx:          ctx,
		clientCancel: cancel,
		syncMsgMux:   &sync.Mutex{},
		peerStore:    peerstore.NewConnStore(),
		signalGuard:  &signalguard.Guard{},
		signal: &signal.MockClient{ReceiveFunc: func(ctx context.Context, h func(*sProto.Message) error) error {
			handlers <- h
			<-ctx.Done()
			return nil
		}},
	}
	t.Cleanup(func() {
		cancel()
		e.shutdownWg.Wait()
	})
	e.signalGuard.SetPeerVersions([]*mgmProto.RemotePeerConfig{
		{WgPubKey: legacyPeer},
		{WgPubKey: upgradedPeer, SignalMessageVersion: int32(sProto.MessageVersion1), PqMlkemMode: mgmProto.PQMLKEMMode_PQMLKEMModePermissive},
	}, true)
	require.NoError(t, e.receiveSignalEvents())

	var handle func(*sProto.Message) error
	select {
	case handle = <-handlers:
	case <-time.After(5 * time.Second):
		t.Fatal("the engine never registered its Signal handler")
	}

	offer := func(from string, senderKey []byte, seq uint64) *sProto.Message {
		boot := uint64(1)
		return &sProto.Message{Key: from, Body: &sProto.Body{Type: sProto.Body_OFFER, SenderKey: senderKey, Boot: &boot, Seq: &seq}}
	}

	assert.NoError(t, handle(offer(upgradedPeer, nil, 1)), "a body without sender key from a version 1 peer is dropped")
	assert.ErrorContains(t, handle(offer(upgradedPeer, []byte("sender"), 1)), "wrongly addressed", "a version 1 body with sender key is processed")
	assert.NoError(t, handle(offer(upgradedPeer, []byte("sender"), 1)), "a replayed version 1 body is dropped")
	assert.ErrorContains(t, handle(offer(legacyPeer, nil, 1)), "wrongly addressed", "a legacy peer may omit the sender key")
	assert.ErrorContains(t, handle(offer(legacyPeer, nil, 1)), "wrongly addressed", "a legacy peer is not checked for replays")
}

// ConnectClient builds a new Engine on every reconnect. A replay accepted by one engine
// must stay rejected by the next one, or every engine restart reopens the window to all
// recorded messages of the peer's current boot.
func TestNewEngine_SignalReplayStateSurvivesRestart(t *testing.T) {
	const upgradedPeer = "upgraded-peer-key"

	newEngine := func(guard *signalguard.Guard) *Engine {
		key, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		return NewEngine(ctx, cancel, &EngineConfig{WgPrivateKey: key, MTU: iface.DefaultMTU}, EngineServices{
			SignalClient:   &signal.MockClient{},
			StatusRecorder: peer.NewRecorder("https://mgm"),
			SignalGuard:    guard,
		}, MobileDependency{})
	}
	boot, seq := uint64(3), uint64(7)
	msg := &sProto.Message{Key: upgradedPeer, Body: &sProto.Body{SenderKey: []byte("sender"), Boot: &boot, Seq: &seq}}
	versions := []*mgmProto.RemotePeerConfig{{WgPubKey: upgradedPeer, SignalMessageVersion: int32(sProto.MessageVersion1), PqMlkemMode: mgmProto.PQMLKEMMode_PQMLKEMModePermissive}}

	shared := &signalguard.Guard{}
	first := newEngine(shared)
	first.signalGuard.SetPeerVersions(versions, true)
	require.True(t, first.signalGuard.Accept(msg), "the first delivery is fresh")

	restarted := newEngine(shared)
	restarted.signalGuard.SetPeerVersions(versions, true)
	assert.False(t, restarted.signalGuard.Accept(msg), "a restarted engine must still reject the replay")

	standalone := newEngine(nil)
	require.NotNil(t, standalone.signalGuard, "an engine without a shared guard gets its own")
	standalone.signalGuard.SetPeerVersions(versions, true)
	assert.True(t, standalone.signalGuard.Accept(msg), "a separate guard has no history")
}
