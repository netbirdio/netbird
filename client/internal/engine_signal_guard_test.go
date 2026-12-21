package internal

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/peerstore"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	signal "github.com/netbirdio/netbird/shared/signal/client"
	sProto "github.com/netbirdio/netbird/shared/signal/proto"
)

// TestEngine_SignalHandlerDropsLegacyBodyFromUpgradedPeer drives the real Signal receive
// handler. The engine has no conn for either peer, so a message that passes the guard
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

	offer := func(from string, senderKey []byte) *sProto.Message {
		return &sProto.Message{Key: from, Body: &sProto.Body{Type: sProto.Body_OFFER, SenderKey: senderKey}}
	}

	assert.NoError(t, handle(offer(upgradedPeer, nil)), "a body without sender key from a version 1 peer is dropped")
	assert.ErrorContains(t, handle(offer(upgradedPeer, []byte("sender"))), "wrongly addressed", "a version 1 body with sender key is processed")
	assert.ErrorContains(t, handle(offer(legacyPeer, nil)), "wrongly addressed", "a legacy peer may omit the sender key")
}
