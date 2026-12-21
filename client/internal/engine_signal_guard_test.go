package internal

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/peerstore"
	"github.com/netbirdio/netbird/client/internal/signalsession"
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

// TestEngine_SignalHandlerHoldsSessionPeersToTheSession drives the real Signal receive
// handler with the session manager the engine builds. A HELLO and a body outside a
// session must stop before any conn lookup, so neither can wake a lazy connection, and
// the HELLO is answered through Signal.
func TestEngine_SignalHandlerHoldsSessionPeersToTheSession(t *testing.T) {
	const v1Peer, v2Peer = "v1-peer-key", "v2-peer-key"

	ctx, cancel := context.WithCancel(context.Background())
	handlers := make(chan func(*sProto.Message) error, 1)
	sent := make(chan *sProto.Message, 8)
	client := &signal.MockClient{
		ReceiveFunc: func(ctx context.Context, h func(*sProto.Message) error) error {
			handlers <- h
			<-ctx.Done()
			return nil
		},
		SendFunc: func(msg *sProto.Message) error {
			sent <- msg
			return nil
		},
	}
	e := &Engine{
		ctx:            ctx,
		clientCancel:   cancel,
		syncMsgMux:     &sync.Mutex{},
		peerStore:      peerstore.NewConnStore(),
		signal:         client,
		signalSessions: signalsession.NewManager(client, "local-key", sProto.SupportedMessageVersion),
	}
	t.Cleanup(func() {
		cancel()
		e.signalSessions.Stop()
		e.shutdownWg.Wait()
	})
	e.signalSessions.Start(ctx)
	e.signalSessions.SetPeers([]*mgmProto.RemotePeerConfig{
		{WgPubKey: v1Peer, SignalMessageVersion: int32(sProto.MessageVersion1)},
		{WgPubKey: v2Peer, SignalMessageVersion: int32(sProto.MessageVersion2)},
	})
	require.NoError(t, e.receiveSignalEvents())

	var handle func(*sProto.Message) error
	select {
	case handle = <-handlers:
	case <-time.After(5 * time.Second):
		t.Fatal("the engine never registered its Signal handler")
	}

	nonce := uint64(7)
	hello := &sProto.Message{Key: v2Peer, Body: &sProto.Body{Type: sProto.Body_HELLO, SessionNonce: &nonce, EchoNonce: new(uint64)}}
	assert.NoError(t, handle(hello), "a HELLO never reaches a conn")

	select {
	case reply := <-sent:
		assert.Equal(t, v2Peer, reply.GetRemoteKey(), "the HELLO is answered to its sender")
		assert.Equal(t, sProto.Body_HELLO, reply.GetBody().GetType(), "the answer is a HELLO")
		assert.Equal(t, nonce, reply.GetBody().GetEchoNonce(), "the answer echoes the proposed nonce")
	case <-time.After(5 * time.Second):
		t.Fatal("the HELLO was never answered")
	}

	offer := func(from string) *sProto.Message {
		return &sProto.Message{Key: from, Body: &sProto.Body{Type: sProto.Body_OFFER, SenderKey: []byte("sender")}}
	}
	assert.NoError(t, handle(offer(v2Peer)), "an OFFER outside the session never reaches a conn")
	assert.ErrorContains(t, handle(offer(v1Peer)), "wrongly addressed", "a version 1 peer runs no session")
}
