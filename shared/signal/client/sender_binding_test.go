package client

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/encryption"
	"github.com/netbirdio/netbird/shared/signal/proto"
)

func newBindingClient(t *testing.T) *GrpcClient {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	return &GrpcClient{key: key, publicKey: key.PublicKey(), sharedKeys: encryption.NewSharedKeyCache(key)}
}

func offerFrom(from, to *GrpcClient) *proto.Message {
	return &proto.Message{
		Key:       from.key.PublicKey().String(),
		RemoteKey: to.key.PublicKey().String(),
		Body:      &proto.Body{Type: proto.Body_OFFER, Payload: "ufrag:pwd"},
	}
}

func TestSenderKey_DeliveredToRecipient(t *testing.T) {
	a, b := newBindingClient(t), newBindingClient(t)
	msg := offerFrom(a, b)

	sealed, err := a.encryptMessage(msg)
	require.NoError(t, err)
	assert.Nil(t, msg.Body.SenderKey, "the caller's body must not be mutated")

	got, err := b.decryptMessage(sealed)
	require.NoError(t, err)
	aPub := a.key.PublicKey()
	assert.Equal(t, aPub[:], got.GetBody().GetSenderKey(), "the body must carry the sender's key")
	assert.Equal(t, "ufrag:pwd", got.GetBody().GetPayload(), "payload must survive the round trip")
}

// The box key A and B share is the same in both directions, so the Signal service can
// hand A's own message back to A as if B had sent it. The sender key inside the body
// must make A drop it.
func TestSenderKey_ReflectedMessageDropped(t *testing.T) {
	a, b := newBindingClient(t), newBindingClient(t)

	sealed, err := a.encryptMessage(offerFrom(a, b))
	require.NoError(t, err)

	reflected := &proto.EncryptedMessage{
		Key:       b.key.PublicKey().String(),
		RemoteKey: a.key.PublicKey().String(),
		Body:      sealed.Body,
	}
	_, err = a.decryptMessage(reflected)
	assert.Error(t, err, "a message reflected back to its sender must be dropped")
}

// Older clients do not set the sender key; their messages must still be accepted.
func TestSenderKey_LegacyMessageAccepted(t *testing.T) {
	a, b := newBindingClient(t), newBindingClient(t)
	msg := offerFrom(a, b)

	body, err := a.sharedKeys.EncryptMessage(b.key.PublicKey(), msg.Body)
	require.NoError(t, err)
	legacy := &proto.EncryptedMessage{Key: msg.Key, RemoteKey: msg.RemoteKey, Body: body}

	got, err := b.decryptMessage(legacy)
	require.NoError(t, err)
	assert.Nil(t, got.GetBody().SenderKey, "a legacy body carries no sender key")
	assert.Equal(t, "ufrag:pwd", got.GetBody().GetPayload(), "a legacy message must be delivered")
}

// The receiver looks peers up by the decrypted message's key, so a non-canonical base64
// spelling of a sender's key in the envelope must come out in its canonical form, or it
// would slip past the per-peer checks as an unknown peer.
func TestDecryptMessage_CanonicalSenderKey(t *testing.T) {
	a, b := newBindingClient(t), newBindingClient(t)
	sealed, err := a.encryptMessage(offerFrom(a, b))
	require.NoError(t, err)

	canonical := a.key.PublicKey().String()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	// The last data character of a 32-byte key carries two unused bits; flipping one
	// spells the same key differently.
	last := strings.IndexByte(alphabet, canonical[42])
	alias := canonical[:42] + string(alphabet[last^1]) + canonical[43:]
	aliasKey, err := wgtypes.ParseKey(alias)
	require.NoError(t, err)
	require.Equal(t, canonical, aliasKey.String(), "the alias must decode to the same key")
	sealed.Key = alias

	got, err := b.decryptMessage(sealed)
	require.NoError(t, err)
	assert.Equal(t, canonical, got.GetKey(), "the decrypted message must carry the canonical sender key")
}
