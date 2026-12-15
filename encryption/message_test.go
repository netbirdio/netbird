package encryption

import (
	"bytes"
	"testing"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/encryption/testprotos"
)

// The v2 proto.Marshal returns zero bytes for a nil message where the old
// github.com/golang/protobuf Marshal returned an error. Refusing it keeps a nil update
// from reaching the peer as an empty message.
func TestEncryptMessageRejectsNil(t *testing.T) {
	ourKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	remoteKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)

	var nilMsg *testprotos.TestMessage
	_, err = EncryptMessage(remoteKey.PublicKey(), ourKey, nilMsg)
	assert.ErrorIs(t, err, errNilMessage, "typed nil message must be refused")

	cache := NewSharedKeyCache(ourKey)
	defer cache.Close()
	_, err = cache.EncryptMessage(remoteKey.PublicKey(), nilMsg)
	assert.ErrorIs(t, err, errNilMessage, "typed nil message must be refused by the shared key cache")

	encrypted, err := EncryptMessage(remoteKey.PublicKey(), ourKey, &testprotos.TestMessage{})
	assert.NoError(t, err)
	assert.NotEmpty(t, encrypted, "an empty but valid message still encrypts")
}

// A marshal failure must not log the message itself: Login and Sync bodies carry setup keys
// and JWTs. Invalid UTF-8 in a proto3 string field is a reliable way to make Marshal fail.
func TestEncryptMessageMarshalFailureDoesNotLogPayload(t *testing.T) {
	var buf bytes.Buffer
	prev := log.StandardLogger().Out
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)

	const secret = "SECRET-SETUP-KEY"
	_, err = EncryptMessage(key.PublicKey(), key, &testprotos.TestMessage{Body: secret + "\xff"})
	require.Error(t, err, "invalid UTF-8 must fail to marshal")

	assert.NotEmpty(t, buf.String(), "the marshal failure should be logged")
	assert.NotContains(t, buf.String(), secret, "the log must not contain the message payload")
}
