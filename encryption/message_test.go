package encryption

import (
	"testing"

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
