package internal

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/profilemanager"
)

// An engine restart in the same process must get a newer boot even when the clock
// went back and there is no file to remember the last one.
func TestConnectClient_SignalBootGrowsAcrossEngineStarts(t *testing.T) {
	cfg, err := profilemanager.CreateInMemoryConfig(profilemanager.ConfigInput{})
	require.NoError(t, err)
	ahead := uint64(time.Now().Add(time.Hour).UnixNano())
	c := &ConnectClient{config: cfg, signalBoot: ahead}

	assert.Equal(t, ahead+1, c.nextSignalBoot(), "the previous engine's boot must win over a clock that went back")
	assert.Equal(t, ahead+2, c.nextSignalBoot(), "every engine start must get a newer boot")
}
