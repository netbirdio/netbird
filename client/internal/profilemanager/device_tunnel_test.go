package profilemanager

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func withDeviceTunnelStatePath(t *testing.T) string {
	t.Helper()
	orig := DeviceTunnelProfileStatePath
	path := filepath.Join(t.TempDir(), "device_profile.json")
	DeviceTunnelProfileStatePath = path
	t.Cleanup(func() { DeviceTunnelProfileStatePath = orig })
	return path
}

func TestGetDeviceTunnelProfile_NotConfigured(t *testing.T) {
	withDeviceTunnelStatePath(t)

	state, ok, err := (&ServiceManager{}).GetDeviceTunnelProfile()

	require.NoError(t, err)
	assert.False(t, ok)
	assert.Empty(t, state.ID)
}

func TestGetDeviceTunnelProfile_Configured(t *testing.T) {
	path := withDeviceTunnelStatePath(t)

	b, err := json.Marshal(DeviceTunnelState{ID: "abc123", Mode: DeviceTunnelModeFallback})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, b, 0600))

	state, ok, err := (&ServiceManager{}).GetDeviceTunnelProfile()

	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, ID("abc123"), state.ID)
	assert.Equal(t, DeviceTunnelModeFallback, state.Mode)
}

func TestGetDeviceTunnelProfile_MissingModeDefaultsToAlways(t *testing.T) {
	path := withDeviceTunnelStatePath(t)

	require.NoError(t, os.WriteFile(path, []byte(`{"name":"abc123"}`), 0600))

	state, ok, err := (&ServiceManager{}).GetDeviceTunnelProfile()

	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, DeviceTunnelModeAlways, state.Mode)
}

func TestGetDeviceTunnelProfile_UnrecognizedModeDefaultsToAlways(t *testing.T) {
	path := withDeviceTunnelStatePath(t)

	require.NoError(t, os.WriteFile(path, []byte(`{"name":"abc123","mode":"bogus"}`), 0600))

	state, ok, err := (&ServiceManager{}).GetDeviceTunnelProfile()

	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, DeviceTunnelModeAlways, state.Mode)
}

func TestGetDeviceTunnelProfile_EmptyIDTreatedAsUnconfigured(t *testing.T) {
	path := withDeviceTunnelStatePath(t)

	require.NoError(t, os.WriteFile(path, []byte(`{"name":""}`), 0600))

	state, ok, err := (&ServiceManager{}).GetDeviceTunnelProfile()

	require.NoError(t, err)
	assert.False(t, ok)
	assert.Empty(t, state.ID)
}

func TestGetDeviceTunnelProfile_MalformedFileErrors(t *testing.T) {
	path := withDeviceTunnelStatePath(t)

	require.NoError(t, os.WriteFile(path, []byte(`not json`), 0600))

	_, ok, err := (&ServiceManager{}).GetDeviceTunnelProfile()

	assert.Error(t, err)
	assert.False(t, ok)
}

func withDeviceTunnelPendingRestorePath(t *testing.T) string {
	t.Helper()
	orig := DeviceTunnelPendingRestorePath
	path := filepath.Join(t.TempDir(), "device_tunnel_pending_restore.json")
	DeviceTunnelPendingRestorePath = path
	t.Cleanup(func() { DeviceTunnelPendingRestorePath = orig })
	return path
}

func TestDeviceTunnelPendingRestore_NoneRecorded(t *testing.T) {
	withDeviceTunnelPendingRestorePath(t)

	state, ok, err := (&ServiceManager{}).GetDeviceTunnelPendingRestore()

	require.NoError(t, err)
	assert.False(t, ok)
	assert.Nil(t, state)
}

func TestDeviceTunnelPendingRestore_SetThenGet(t *testing.T) {
	withDeviceTunnelPendingRestorePath(t)
	sm := &ServiceManager{}

	require.NoError(t, sm.SetDeviceTunnelPendingRestore(&ActiveProfileState{ID: "abc123", Username: "alice"}))

	state, ok, err := sm.GetDeviceTunnelPendingRestore()
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, ID("abc123"), state.ID)
	assert.Equal(t, "alice", state.Username,
		"Username must round-trip: it is the only thing telling two users' same-ID legacy profiles apart")
}

func TestDeviceTunnelPendingRestore_SetEmptyIDErrors(t *testing.T) {
	withDeviceTunnelPendingRestorePath(t)

	err := (&ServiceManager{}).SetDeviceTunnelPendingRestore(&ActiveProfileState{})

	assert.Error(t, err)
}

func TestDeviceTunnelPendingRestore_ClearRemovesIt(t *testing.T) {
	withDeviceTunnelPendingRestorePath(t)
	sm := &ServiceManager{}
	require.NoError(t, sm.SetDeviceTunnelPendingRestore(&ActiveProfileState{ID: "abc123"}))

	require.NoError(t, sm.ClearDeviceTunnelPendingRestore())

	_, ok, err := sm.GetDeviceTunnelPendingRestore()
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestDeviceTunnelPendingRestore_ClearWithoutOneIsNotAnError(t *testing.T) {
	withDeviceTunnelPendingRestorePath(t)

	err := (&ServiceManager{}).ClearDeviceTunnelPendingRestore()

	assert.NoError(t, err)
}
