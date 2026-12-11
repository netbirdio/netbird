package internal

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/netbirdio/netbird/client/internal/pqkem"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

func TestPQFloorFromProto(t *testing.T) {
	tests := []struct {
		name string
		in   mgmProto.PQMLKEMMode
		want pqkem.Mode
	}{
		{name: "unspecified", in: mgmProto.PQMLKEMMode_PQMLKEMModeUnspecified, want: pqkem.ModeOff},
		{name: "permissive", in: mgmProto.PQMLKEMMode_PQMLKEMModePermissive, want: pqkem.ModePermissive},
		{name: "strict", in: mgmProto.PQMLKEMMode_PQMLKEMModeStrict, want: pqkem.ModeStrict},
		// The protocol says a value the client does not know means no floor.
		{name: "unknown", in: mgmProto.PQMLKEMMode(42), want: pqkem.ModeOff},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, pqFloorFromProto(tt.in), "floor converted from %v", tt.in)
		})
	}
}

// A floor change restarts the engine only when it changes the mode the engine runs: a
// floor below the local mode changes nothing.
func TestPQModeChanged(t *testing.T) {
	tests := []struct {
		name    string
		enabled bool
		strict  bool
		running pqkem.Mode
		floor   mgmProto.PQMLKEMMode
		want    bool
	}{
		{name: "no floor, unchanged", running: pqkem.ModeOff, floor: mgmProto.PQMLKEMMode_PQMLKEMModeUnspecified, want: false},
		{name: "floor raises off to permissive", running: pqkem.ModeOff, floor: mgmProto.PQMLKEMMode_PQMLKEMModePermissive, want: true},
		{name: "floor raises permissive to strict", enabled: true, running: pqkem.ModePermissive, floor: mgmProto.PQMLKEMMode_PQMLKEMModeStrict, want: true},
		{name: "floor cleared drops back to local", running: pqkem.ModeStrict, floor: mgmProto.PQMLKEMMode_PQMLKEMModeUnspecified, want: true},
		{name: "floor below local strict", enabled: true, strict: true, running: pqkem.ModeStrict, floor: mgmProto.PQMLKEMMode_PQMLKEMModePermissive, want: false},
		{name: "floor cleared, local strict stays", enabled: true, strict: true, running: pqkem.ModeStrict, floor: mgmProto.PQMLKEMMode_PQMLKEMModeUnspecified, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := &Engine{config: &EngineConfig{MLKEMEnabled: tt.enabled, MLKEMStrict: tt.strict}, pqMode: tt.running}
			got := e.pqModeChanged(&mgmProto.PeerConfig{PqMlkemMode: tt.floor})
			assert.Equal(t, tt.want, got, "restart needed")
		})
	}
}

// Permissive, strict and any value this client does not know all mean the remote runs
// ML-KEM; only unspecified leaves the Signal-driven logic in charge.
func TestRemoteRunsMLKEM(t *testing.T) {
	tests := []struct {
		mode mgmProto.PQMLKEMMode
		want bool
	}{
		{mode: mgmProto.PQMLKEMMode_PQMLKEMModeUnspecified, want: false},
		{mode: mgmProto.PQMLKEMMode_PQMLKEMModePermissive, want: true},
		{mode: mgmProto.PQMLKEMMode_PQMLKEMModeStrict, want: true},
		{mode: mgmProto.PQMLKEMMode(42), want: true},
	}
	for _, tt := range tests {
		got := remoteRunsMLKEM(&mgmProto.RemotePeerConfig{PqMlkemMode: tt.mode})
		assert.Equal(t, tt.want, got, "remote mode %v", tt.mode)
	}
}
