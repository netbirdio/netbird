//go:build !android && !ios && !freebsd && !js

package services

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/netbirdio/netbird/client/proto"
)

func TestRunningConfigFromProto_Nil(t *testing.T) {
	assert.Nil(t, runningConfigFromProto(nil), "missing running config should stay nil so the UI shows no reconnect note")
}

func TestRunningConfigFromProto_Scalars(t *testing.T) {
	got := runningConfigFromProto(&proto.RunningConfig{
		InterfaceName: "wt7",
		WireguardPort: 51830,
		Mtu:           1380,
	})

	assert.Equal(t, &RunningConfig{
		InterfaceName: "wt7",
		WireguardPort: 51830,
		MTU:           1380,
	}, got, "scalar fields should map one to one")
}

// Each case sets exactly one flag, so a getter wired to the wrong field shows up
// as a mismatch instead of being hidden by another flag with the same value.
func TestRunningConfigFromProto_Flags(t *testing.T) {
	tests := []struct {
		name string
		in   *proto.RunningConfig
		want *RunningConfig
	}{
		{"NetworkMonitor", &proto.RunningConfig{NetworkMonitor: true}, &RunningConfig{NetworkMonitor: true}},
		{"DisableDNS", &proto.RunningConfig{DisableDns: true}, &RunningConfig{DisableDNS: true}},
		{"DisableClientRoutes", &proto.RunningConfig{DisableClientRoutes: true}, &RunningConfig{DisableClientRoutes: true}},
		{"DisableServerRoutes", &proto.RunningConfig{DisableServerRoutes: true}, &RunningConfig{DisableServerRoutes: true}},
		{"DisableIPv6", &proto.RunningConfig{DisableIpv6: true}, &RunningConfig{DisableIPv6: true}},
		{"BlockInbound", &proto.RunningConfig{BlockInbound: true}, &RunningConfig{BlockInbound: true}},
		{"BlockLANAccess", &proto.RunningConfig{BlockLanAccess: true}, &RunningConfig{BlockLANAccess: true}},
		{"RosenpassEnabled", &proto.RunningConfig{RosenpassEnabled: true}, &RunningConfig{RosenpassEnabled: true}},
		{"RosenpassPermissive", &proto.RunningConfig{RosenpassPermissive: true}, &RunningConfig{RosenpassPermissive: true}},
		{"ServerSSHAllowed", &proto.RunningConfig{ServerSSHAllowed: true}, &RunningConfig{ServerSSHAllowed: true}},
		{"EnableSSHRoot", &proto.RunningConfig{EnableSSHRoot: true}, &RunningConfig{EnableSSHRoot: true}},
		{"EnableSSHSFTP", &proto.RunningConfig{EnableSSHSFTP: true}, &RunningConfig{EnableSSHSFTP: true}},
		{"EnableSSHLocalPortForwarding", &proto.RunningConfig{EnableSSHLocalPortForwarding: true}, &RunningConfig{EnableSSHLocalPortForwarding: true}},
		{"EnableSSHRemotePortForwarding", &proto.RunningConfig{EnableSSHRemotePortForwarding: true}, &RunningConfig{EnableSSHRemotePortForwarding: true}},
		{"DisableSSHAuth", &proto.RunningConfig{DisableSSHAuth: true}, &RunningConfig{DisableSSHAuth: true}},
		{"ServerVNCAllowed", &proto.RunningConfig{ServerVNCAllowed: true}, &RunningConfig{ServerVNCAllowed: true}},
		{"DisableVNCApproval", &proto.RunningConfig{DisableVNCApproval: true}, &RunningConfig{DisableVNCApproval: true}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, runningConfigFromProto(tc.in), "only %s should be set after conversion", tc.name)
		})
	}
}
