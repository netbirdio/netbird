package nmdata

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/netbirdio/netbird/shared/management/proto"
)

func TestPeerCapabilityConstantsMatchProto(t *testing.T) {
	cases := map[string]struct {
		mirror int32
		proto  proto.PeerCapability
	}{
		"SourcePrefixes":      {PeerCapabilitySourcePrefixes, proto.PeerCapability_PeerCapabilitySourcePrefixes},
		"IPv6Overlay":         {PeerCapabilityIPv6Overlay, proto.PeerCapability_PeerCapabilityIPv6Overlay},
		"ComponentNetworkMap": {PeerCapabilityComponentNetworkMap, proto.PeerCapability_PeerCapabilityComponentNetworkMap},
		"PQMLKEM":             {PeerCapabilityPQMLKEM, proto.PeerCapability_PeerCapabilityPQMLKEM},
	}
	for name, c := range cases {
		assert.Equal(t, int32(c.proto), c.mirror, "nmdata constant for %s must match the proto enum value", name)
	}
}
