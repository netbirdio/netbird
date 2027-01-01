package types

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/netbirdio/netbird/shared/management/networkmap"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/shared/management/proto"
)

func TestExtraSettings_Copy(t *testing.T) {
	src := &ExtraSettings{
		PeerApprovalEnabled:       true,
		UserApprovalRequired:      true,
		IntegratedValidator:       "validator",
		IntegratedValidatorGroups: []string{"v1"},
		FlowEnabled:               true,
		FlowGroups:                []string{"g1"},
		FlowPacketCounterEnabled:  true,
		FlowENCollectionEnabled:   true,
		FlowDnsCollectionEnabled:  true,
		UserEmailMappingEnabled:   true,
	}

	dst := src.Copy()
	assert.Equal(t, src, dst, "copy should carry every field")

	dst.FlowGroups[0] = "changed"
	assert.Equal(t, "g1", src.FlowGroups[0], "copy should not share the groups slice")

	dst.IntegratedValidatorGroups[0] = "changed"
	assert.Equal(t, "v1", src.IntegratedValidatorGroups[0], "copy should not share the validator groups slice")
}

func TestExtraSettings_CopyIntegrationFieldsFrom(t *testing.T) {
	src := &ExtraSettings{
		FlowEnabled:              true,
		FlowGroups:               []string{"g1", "g2"},
		FlowPacketCounterEnabled: true,
		FlowENCollectionEnabled:  true,
		FlowDnsCollectionEnabled: true,
		UserEmailMappingEnabled:  true,
	}
	dst := &ExtraSettings{
		PeerApprovalEnabled:       true,
		UserApprovalRequired:      true,
		IntegratedValidator:       "validator",
		IntegratedValidatorGroups: []string{"v1", "v2"},
	}

	dst.CopyIntegrationFieldsFrom(src)

	assert.Equal(t, src.FlowEnabled, dst.FlowEnabled, "flow enabled should be copied")
	assert.Equal(t, []string{"g1", "g2"}, dst.FlowGroups, "flow groups should be copied")
	assert.Equal(t, src.FlowPacketCounterEnabled, dst.FlowPacketCounterEnabled, "packet counter flag should be copied")
	assert.Equal(t, src.FlowENCollectionEnabled, dst.FlowENCollectionEnabled, "EN collection flag should be copied")
	assert.Equal(t, src.FlowDnsCollectionEnabled, dst.FlowDnsCollectionEnabled, "DNS collection flag should be copied")
	assert.Equal(t, src.UserEmailMappingEnabled, dst.UserEmailMappingEnabled, "user email mapping flag should be copied")

	assert.True(t, dst.PeerApprovalEnabled, "peer approval should be left untouched")
	assert.True(t, dst.UserApprovalRequired, "user approval should be left untouched")
	assert.Equal(t, "validator", dst.IntegratedValidator, "integrated validator should be left untouched")
	assert.Equal(t, []string{"v1", "v2"}, dst.IntegratedValidatorGroups, "validator groups should be left untouched")

	src.FlowGroups[0] = "changed"
	assert.Equal(t, "g1", dst.FlowGroups[0], "destination should not share the source groups slice")
}

func TestRunningPQMLKEMMode(t *testing.T) {
	capable := []int32{nmdata.PeerCapabilityPQMLKEM}
	tests := []struct {
		name     string
		caps     []int32
		flags    nmdata.Flags
		embedded bool
		account  PQMLKEMMode
		want     proto.PQMLKEMMode
	}{
		{name: "no capability runs nothing even with local strict", flags: nmdata.Flags{PQMLKEMEnabled: true, PQMLKEMStrict: true}, account: PQMLKEMModeStrict, want: proto.PQMLKEMMode_PQMLKEMModeUnspecified},
		{name: "capable, off everywhere", caps: capable, account: PQMLKEMModeOff, want: proto.PQMLKEMMode_PQMLKEMModeUnspecified},
		{name: "local enabled", caps: capable, flags: nmdata.Flags{PQMLKEMEnabled: true}, want: proto.PQMLKEMMode_PQMLKEMModePermissive},
		{name: "local strict", caps: capable, flags: nmdata.Flags{PQMLKEMEnabled: true, PQMLKEMStrict: true}, want: proto.PQMLKEMMode_PQMLKEMModeStrict},
		{name: "account raises a local off peer", caps: capable, account: PQMLKEMModePermissive, want: proto.PQMLKEMMode_PQMLKEMModePermissive},
		{name: "account strict raises local permissive", caps: capable, flags: nmdata.Flags{PQMLKEMEnabled: true}, account: PQMLKEMModeStrict, want: proto.PQMLKEMMode_PQMLKEMModeStrict},
		{name: "account off keeps local strict", caps: capable, flags: nmdata.Flags{PQMLKEMEnabled: true, PQMLKEMStrict: true}, account: PQMLKEMModeOff, want: proto.PQMLKEMMode_PQMLKEMModeStrict},
		{name: "embedded proxy capped by the account", caps: capable, embedded: true, account: PQMLKEMModeStrict, want: proto.PQMLKEMMode_PQMLKEMModePermissive},
		{name: "embedded proxy keeps its own strict", caps: capable, embedded: true, flags: nmdata.Flags{PQMLKEMEnabled: true, PQMLKEMStrict: true}, account: PQMLKEMModePermissive, want: proto.PQMLKEMMode_PQMLKEMModeStrict},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			peer := &nmdata.Peer{
				Meta:      nmdata.PeerSystemMeta{Capabilities: tt.caps, Flags: tt.flags},
				ProxyMeta: nmdata.ProxyMeta{Embedded: tt.embedded},
			}
			assert.Equal(t, tt.want, RunningPQMLKEMMode(peer, tt.account))
		})
	}
}

func TestSetRunningPQMLKEMModes(t *testing.T) {
	capable := &nmdata.Peer{Meta: nmdata.PeerSystemMeta{Capabilities: []int32{nmdata.PeerCapabilityPQMLKEM}}}
	legacy := &nmdata.Peer{}
	data := &networkmap.NetworkMapData{
		Peers:           map[string]*nmdata.Peer{"capable": capable, "legacy": legacy, "missing": nil},
		AccountSettings: &nmdata.AccountSettingsInfo{PQMLKEMMode: string(PQMLKEMModePermissive)},
	}

	SetRunningPQMLKEMModes(data)

	assert.Equal(t, int32(proto.PQMLKEMMode_PQMLKEMModePermissive), capable.PQMLKEMMode)
	assert.Equal(t, int32(proto.PQMLKEMMode_PQMLKEMModeUnspecified), legacy.PQMLKEMMode)
}
