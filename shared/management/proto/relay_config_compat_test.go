package proto_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	goproto "google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/netbirdio/netbird/shared/management/proto"
)

// relayConfigWithoutServers returns RelayConfig as it was before servers, which is the
// schema older peers and older Management carry.
func relayConfigWithoutServers(t *testing.T) protoreflect.MessageType {
	t.Helper()
	fdp := protodesc.ToFileDescriptorProto(proto.File_management_proto)
	removed := false
	for _, msg := range fdp.MessageType {
		if msg.GetName() != "RelayConfig" {
			continue
		}
		fields := msg.Field[:0]
		for _, f := range msg.Field {
			if f.GetName() == "servers" {
				removed = true
				continue
			}
			fields = append(fields, f)
		}
		msg.Field = fields
	}
	require.True(t, removed, "RelayConfig must have servers to strip")

	fd, err := protodesc.NewFile(fdp, protoregistry.GlobalFiles)
	require.NoError(t, err)
	return dynamicpb.NewMessageType(fd.Messages().ByName("RelayConfig"))
}

// throughOldSchema parses wire bytes with the old schema, dropping fields it does not
// know, and marshals them again: what an old binary understands, or sends on.
func throughOldSchema(t *testing.T, oldType protoreflect.MessageType, wire []byte) []byte {
	t.Helper()
	msg := oldType.New().Interface()
	require.NoError(t, goproto.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(wire, msg),
		"the old schema must parse the new RelayConfig")
	out, err := goproto.MarshalOptions{Deterministic: true}.Marshal(msg)
	require.NoError(t, err)
	return out
}

func newRelayConfig() *proto.RelayConfig {
	return &proto.RelayConfig{
		Urls:           []string{"rels://relay.netbird.io:443"},
		TokenPayload:   "payload",
		TokenSignature: "signature",
		Servers: []*proto.RelayServer{
			{
				Id:       "eu_fra",
				Token:    []byte("eu-token"),
				StunPort: 3478,
				Urls: []*proto.RelayURL{
					{Url: "rels://fra1.example.com:443", Priority: goproto.Uint32(1)},
					{Url: "rels://fra2.example.com:443", Priority: goproto.Uint32(0)},
				},
			},
			{
				Id:    "us_nyc",
				Token: []byte("us-token"),
				Urls:  []*proto.RelayURL{{Url: "rels://nyc1.example.com:443"}},
			},
		},
	}
}

// TestRelayConfig_NewManagementOldPeer checks that an old peer receiving servers still
// reads urls and the token fields, as it does today.
func TestRelayConfig_NewManagementOldPeer(t *testing.T) {
	wire, err := goproto.Marshal(newRelayConfig())
	require.NoError(t, err)

	got := &proto.RelayConfig{}
	require.NoError(t, goproto.Unmarshal(throughOldSchema(t, relayConfigWithoutServers(t), wire), got))

	assert.Equal(t, []string{"rels://relay.netbird.io:443"}, got.GetUrls(), "old peer must keep the urls")
	assert.Equal(t, "payload", got.GetTokenPayload(), "old peer must keep the token payload")
	assert.Equal(t, "signature", got.GetTokenSignature(), "old peer must keep the token signature")
	assert.Empty(t, got.GetServers(), "old peer must not see servers")
}

// TestRelayConfig_OldManagementNewPeer checks that a new peer talking to an old Management
// sees no servers and falls back to urls.
func TestRelayConfig_OldManagementNewPeer(t *testing.T) {
	old := relayConfigWithoutServers(t).New()
	fields := old.Descriptor().Fields()
	urls := old.Mutable(fields.ByName("urls")).List()
	urls.Append(protoreflect.ValueOfString("rels://relay.netbird.io:443"))
	old.Set(fields.ByName("tokenPayload"), protoreflect.ValueOfString("payload"))
	old.Set(fields.ByName("tokenSignature"), protoreflect.ValueOfString("signature"))

	wire, err := goproto.Marshal(old.Interface())
	require.NoError(t, err)

	got := &proto.RelayConfig{}
	require.NoError(t, goproto.Unmarshal(wire, got))

	assert.Empty(t, got.GetServers(), "old Management sends no servers")
	assert.Equal(t, []string{"rels://relay.netbird.io:443"}, got.GetUrls(), "urls must survive")
	assert.Equal(t, "payload", got.GetTokenPayload(), "token payload must survive")
}

// TestRelayConfig_PriorityPresence checks that a priority of 0 and no priority stay
// distinct on the wire: the first is a home candidate, the second is visit only.
func TestRelayConfig_PriorityPresence(t *testing.T) {
	wire, err := goproto.Marshal(newRelayConfig())
	require.NoError(t, err)

	got := &proto.RelayConfig{}
	require.NoError(t, goproto.Unmarshal(wire, got))
	require.Len(t, got.GetServers(), 2)

	eu := got.GetServers()[0]
	assert.Equal(t, "eu_fra", eu.GetId())
	assert.Equal(t, []byte("eu-token"), eu.GetToken(), "group token must survive")
	assert.Equal(t, uint32(3478), eu.GetStunPort(), "stun port must survive")
	require.Len(t, eu.GetUrls(), 2)
	require.NotNil(t, eu.GetUrls()[0].Priority, "priority 1 must be present")
	assert.Equal(t, uint32(1), eu.GetUrls()[0].GetPriority())
	require.NotNil(t, eu.GetUrls()[1].Priority, "priority 0 must be present, not visit only")
	assert.Equal(t, uint32(0), eu.GetUrls()[1].GetPriority())

	us := got.GetServers()[1]
	require.Len(t, us.GetUrls(), 1)
	assert.Nil(t, us.GetUrls()[0].Priority, "a URL without priority must stay visit only")
	assert.Zero(t, us.GetStunPort(), "no stun port means no STUN on the group")
}
