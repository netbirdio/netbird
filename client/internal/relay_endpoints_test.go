package internal

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	goproto "google.golang.org/protobuf/proto"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	relayClient "github.com/netbirdio/netbird/shared/relay/client"
)

func relayURL(url string, priority ...uint32) *mgmProto.RelayURL {
	u := &mgmProto.RelayURL{Url: url}
	if len(priority) > 0 {
		u.Priority = goproto.Uint32(priority[0])
	}
	return u
}

func endpointURLs(endpoints []relayClient.Endpoint) []string {
	urls := make([]string, 0, len(endpoints))
	for _, e := range endpoints {
		urls = append(urls, e.URL)
	}
	return urls
}

func TestRelayEndpoints_NoServers(t *testing.T) {
	// An old Management sends only urls: the caller must fall back to them.
	assert.Nil(t, relayEndpoints(nil), "nil config must yield no endpoints")
	assert.Nil(t, relayEndpoints(&mgmProto.RelayConfig{Urls: []string{"rels://relay.netbird.io:443"}}),
		"a config without servers must yield no endpoints")
}

func TestRelayEndpoints_InheritGroupSettings(t *testing.T) {
	cfg := &mgmProto.RelayConfig{
		Urls: []string{"rels://relay.netbird.io:443"},
		Servers: []*mgmProto.RelayServer{
			{
				Id:       "eu_fra",
				Token:    []byte("eu-token"),
				StunPort: 3478,
				Urls:     []*mgmProto.RelayURL{relayURL("rels://fra1:443", 1), relayURL("rels://fra2:443", 1)},
			},
			{
				Id:    "us_nyc",
				Token: []byte("us-token"),
				Urls:  []*mgmProto.RelayURL{relayURL("rels://nyc1:443")},
			},
		},
	}

	got := relayEndpoints(cfg)

	want := []relayClient.Endpoint{
		{URL: "rels://fra1:443", Home: true, Priority: 1, Token: []byte("eu-token"), StunPort: 3478, Group: "eu_fra"},
		{URL: "rels://fra2:443", Home: true, Priority: 1, Token: []byte("eu-token"), StunPort: 3478, Group: "eu_fra"},
		{URL: "rels://nyc1:443", Token: []byte("us-token"), Group: "us_nyc"},
	}
	assert.Equal(t, want, got, "each URL must carry its group token, STUN port and its own priority")
}

func TestRelayEndpoints_GroupedEqualsSplit(t *testing.T) {
	// One group with two instances and two groups with one instance each, same token, must
	// look the same to the client apart from the log label.
	grouped := &mgmProto.RelayConfig{Servers: []*mgmProto.RelayServer{
		{Id: "eu_fra", Token: []byte("t"), StunPort: 3478,
			Urls: []*mgmProto.RelayURL{relayURL("rels://fra1:443", 1), relayURL("rels://fra2:443", 2)}},
	}}
	split := &mgmProto.RelayConfig{Servers: []*mgmProto.RelayServer{
		{Id: "eu_fra1", Token: []byte("t"), StunPort: 3478, Urls: []*mgmProto.RelayURL{relayURL("rels://fra1:443", 1)}},
		{Id: "eu_fra2", Token: []byte("t"), StunPort: 3478, Urls: []*mgmProto.RelayURL{relayURL("rels://fra2:443", 2)}},
	}}

	strip := func(endpoints []relayClient.Endpoint) []relayClient.Endpoint {
		for i := range endpoints {
			endpoints[i].Group = ""
		}
		return endpoints
	}
	assert.Equal(t, strip(relayEndpoints(grouped)), strip(relayEndpoints(split)),
		"grouped and split servers must flatten to the same endpoints")
}

func TestRelayEndpoints_Order(t *testing.T) {
	cfg := &mgmProto.RelayConfig{Servers: []*mgmProto.RelayServer{
		{Id: "visit", Token: []byte("v"), Urls: []*mgmProto.RelayURL{relayURL("rels://visit1:443"), relayURL("rels://visit2:443")}},
		{Id: "netbird", Token: []byte("n"), Urls: []*mgmProto.RelayURL{relayURL("rels://netbird:443", 101)}},
		{Id: "eu", Token: []byte("e"), Urls: []*mgmProto.RelayURL{relayURL("rels://eu2:443", 2), relayURL("rels://eu0:443", 0), relayURL("rels://eu1:443", 2)}},
	}}

	assert.Equal(t,
		[]string{"rels://eu0:443", "rels://eu2:443", "rels://eu1:443", "rels://netbird:443", "rels://visit1:443", "rels://visit2:443"},
		endpointURLs(relayEndpoints(cfg)),
		"homes must come first by priority, keeping wire order within a tier, then visit-only URLs")
}

func TestRelayEndpoints_PriorityZeroIsHome(t *testing.T) {
	cfg := &mgmProto.RelayConfig{Servers: []*mgmProto.RelayServer{
		{Id: "eu", Token: []byte("t"), Urls: []*mgmProto.RelayURL{relayURL("rels://visit:443"), relayURL("rels://home:443", 0)}},
	}}

	got := relayEndpoints(cfg)
	require.Len(t, got, 2)
	assert.Equal(t, "rels://home:443", got[0].URL, "priority 0 must sort before visit-only URLs")
	assert.True(t, got[0].Home, "priority 0 must be a home candidate")
	assert.False(t, got[1].Home, "a URL without priority must be visit only")
}

func TestRelayEndpoints_InvalidEntries(t *testing.T) {
	cfg := &mgmProto.RelayConfig{Servers: []*mgmProto.RelayServer{
		{Id: "no_token", Urls: []*mgmProto.RelayURL{relayURL("rels://untokened:443", 1)}},
		{Id: "a", Token: []byte("a"), StunPort: 70000,
			Urls: []*mgmProto.RelayURL{relayURL("", 1), relayURL("rels://shared:443", 3)}},
		{Id: "b", Token: []byte("b"), Urls: []*mgmProto.RelayURL{relayURL("rels://shared:443", 1), relayURL("rels://b:443", 2)}},
	}}

	got := relayEndpoints(cfg)

	assert.Equal(t, []string{"rels://b:443", "rels://shared:443"}, endpointURLs(got),
		"a group without token and empty URLs must be dropped")
	byURL := make(map[string]relayClient.Endpoint)
	for _, e := range got {
		byURL[e.URL] = e
	}
	shared := byURL["rels://shared:443"]
	assert.Equal(t, relayClient.GroupID("a"), shared.Group, "a URL in two groups must keep the first group")
	assert.Equal(t, []byte("a"), shared.Token, "a URL in two groups must keep the first group's token")
	assert.Equal(t, uint32(3), shared.Priority, "a URL in two groups must keep the first group's priority")
	assert.Zero(t, shared.StunPort, "an out of range STUN port must be dropped")
}
