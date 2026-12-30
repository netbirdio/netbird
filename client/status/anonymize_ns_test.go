package status

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/netbirdio/netbird/client/anonymize"
)

// A multi-label match domain under a single-label one must anonymize to the same name
// whichever nameserver group lists it first, and whether it is a peer FQDN or a match domain.
func TestAnonymizeOverview_SingleLabelZoneIsConsistent(t *testing.T) {
	overview := &OutputOverview{
		Peers: PeersStateOutput{Details: []PeerStateDetailOutput{{FQDN: "host.corp"}}},
		NSServerGroups: []NsServerGroupStateOutput{
			{Domains: []string{"host.corp"}},
			{Domains: []string{"corp", "host.corp"}},
		},
	}

	anonymizeOverview(anonymize.NewAnonymizer(anonymize.DefaultAddresses()), overview)

	peer := overview.Peers.Details[0].FQDN
	first := overview.NSServerGroups[0].Domains[0]
	zone := overview.NSServerGroups[1].Domains[0]
	second := overview.NSServerGroups[1].Domains[1]
	assert.Equal(t, first, second, "the same DNS name must anonymize identically in both groups")
	assert.Equal(t, first, peer, "the peer FQDN must match the same name in the match domains")
	assert.True(t, strings.HasSuffix(first, "."+zone), "name %q must sit under the anonymized zone %q", first, zone)
}
