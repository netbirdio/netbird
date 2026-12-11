package status

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/netbirdio/netbird/client/anonymize"
)

// A multi-label match domain under a single-label one must anonymize to the same name
// whichever nameserver group lists it first.
func TestAnonymizeNSServerGroups_SingleLabelZoneIndependentOfGroupOrder(t *testing.T) {
	overview := &OutputOverview{NSServerGroups: []NsServerGroupStateOutput{
		{Domains: []string{"host.corp"}},
		{Domains: []string{"corp", "host.corp"}},
	}}

	anonymizeNSServerGroups(anonymize.NewAnonymizer(anonymize.DefaultAddresses()), overview)

	first := overview.NSServerGroups[0].Domains[0]
	zone := overview.NSServerGroups[1].Domains[0]
	second := overview.NSServerGroups[1].Domains[1]
	assert.Equal(t, first, second, "the same DNS name must anonymize identically in both groups")
	assert.True(t, strings.HasSuffix(first, "."+zone), "name %q must sit under the anonymized zone %q", first, zone)
}
