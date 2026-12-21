//go:build privileged

package dns

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApplyLocalDNSRemovesStaleKey(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping scutil integration test in short mode")
	}

	const staleDomain = "stale-local.netbird.test"
	localKey := getKeyWithInput(netbirdDNSStateKeyFormat, localSuffix)
	configurator := &systemConfigurator{
		createdKeys: make(map[string]struct{}),
	}
	t.Cleanup(func() {
		_ = removeTestDNSKey(localKey)
	})

	// The previous network had a domain, so the local key was written for it.
	err := configurator.applyLocalDNS(SystemDNSSettings{
		Domains:    []string{staleDomain},
		ServerIP:   netip.MustParseAddr("192.0.2.53"),
		ServerPort: DefaultPort,
	})
	require.NoError(t, err)
	require.Contains(t, readDomainsFromKey(t, localKey), staleDomain, "local key should be written")

	// The new network sends only the root domain, which leaves no usable domain.
	settings, _, err := parseSystemDNSSettings([]byte(`<dictionary> {
  DomainName : .
  ServerAddresses : <array> {
    0 : 192.168.1.1
  }
}
`))
	require.NoError(t, err)
	require.Empty(t, settings.Domains, "root domain should be dropped by the parser")

	require.NoError(t, configurator.applyLocalDNS(settings))

	exists, err := checkDNSKeyExists(localKey)
	require.NoError(t, err)
	assert.False(t, exists, "the previous network's local key should be removed")
	assert.NotContains(t, configurator.createdKeys, localKey, "removed key should no longer be tracked")
}
