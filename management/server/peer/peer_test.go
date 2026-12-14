package peer

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// FQDNOld is the original implementation for benchmarking purposes
func (p *Peer) FQDNOld(dnsDomain string) string {
	if dnsDomain == "" {
		return ""
	}
	return fmt.Sprintf("%s.%s", p.DNSLabel, dnsDomain)
}

func BenchmarkFQDN(b *testing.B) {
	p := &Peer{DNSLabel: "test-peer"}
	dnsDomain := "example.com"

	b.Run("Old", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			p.FQDNOld(dnsDomain)
		}
	})

	b.Run("New", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			p.FQDN(dnsDomain)
		}
	})
}

func TestIsEqual(t *testing.T) {
	meta1 := PeerSystemMeta{
		NetworkAddresses: []NetworkAddress{{
			NetIP: netip.MustParsePrefix("192.168.1.2/24"),
			Mac:   "2",
		},
			{
				NetIP: netip.MustParsePrefix("192.168.1.0/24"),
				Mac:   "1",
			},
		},
		Files: []File{
			{
				Path:             "/etc/hosts1",
				Exist:            true,
				ProcessIsRunning: true,
			},
			{
				Path:             "/etc/hosts2",
				Exist:            false,
				ProcessIsRunning: false,
			},
		},
	}
	meta2 := PeerSystemMeta{
		NetworkAddresses: []NetworkAddress{
			{
				NetIP: netip.MustParsePrefix("192.168.1.0/24"),
				Mac:   "1",
			},
			{
				NetIP: netip.MustParsePrefix("192.168.1.2/24"),
				Mac:   "2",
			},
		},
		Files: []File{
			{
				Path:             "/etc/hosts2",
				Exist:            false,
				ProcessIsRunning: false,
			},
			{
				Path:             "/etc/hosts1",
				Exist:            true,
				ProcessIsRunning: true,
			},
		},
	}
	if !meta1.isEqual(meta2) {
		t.Error("meta1 should be equal to meta2")
	}
}

func TestFlags_IsEqual(t *testing.T) {
	tests := []struct {
		name   string
		f1     Flags
		f2     Flags
		expect bool
	}{
		{
			name: "should be equal when all fields are identical",
			f1: Flags{
				RosenpassEnabled: true, RosenpassPermissive: false, ServerSSHAllowed: true,
				DisableClientRoutes: false, DisableServerRoutes: true, DisableDNS: false,
				DisableFirewall: true, BlockLANAccess: false, BlockInbound: true, LazyConnectionEnabled: true,
			},
			f2: Flags{
				RosenpassEnabled: true, RosenpassPermissive: false, ServerSSHAllowed: true,
				DisableClientRoutes: false, DisableServerRoutes: true, DisableDNS: false,
				DisableFirewall: true, BlockLANAccess: false, BlockInbound: true, LazyConnectionEnabled: true,
			},
			expect: true,
		},
		{
			name: "shouldn't be equal when fields are different",
			f1: Flags{
				RosenpassEnabled: true, RosenpassPermissive: false, ServerSSHAllowed: true,
				DisableClientRoutes: false, DisableServerRoutes: true, DisableDNS: false,
				DisableFirewall: true, BlockLANAccess: false, BlockInbound: true, LazyConnectionEnabled: true,
			},
			f2: Flags{
				RosenpassEnabled: false, RosenpassPermissive: true, ServerSSHAllowed: false,
				DisableClientRoutes: true, DisableServerRoutes: false, DisableDNS: true,
				DisableFirewall: false, BlockLANAccess: true, BlockInbound: false, LazyConnectionEnabled: false,
			},
			expect: false,
		},
		{
			name:   "should be equal when both are empty",
			f1:     Flags{},
			f2:     Flags{},
			expect: true,
		},
		{
			name:   "shouldn't be equal when at least one field differs",
			f1:     Flags{RosenpassEnabled: true},
			f2:     Flags{RosenpassEnabled: false},
			expect: false,
		},
		{
			name:   "shouldn't be equal when ML-KEM enabled differs",
			f1:     Flags{PQMLKEMEnabled: true},
			f2:     Flags{},
			expect: false,
		},
		{
			name:   "shouldn't be equal when ML-KEM strict differs",
			f1:     Flags{PQMLKEMEnabled: true, PQMLKEMStrict: true},
			f2:     Flags{PQMLKEMEnabled: true},
			expect: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.expect, tt.f1.isEqual(tt.f2))
		})
	}
}

func TestPeerCapabilities(t *testing.T) {
	tests := []struct {
		name         string
		capabilities []int32
		ipv6         bool
		srcPrefixes  bool
	}{
		{"no capabilities", nil, false, false},
		{"only source prefixes", []int32{PeerCapabilitySourcePrefixes}, false, true},
		{"only ipv6", []int32{PeerCapabilityIPv6Overlay}, true, false},
		{"both", []int32{PeerCapabilitySourcePrefixes, PeerCapabilityIPv6Overlay}, true, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &Peer{Meta: PeerSystemMeta{Capabilities: tt.capabilities}}
			assert.Equal(t, tt.ipv6, p.SupportsIPv6())
			assert.Equal(t, tt.srcPrefixes, p.SupportsSourcePrefixes())
		})
	}
}

func TestPeerStatus_ApplyConnection(t *testing.T) {
	own := time.Now().Add(-time.Hour).UTC()
	fresh := time.Now().Add(-time.Minute).UTC()
	stale := time.Now().Add(-InstanceStaleAfter - time.Minute).UTC()
	session := sql.NullInt64{Int64: 42, Valid: true}
	ownSeen := sql.NullTime{Time: own, Valid: true}

	tests := []struct {
		name         string
		session      sql.NullInt64
		lastSeen     sql.NullTime
		instance     sql.NullTime
		wantConn     bool
		wantSession  int64
		wantLastSeen time.Time
	}{
		{name: "held by a live instance", session: session, lastSeen: ownSeen, instance: sql.NullTime{Time: fresh, Valid: true}, wantConn: true, wantSession: 42, wantLastSeen: fresh},
		{name: "held by a stale instance", session: session, lastSeen: ownSeen, instance: sql.NullTime{Time: stale, Valid: true}, wantSession: 42, wantLastSeen: stale},
		{name: "released or held by a missing instance", session: session, lastSeen: ownSeen, wantSession: 42, wantLastSeen: own},
		{name: "never seen", session: session, wantSession: 42},
		{name: "no record", wantLastSeen: time.Time{}},
		{name: "instance older than own last seen", session: session, lastSeen: ownSeen, instance: sql.NullTime{Time: own.Add(-time.Minute), Valid: true}, wantSession: 42, wantLastSeen: own},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status := PeerStatus{LastSeen: time.Now(), Connected: true, SessionStartedAt: 7}
			status.ApplyConnection(tt.session, tt.lastSeen, tt.instance)
			assert.Equal(t, tt.wantConn, status.Connected)
			assert.Equal(t, tt.wantSession, status.SessionStartedAt)
			assert.True(t, tt.wantLastSeen.Equal(status.LastSeen), "LastSeen = %v, want %v", status.LastSeen, tt.wantLastSeen)
		})
	}
}

func TestPeer_EventMeta(t *testing.T) {
	p := &Peer{
		Name:     "laptop",
		DNSLabel: "laptop",
		UserID:   "user-1",
		Meta: PeerSystemMeta{
			Hostname:           "laptop.local",
			OS:                 "Fedora Linux",
			OSVersion:          "41",
			SystemSerialNumber: "SN-1234",
		},
	}

	meta := p.EventMeta("netbird.cloud")

	assert.Equal(t, "SN-1234", meta["serial_number"], "serial number should come from the system meta")
	assert.Equal(t, "Fedora Linux", meta["os"], "os should come from the system meta")
	assert.Equal(t, "41", meta["os_version"], "os version should come from the system meta")
	assert.Equal(t, "laptop.local", meta["hostname"], "hostname should come from the system meta")
	assert.Equal(t, "user-1", meta["user_id"], "user id should be the peer owner")
	assert.Equal(t, "laptop.netbird.cloud", meta["fqdn"], "existing keys should be kept")
}

func TestPeer_EventMeta_NoUser(t *testing.T) {
	// Peers added with a setup key have no owner, so the key is left out rather than empty.
	p := &Peer{Name: "server", DNSLabel: "server"}

	meta := p.EventMeta("netbird.cloud")

	_, ok := meta["user_id"]
	assert.False(t, ok, "user_id should be omitted for peers without a user")
}

func TestPeer_UpdateMetaIfNew_LocationOnlyChange(t *testing.T) {
	// A geo database update can resolve a country for an IP that had none, with
	// the IP, city and system meta all unchanged.
	ip := net.ParseIP("203.0.113.10")
	meta := PeerSystemMeta{Hostname: "laptop", GoOS: "linux", WtVersion: "0.83.0"}
	p := &Peer{
		ID:       "p1",
		Meta:     meta,
		Location: Location{ConnectionIP: ip},
	}

	diff := p.UpdateMetaIfNew(context.Background(), meta, &Location{ConnectionIP: ip, CountryCode: "IN"})

	assert.True(t, diff.Updated(), "a location-only change should mark the peer as updated")
	assert.Equal(t, "IN", p.Location.CountryCode, "the new country should be applied to the peer")
	require.Len(t, diff.Changed, 1, "only the location should be reported as changed")
	assert.Contains(t, diff.Changed[0], "location:", "the change should be labelled as a location change")
	assert.Contains(t, diff.Changed[0], "CountryCode:IN", "the change should show the new country")
}
