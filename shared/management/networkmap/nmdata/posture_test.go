package nmdata

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/netbirdio/netbird/shared/management/securitykey/keyproof"
)

func bundle(def ChecksDefinition) []*PostureChecks {
	return []*PostureChecks{{Checks: def}}
}

func TestPostureVerdictChanged_ErrorCountsAsDeny(t *testing.T) {
	c := bundle(ChecksDefinition{NBVersionCheck: &NBVersionCheck{MinVersion: "1.2.0"}})

	tests := []struct {
		name           string
		oldVer, newVer string
		want           bool
	}{
		{"both above min, no flip", "1.3.0", "1.4.0", false},
		{"crosses up below->above", "1.1.0", "1.3.0", true},
		{"unparsable old only -> flip", "garbage", "1.3.0", true},
		{"unparsable both -> no flip", "garbage", "junk", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oldPeer := &Peer{Meta: PeerSystemMeta{WtVersion: tt.oldVer}}
			newPeer := &Peer{Meta: PeerSystemMeta{WtVersion: tt.newVer}}
			assert.Equal(t, tt.want, PostureVerdictChanged(c, oldPeer, newPeer))
		})
	}
}

func TestPostureVerdictChanged_ReplaysEachCheck(t *testing.T) {
	// Old fails the version check, new fails the kernel check: the bundle denies on
	// both sides, yet every single check flipped, so the posture must be re-evaluated.
	c := bundle(ChecksDefinition{
		NBVersionCheck: &NBVersionCheck{MinVersion: "1.0.0"},
		OSVersionCheck: &OSVersionCheck{Linux: &MinKernelVersionCheck{MinKernelVersion: "5.0.0"}},
	})
	oldPeer := &Peer{Meta: PeerSystemMeta{WtVersion: "0.9.0", GoOS: "linux", KernelVersion: "6.0.0"}}
	newPeer := &Peer{Meta: PeerSystemMeta{WtVersion: "1.1.0", GoOS: "linux", KernelVersion: "4.0.0"}}

	assert.False(t, c[0].Passes(oldPeer))
	assert.False(t, c[0].Passes(newPeer))
	assert.True(t, PostureVerdictChanged(c, oldPeer, newPeer))
}

func TestPostureVerdictChanged_NoChecks(t *testing.T) {
	oldPeer := &Peer{Meta: PeerSystemMeta{WtVersion: "1.0.0"}}
	newPeer := &Peer{Meta: PeerSystemMeta{WtVersion: "2.0.0"}}
	assert.False(t, PostureVerdictChanged(nil, oldPeer, newPeer))
}

func diffFrom(oldMeta, newMeta PeerSystemMeta, oldLoc, newLoc PeerLocation) (*Peer, *Peer) {
	return &Peer{Meta: oldMeta, Location: oldLoc},
		&Peer{Meta: newMeta, Location: newLoc}
}

func postureBundle(def ChecksDefinition) []*PostureChecks {
	return []*PostureChecks{{Checks: def}}
}

func TestMetaDiffAffectsPosture_NBVersion(t *testing.T) {
	c := postureBundle(ChecksDefinition{NBVersionCheck: &NBVersionCheck{MinVersion: "1.2.0"}})

	tests := []struct {
		name           string
		oldVer, newVer string
		want           bool
	}{
		{"both above min, no flip", "1.3.0", "1.4.0", false},
		{"both below min, no flip", "1.0.0", "1.1.0", false},
		{"crosses up below->above", "1.1.0", "1.3.0", true},
		{"crosses down above->below", "1.3.0", "1.1.0", true},
		{"unparsable old only -> flip", "garbage", "1.3.0", true},
		{"unparsable both -> no flip", "garbage", "junk", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oldP, newP := diffFrom(
				PeerSystemMeta{WtVersion: tt.oldVer},
				PeerSystemMeta{WtVersion: tt.newVer},
				PeerLocation{}, PeerLocation{},
			)
			assert.Equal(t, tt.want, PostureVerdictChanged(c, oldP, newP))
		})
	}
}

func TestMetaDiffAffectsPosture_OSVersion_KernelBumpWithinMin(t *testing.T) {
	c := postureBundle(ChecksDefinition{OSVersionCheck: &OSVersionCheck{
		Linux: &MinKernelVersionCheck{MinKernelVersion: "5.0.0"},
	}})

	oldP, newP := diffFrom(
		PeerSystemMeta{GoOS: "linux", KernelVersion: "5.10.0-arch1"},
		PeerSystemMeta{GoOS: "linux", KernelVersion: "5.15.0-arch2"},
		PeerLocation{}, PeerLocation{},
	)
	assert.False(t, PostureVerdictChanged(c, oldP, newP))

	oldP, newP = diffFrom(
		PeerSystemMeta{GoOS: "linux", KernelVersion: "5.10.0-arch1"},
		PeerSystemMeta{GoOS: "linux", KernelVersion: "4.19.0-arch1"},
		PeerLocation{}, PeerLocation{},
	)
	assert.True(t, PostureVerdictChanged(c, oldP, newP))
}

func TestMetaDiffAffectsPosture_OSVersion_GoOSSwitchFlipsVerdict(t *testing.T) {
	c := postureBundle(ChecksDefinition{OSVersionCheck: &OSVersionCheck{
		Linux: &MinKernelVersionCheck{MinKernelVersion: "6.0.0"},
	}})

	oldP, newP := diffFrom(
		PeerSystemMeta{GoOS: "freebsd"},
		PeerSystemMeta{GoOS: "linux", KernelVersion: "4.19.0"},
		PeerLocation{}, PeerLocation{},
	)
	assert.True(t, PostureVerdictChanged(c, oldP, newP))
}

func TestMetaDiffAffectsPosture_Process_GoOSSwitchFlipsVerdict(t *testing.T) {
	c := postureBundle(ChecksDefinition{ProcessCheck: &ProcessCheck{
		Processes: []Process{{LinuxPath: "/usr/bin/foo"}},
	}})

	files := []File{{Path: "/usr/bin/foo", ProcessIsRunning: true}}
	oldP, newP := diffFrom(
		PeerSystemMeta{GoOS: "linux", Files: files},
		PeerSystemMeta{GoOS: "windows", Files: files},
		PeerLocation{}, PeerLocation{},
	)
	assert.True(t, PostureVerdictChanged(c, oldP, newP))
}

func TestMetaDiffAffectsPosture_Process_UnrelatedFileChange(t *testing.T) {
	c := postureBundle(ChecksDefinition{ProcessCheck: &ProcessCheck{
		Processes: []Process{{LinuxPath: "/usr/bin/foo"}},
	}})

	oldP, newP := diffFrom(
		PeerSystemMeta{GoOS: "linux", Files: []File{
			{Path: "/usr/bin/foo", ProcessIsRunning: true},
		}},
		PeerSystemMeta{GoOS: "linux", Files: []File{
			{Path: "/usr/bin/foo", ProcessIsRunning: true},
			{Path: "/usr/bin/bar", ProcessIsRunning: true},
		}},
		PeerLocation{}, PeerLocation{},
	)
	assert.False(t, PostureVerdictChanged(c, oldP, newP))
}

func TestMetaDiffAffectsPosture_GeoPeerLocation(t *testing.T) {
	c := postureBundle(ChecksDefinition{GeoLocationCheck: &GeoLocationCheck{
		Action:    checkActionAllow,
		Locations: []GeoLocation{{CountryCode: "DE"}},
	}})

	oldP, newP := diffFrom(
		PeerSystemMeta{}, PeerSystemMeta{},
		PeerLocation{CountryCode: "DE", CityName: "Berlin"},
		PeerLocation{CountryCode: "DE", CityName: "Munich"},
	)
	assert.False(t, PostureVerdictChanged(c, oldP, newP))

	oldP, newP = diffFrom(
		PeerSystemMeta{}, PeerSystemMeta{},
		PeerLocation{CountryCode: "DE"},
		PeerLocation{CountryCode: "FR"},
	)
	assert.True(t, PostureVerdictChanged(c, oldP, newP))
}

func TestMetaDiffAffectsPosture_PeerNetworkRange_ConnectionIP(t *testing.T) {
	c := postureBundle(ChecksDefinition{PeerNetworkRangeCheck: &PeerNetworkRangeCheck{
		Action: checkActionAllow,
		Ranges: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
	}})

	movesOutOfRangeOld, movesOutOfRangeNew := diffFrom(
		PeerSystemMeta{}, PeerSystemMeta{},
		PeerLocation{ConnectionIP: net.ParseIP("10.1.2.3")},
		PeerLocation{ConnectionIP: net.ParseIP("8.8.8.8")},
	)
	assert.True(t, PostureVerdictChanged(c, movesOutOfRangeOld, movesOutOfRangeNew))

	staysInRangeOld, staysInRangeNew := diffFrom(
		PeerSystemMeta{}, PeerSystemMeta{},
		PeerLocation{ConnectionIP: net.ParseIP("10.1.2.3")},
		PeerLocation{ConnectionIP: net.ParseIP("10.9.9.9")},
	)
	assert.False(t, PostureVerdictChanged(c, staysInRangeOld, staysInRangeNew))
}

func TestMetaDiffAffectsPosture_IrrelevantFieldChange(t *testing.T) {
	c := postureBundle(ChecksDefinition{
		NBVersionCheck: &NBVersionCheck{MinVersion: "1.0.0"},
		GeoLocationCheck: &GeoLocationCheck{
			Action:    checkActionAllow,
			Locations: []GeoLocation{{CountryCode: "DE"}}},
	})

	oldP, newP := diffFrom(
		PeerSystemMeta{SyncMessageVersion: 1, WtVersion: "1.5.0"},
		PeerSystemMeta{SyncMessageVersion: 2, WtVersion: "1.5.0"},
		PeerLocation{CountryCode: "DE"}, PeerLocation{CountryCode: "DE"},
	)
	assert.False(t, PostureVerdictChanged(c, oldP, newP))
}

func TestMetaDiffAffectsPosture_NoChecks(t *testing.T) {
	oldP, newP := diffFrom(
		PeerSystemMeta{WtVersion: "1.0.0"},
		PeerSystemMeta{WtVersion: "2.0.0"},
		PeerLocation{}, PeerLocation{},
	)
	assert.False(t, PostureVerdictChanged(nil, oldP, newP))
}

func TestSecurityKeyCheck_Check(t *testing.T) {
	fresh := time.Now().Add(-time.Minute)
	expired := time.Now().Add(-keyproof.ProofTTL() - time.Second)
	c := bundle(ChecksDefinition{SecurityKeyCheck: &SecurityKeyCheck{}})

	proven := &Peer{UserID: "user", SecurityKeyProvenAt: &fresh}
	assert.True(t, c[0].Passes(proven))
	assert.False(t, c[0].Passes(&Peer{UserID: "user"}), "no proof")
	assert.False(t, c[0].Passes(&Peer{UserID: "user", SecurityKeyProvenAt: &expired}), "proof past the TTL")
	assert.False(t, c[0].Passes(&Peer{SecurityKeyProvenAt: &fresh}), "peer without a user")
}
