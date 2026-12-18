package configurer

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/iface/bind"
	"github.com/netbirdio/netbird/client/iface/wgbackend"
	clientamneziawg "github.com/netbirdio/netbird/client/internal/amneziawg"
	mgmamneziawg "github.com/netbirdio/netbird/management/server/amneziawg"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

type stubAmneziaConfig struct {
	jc                        int32
	jmin                      int32
	jmax                      int32
	s1                        int32
	s2                        int32
	s3                        uint32
	s4                        uint32
	h1Min, h1Max              uint32
	h2Min, h2Max              uint32
	h3Min, h3Max              uint32
	h4Min, h4Max              uint32
	i1, i2, i3, i4, i5        string
	rekeyAfterMin, rekeyAfter uint32
	rekeyTimeoutMin           uint32
	rekeyTimeoutMax           uint32
	rejectAfterMin            uint32
	rejectAfterMax            uint32
	keepaliveMin              uint32
	keepaliveMax              uint32
	maxHandshakeMin           uint32
	maxHandshakeMax           uint32
	contentPadMin             uint32
	contentPadMax             uint32
	headerProtectionKey       [32]byte
	randomTrailers            bool
	disableCookies            bool
}

func (c stubAmneziaConfig) IsEmpty() bool                       { return c == stubAmneziaConfig{} }
func (c stubAmneziaConfig) GetJc() int32                        { return c.jc }
func (c stubAmneziaConfig) GetJmin() int32                      { return c.jmin }
func (c stubAmneziaConfig) GetJmax() int32                      { return c.jmax }
func (c stubAmneziaConfig) GetS1() int32                        { return c.s1 }
func (c stubAmneziaConfig) GetS2() int32                        { return c.s2 }
func (c stubAmneziaConfig) GetS3() uint32                       { return c.s3 }
func (c stubAmneziaConfig) GetS4() uint32                       { return c.s4 }
func (c stubAmneziaConfig) GetH1() (uint32, uint32)             { return c.h1Min, c.h1Max }
func (c stubAmneziaConfig) GetH2() (uint32, uint32)             { return c.h2Min, c.h2Max }
func (c stubAmneziaConfig) GetH3() (uint32, uint32)             { return c.h3Min, c.h3Max }
func (c stubAmneziaConfig) GetH4() (uint32, uint32)             { return c.h4Min, c.h4Max }
func (c stubAmneziaConfig) GetI1() string                       { return c.i1 }
func (c stubAmneziaConfig) GetI2() string                       { return c.i2 }
func (c stubAmneziaConfig) GetI3() string                       { return c.i3 }
func (c stubAmneziaConfig) GetI4() string                       { return c.i4 }
func (c stubAmneziaConfig) GetI5() string                       { return c.i5 }
func (c stubAmneziaConfig) GetRekeyAfterTime() (uint32, uint32) { return c.rekeyAfterMin, c.rekeyAfter }
func (c stubAmneziaConfig) GetRekeyTimeout() (uint32, uint32) {
	return c.rekeyTimeoutMin, c.rekeyTimeoutMax
}
func (c stubAmneziaConfig) GetRejectAfterTime() (uint32, uint32) {
	return c.rejectAfterMin, c.rejectAfterMax
}
func (c stubAmneziaConfig) GetKeepaliveTimeout() (uint32, uint32) {
	return c.keepaliveMin, c.keepaliveMax
}
func (c stubAmneziaConfig) GetMaxHandshakeAttempts() (uint32, uint32) {
	return c.maxHandshakeMin, c.maxHandshakeMax
}
func (c stubAmneziaConfig) GetContentPaddingAddition() (uint32, uint32) {
	return c.contentPadMin, c.contentPadMax
}
func (c stubAmneziaConfig) GetHeaderProtectionKey() [32]byte { return c.headerProtectionKey }
func (c stubAmneziaConfig) GetRandomTrailers() bool          { return c.randomTrailers }
func (c stubAmneziaConfig) GetDisableCookies() bool          { return c.disableCookies }

func TestWriteAmneziaWgSettings(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	keyHex := hex.EncodeToString(key[:])

	tests := []struct {
		name string
		conf stubAmneziaConfig
		want string
	}{
		{
			name: "empty config emits nothing",
			conf: stubAmneziaConfig{},
			want: "",
		},
		{
			name: "JC zero omits jmin and jmax",
			conf: stubAmneziaConfig{
				jc:   0,
				jmin: 40,
				jmax: 120,
				s1:   16,
			},
			want: "s1=16\n",
		},
		{
			name: "single vs ranged values and zero header protection key omitted",
			conf: stubAmneziaConfig{
				h1Min:         1000,
				h1Max:         0,
				h2Min:         2000,
				h2Max:         2000,
				h3Min:         3000,
				h3Max:         3500,
				rekeyAfterMin: 120,
				rekeyAfter:    120,
				contentPadMin: 16,
				contentPadMax: 64,
			},
			want: strings.Join([]string{
				"h1=1000",
				"h2=2000",
				"h3=3000-3500",
				"rekey_after_time=120",
				"content_padding_addition=16-64",
				"",
			}, "\n"),
		},
		{
			name: "zero-based range 0-64 is preserved",
			conf: stubAmneziaConfig{
				contentPadMin: 0,
				contentPadMax: 64,
			},
			want: "content_padding_addition=0-64\n",
		},
		{
			name: "full AWG 3.1 settings",
			conf: stubAmneziaConfig{
				jc:                  5,
				jmin:                40,
				jmax:                120,
				s1:                  16,
				s2:                  20,
				s3:                  24,
				s4:                  28,
				h1Min:               100000,
				h1Max:               100000,
				h2Min:               200000,
				h2Max:               250000,
				h3Min:               300000,
				h3Max:               350000,
				h4Min:               400000,
				h4Max:               450000,
				i1:                  "<b 0x112233>",
				i2:                  "<r 16>",
				i3:                  "<rd 8>",
				i4:                  "<t>",
				i5:                  "<rc 8>",
				rekeyAfterMin:       120,
				rekeyAfter:          180,
				rekeyTimeoutMin:     5,
				rekeyTimeoutMax:     10,
				rejectAfterMin:      180,
				rejectAfterMax:      200,
				keepaliveMin:        10,
				keepaliveMax:        15,
				maxHandshakeMin:     18,
				maxHandshakeMax:     22,
				contentPadMin:       16,
				contentPadMax:       64,
				headerProtectionKey: key,
				randomTrailers:      true,
				disableCookies:      true,
			},
			want: strings.Join([]string{
				"jc=5",
				"jmin=40",
				"jmax=120",
				"s1=16",
				"s2=20",
				"s3=24",
				"s4=28",
				"h1=100000",
				"h2=200000-250000",
				"h3=300000-350000",
				"h4=400000-450000",
				"i1=<b 0x112233>",
				"i2=<r 16>",
				"i3=<rd 8>",
				"i4=<t>",
				"i5=<rc 8>",
				"rekey_after_time=120-180",
				"rekey_timeout=5-10",
				"reject_after_time=180-200",
				"keepalive_timeout=10-15",
				"max_handshake_attempts=18-22",
				"content_padding_addition=16-64",
				"header_protection_key=" + keyHex,
				"random_trailers=1",
				"disable_cookies=1",
				"",
			}, "\n"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var sb strings.Builder
			writeAmneziaWgSettings(&sb, tt.conf)
			if diff := cmp.Diff(tt.want, sb.String()); diff != "" {
				t.Errorf("writeAmneziaWgSettings() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestConfigureInterfaceAppliesAmneziaWGSettings(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(0xa0 + i)
	}
	keyHex := hex.EncodeToString(key[:])

	awg := stubAmneziaConfig{
		jc:                  4,
		jmin:                40,
		jmax:                120,
		s1:                  16,
		s2:                  20,
		s3:                  24,
		s4:                  28,
		h1Min:               100000,
		h1Max:               100000,
		h2Min:               200000,
		h2Max:               250000,
		h3Min:               300000,
		h3Max:               350000,
		h4Min:               400000,
		h4Max:               450000,
		i1:                  "<b 0x112233>",
		i2:                  "<r 16>",
		i3:                  "<rd 8>",
		i4:                  "<t>",
		i5:                  "<rc 8>",
		rekeyAfterMin:       120,
		rekeyAfter:          180,
		rekeyTimeoutMin:     5,
		rekeyTimeoutMax:     10,
		rejectAfterMin:      180,
		rejectAfterMax:      200,
		keepaliveMin:        10,
		keepaliveMax:        15,
		maxHandshakeMin:     18,
		maxHandshakeMax:     22,
		contentPadMin:       16,
		contentPadMax:       64,
		headerProtectionKey: key,
		randomTrailers:      true,
		disableCookies:      true,
	}

	dev := wgbackend.NewDevice(newIdleTUN(), wgbackend.NewDefaultBind(), wgbackend.NewLogger(wgbackend.LogLevelSilent, ""))
	t.Cleanup(dev.Close)

	c := NewUSPConfigurerNoUAPI(dev, "wgtest0", bind.NewActivityRecorder(), awg)

	privKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("wgtypes.GeneratePrivateKey() error = %v", err)
	}
	if err := c.ConfigureInterface(privKey.String(), 0); err != nil {
		t.Fatalf("ConfigureInterface() error = %v", err)
	}

	dump, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("dev.IpcGet() error = %v", err)
	}

	lines := make(map[string]bool)
	for _, line := range strings.Split(strings.TrimSpace(dump), "\n") {
		lines[line] = true
	}

	wantLines := []string{
		"jc=4",
		"jmin=40",
		"jmax=120",
		"s1=16",
		"s2=20",
		"s3=24",
		"s4=28",
		"h1=100000",
		"h2=200000-250000",
		"h3=300000-350000",
		"h4=400000-450000",
		"i1=<b 0x112233>",
		"i2=<r 16>",
		"i3=<rd 8>",
		"i4=<t>",
		"i5=<rc 8>",
		"rekey_after_time=120-180",
		"rekey_timeout=5-10",
		"reject_after_time=180-200",
		"keepalive_timeout=10-15",
		"max_handshake_attempts=18-22",
		"content_padding_addition=16-64",
		"header_protection_key=" + keyHex,
		"random_trailers=1",
		"disable_cookies=1",
	}

	for _, wantLine := range wantLines {
		if !lines[wantLine] {
			t.Errorf("dev.IpcGet() missing %q; full dump:\n%s", wantLine, dump)
		}
	}
}

func TestZeroBasedRangeRoundTrip(t *testing.T) {
	env := map[string]string{
		"NETBIRD_AMNEZIA_CONTENT_PADDING_ADDITION": "0-64",
	}
	parsed := mgmamneziawg.ParseEnv(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
	if err := parsed.Validate(); err != nil {
		t.Fatalf("ParseEnv().Validate() error = %v", err)
	}
	if parsed.ContentPaddingAdditionMin != 0 || parsed.ContentPaddingAdditionMax != 64 {
		t.Fatalf("ParseEnv() content padding = %d-%d, want 0-64", parsed.ContentPaddingAdditionMin, parsed.ContentPaddingAdditionMax)
	}

	// Mirror management's toAmneziaConfig: unset zero min, set non-zero max.
	pb := &mgmProto.AmneziaConfig{
		ContentPaddingAdditionMax: &parsed.ContentPaddingAdditionMax,
	}
	clientCfg := clientamneziawg.FromProtobuf(pb)
	if clientCfg.IsEmpty() {
		t.Fatalf("FromProtobuf() returned empty config for 0-64 range")
	}

	var sb strings.Builder
	writeAmneziaWgSettings(&sb, clientCfg)
	if got, want := sb.String(), "content_padding_addition=0-64\n"; got != want {
		t.Fatalf("writeAmneziaWgSettings() = %q, want %q", got, want)
	}

	dev := wgbackend.NewDevice(newIdleTUN(), wgbackend.NewDefaultBind(), wgbackend.NewLogger(wgbackend.LogLevelSilent, ""))
	t.Cleanup(dev.Close)

	c := NewUSPConfigurerNoUAPI(dev, "wgtest0", bind.NewActivityRecorder(), clientCfg)
	privKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("wgtypes.GeneratePrivateKey() error = %v", err)
	}
	if err := c.ConfigureInterface(privKey.String(), 0); err != nil {
		t.Fatalf("ConfigureInterface() error = %v", err)
	}

	dump, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("dev.IpcGet() error = %v", err)
	}
	if !strings.Contains(dump, "content_padding_addition=0-64\n") {
		t.Errorf("dev.IpcGet() missing %q; full dump:\n%s", "content_padding_addition=0-64", dump)
	}
}

func TestConfigureInterfaceRejectsOversizedS4(t *testing.T) {
	dev := wgbackend.NewDevice(newIdleTUN(), wgbackend.NewDefaultBind(), wgbackend.NewLogger(wgbackend.LogLevelSilent, ""))
	t.Cleanup(dev.Close)

	oversizedS4 := uint32(wgbackend.MaxMessageSize - wgbackend.MessageTransportSize)
	c := NewUSPConfigurerNoUAPI(dev, "wgtest0", bind.NewActivityRecorder(), stubAmneziaConfig{s4: oversizedS4})

	privKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("wgtypes.GeneratePrivateKey() error = %v", err)
	}
	if err := c.ConfigureInterface(privKey.String(), 0); err == nil {
		t.Fatalf("ConfigureInterface() with s4=%d succeeded, want error", oversizedS4)
	}
}
