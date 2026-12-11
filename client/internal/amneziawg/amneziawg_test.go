package amneziawg

import (
	"bytes"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

func TestFromProtobuf(t *testing.T) {
	validKeySlice := bytes.Repeat([]byte{0x42}, 32)
	var validKey [32]byte
	copy(validKey[:], validKeySlice)

	tests := []struct {
		name      string
		in        *mgmProto.AmneziaConfig
		want      AmneziaConfig
		wantEmpty bool
	}{
		{
			name:      "nil proto",
			in:        nil,
			want:      AmneziaConfig{},
			wantEmpty: true,
		},
		{
			name:      "empty proto",
			in:        &mgmProto.AmneziaConfig{},
			want:      AmneziaConfig{},
			wantEmpty: true,
		},
		{
			name: "partial optional fields",
			in: &mgmProto.AmneziaConfig{
				Jc:                  proto.Int32(4),
				Jmin:                proto.Int32(50),
				Jmax:                proto.Int32(100),
				H1Min:               proto.Uint32(100001),
				I1:                  proto.String("<r 16>"),
				RandomTrailers:      proto.Bool(true),
				HeaderProtectionKey: []byte("too-short"),
			},
			want: AmneziaConfig{
				Jc:             4,
				Jmin:           50,
				Jmax:           100,
				H1Min:          100001,
				I1:             "<r 16>",
				RandomTrailers: true,
			},
			wantEmpty: false,
		},
		{
			name: "full AWG 3.1",
			in: &mgmProto.AmneziaConfig{
				Jc:                        proto.Int32(5),
				Jmin:                      proto.Int32(40),
				Jmax:                      proto.Int32(120),
				S1:                        proto.Int32(24),
				S2:                        proto.Int32(32),
				S3:                        proto.Uint32(16),
				S4:                        proto.Uint32(20),
				H1Min:                     proto.Uint32(100000),
				H1Max:                     proto.Uint32(100000),
				H2Min:                     proto.Uint32(200000),
				H2Max:                     proto.Uint32(250000),
				H3Min:                     proto.Uint32(300000),
				H3Max:                     proto.Uint32(350000),
				H4Min:                     proto.Uint32(400000),
				H4Max:                     proto.Uint32(450000),
				I1:                        proto.String("<b 0x112233>"),
				I2:                        proto.String("<r 16>"),
				I3:                        proto.String("<b 0xdeadbeef>"),
				I4:                        proto.String("<t>"),
				I5:                        proto.String("<rc 8>"),
				RekeyAfterTimeMin:         proto.Uint32(120),
				RekeyAfterTimeMax:         proto.Uint32(180),
				RekeyTimeoutMin:           proto.Uint32(5),
				RekeyTimeoutMax:           proto.Uint32(10),
				RejectAfterTimeMin:        proto.Uint32(180),
				RejectAfterTimeMax:        proto.Uint32(200),
				KeepaliveTimeoutMin:       proto.Uint32(10),
				KeepaliveTimeoutMax:       proto.Uint32(15),
				MaxHandshakeAttemptsMin:   proto.Uint32(18),
				MaxHandshakeAttemptsMax:   proto.Uint32(22),
				ContentPaddingAdditionMin: proto.Uint32(16),
				ContentPaddingAdditionMax: proto.Uint32(64),
				HeaderProtectionKey:       validKeySlice,
				RandomTrailers:            proto.Bool(true),
				DisableCookies:            proto.Bool(true),
			},
			want: AmneziaConfig{
				Jc:                        5,
				Jmin:                      40,
				Jmax:                      120,
				S1:                        24,
				S2:                        32,
				S3:                        16,
				S4:                        20,
				H1Min:                     100000,
				H1Max:                     100000,
				H2Min:                     200000,
				H2Max:                     250000,
				H3Min:                     300000,
				H3Max:                     350000,
				H4Min:                     400000,
				H4Max:                     450000,
				I1:                        "<b 0x112233>",
				I2:                        "<r 16>",
				I3:                        "<b 0xdeadbeef>",
				I4:                        "<t>",
				I5:                        "<rc 8>",
				RekeyAfterTimeMin:         120,
				RekeyAfterTimeMax:         180,
				RekeyTimeoutMin:           5,
				RekeyTimeoutMax:           10,
				RejectAfterTimeMin:        180,
				RejectAfterTimeMax:        200,
				KeepaliveTimeoutMin:       10,
				KeepaliveTimeoutMax:       15,
				MaxHandshakeAttemptsMin:   18,
				MaxHandshakeAttemptsMax:   22,
				ContentPaddingAdditionMin: 16,
				ContentPaddingAdditionMax: 64,
				HeaderProtectionKey:       validKey,
				RandomTrailers:            true,
				DisableCookies:            true,
			},
			wantEmpty: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FromProtobuf(tt.in)
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("FromProtobuf() mismatch (-want +got):\n%s", diff)
			}
			if got.IsEmpty() != tt.wantEmpty {
				t.Errorf("FromProtobuf().IsEmpty() = %v, want %v", got.IsEmpty(), tt.wantEmpty)
			}
		})
	}
}

func TestAmneziaConfig_EqualAndIsEmpty(t *testing.T) {
	base := AmneziaConfig{
		Jc:             3,
		S1:             16,
		H1Min:          1000,
		H1Max:          2000,
		I1:             "<b 0xdeadbeef>",
		RandomTrailers: true,
	}
	same := base
	diffJc := base
	diffJc.Jc = 4

	diffKey := base
	diffKey.HeaderProtectionKey[0] = 1

	diffBool := base
	diffBool.DisableCookies = true

	if !base.Equal(same) {
		t.Errorf("base.Equal(same) = false, want true")
	}
	if base.Equal(diffJc) {
		t.Errorf("base.Equal(diffJc) = true, want false")
	}
	if base.Equal(diffKey) {
		t.Errorf("base.Equal(diffKey) = true, want false")
	}
	if base.Equal(diffBool) {
		t.Errorf("base.Equal(diffBool) = true, want false")
	}
	if !(AmneziaConfig{}).IsEmpty() {
		t.Errorf("(AmneziaConfig{}).IsEmpty() = false, want true")
	}
	if base.IsEmpty() {
		t.Errorf("base.IsEmpty() = true, want false")
	}
	if (AmneziaConfig{HeaderProtectionKey: [32]byte{1}}).IsEmpty() {
		t.Errorf("non-zero key IsEmpty() = true, want false")
	}
	if (AmneziaConfig{DisableCookies: true}).IsEmpty() {
		t.Errorf("DisableCookies=true IsEmpty() = true, want false")
	}
}
