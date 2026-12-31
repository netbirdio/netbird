package securitykey

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/management/securitykey/keyproof"
)

const testChannel = 0x01020304

// fakeKey is a FIDO2 security key answering CTAPHID reports.
type fakeKey struct {
	t    *testing.T
	info authenticatorInfo
	// held are the credential IDs the key can sign with, per relying party.
	held map[string][]byte
	// status, when set, answers every assertion.
	status byte
	// silent keeps the key from answering CBOR requests.
	silent bool

	request   []byte
	length    int
	command   byte
	reports   [][]byte
	allowed   []int
	cancelled bool
}

func newFakeKey(t *testing.T) *fakeKey {
	return &fakeKey{t: t, info: authenticatorInfo{Versions: []string{"FIDO_2_0"}}, held: map[string][]byte{}}
}

func (f *fakeKey) write(report []byte) error {
	require.Len(f.t, report, reportSize)
	channelID := binary.BigEndian.Uint32(report)
	if report[4]&0x80 != 0 {
		f.command = report[4]
		f.length = int(binary.BigEndian.Uint16(report[5:]))
		f.request = append([]byte(nil), report[initHeaderSize:]...)
	} else {
		f.request = append(f.request, report[contHeaderSize:]...)
	}
	if len(f.request) < f.length {
		return nil
	}
	request := f.request[:f.length]

	switch f.command {
	case cmdInit:
		f.answer(channelID, cmdInit, []byte("someone else's answer"))
		resp := append([]byte(nil), request...)
		resp = binary.BigEndian.AppendUint32(resp, testChannel)
		f.answer(channelID, cmdInit, append(resp, 2, 5, 8, 0, capabilityCBOR))
	case cmdCancel:
		f.cancelled = true
	case cmdCBOR:
		if f.silent {
			f.answer(channelID, cmdKeepalive, []byte{1})
			return nil
		}
		f.answer(channelID, cmdKeepalive, []byte{1})
		f.answer(channelID, cmdCBOR, f.cbor(request))
	}
	return nil
}

func (f *fakeKey) cbor(request []byte) []byte {
	switch request[0] {
	case ctapGetInfo:
		body, err := cbor.Marshal(f.info)
		require.NoError(f.t, err)
		return append([]byte{statusOK}, body...)
	case ctapGetAssertion:
		var req assertionRequest
		require.NoError(f.t, cbor.Unmarshal(request[1:], &req))
		assert.Equal(f.t, map[string]bool{"up": false}, req.Options)
		f.allowed = append(f.allowed, len(req.AllowList))
		if f.status != statusOK {
			return []byte{f.status}
		}
		for _, cred := range req.AllowList {
			if string(cred.ID) != string(f.held[req.RPID]) {
				continue
			}
			body, err := cbor.Marshal(assertionResponse{
				Credential: cred,
				AuthData:   make([]byte, minAuthenticatorData),
				Signature:  req.ClientDataHash,
			})
			require.NoError(f.t, err)
			return append([]byte{statusOK}, body...)
		}
		return []byte{statusNoCredentials}
	default:
		return []byte{0x01}
	}
}

// answer queues a message split into reports.
func (f *fakeKey) answer(channelID uint32, command byte, payload []byte) {
	report := make([]byte, reportSize)
	binary.BigEndian.PutUint32(report, channelID)
	report[4] = command
	binary.BigEndian.PutUint16(report[5:], uint16(len(payload)))
	payload = payload[copy(report[initHeaderSize:], payload):]
	f.reports = append(f.reports, report)
	for seq := byte(0); len(payload) > 0; seq++ {
		report = make([]byte, reportSize)
		binary.BigEndian.PutUint32(report, channelID)
		report[4] = seq
		payload = payload[copy(report[contHeaderSize:], payload):]
		f.reports = append(f.reports, report)
	}
}

func (f *fakeKey) read(time.Duration) ([]byte, error) {
	if len(f.reports) == 0 {
		return nil, nil
	}
	report := f.reports[0]
	f.reports = f.reports[1:]
	return report, nil
}

func (f *fakeKey) close() {}

func TestProve_SignsPerRelyingPartyInChunks(t *testing.T) {
	long := make([]byte, 100)
	long[0] = 'b'
	key := newFakeKey(t)
	key.held["a.example"] = []byte("a3")
	key.held["b.example"] = long
	creds := []Credential{
		{ID: []byte("a1"), RPID: "a.example"},
		{ID: long, RPID: "b.example"},
		{ID: []byte("a2"), RPID: "a.example"},
		{ID: []byte("a3"), RPID: "a.example"},
		{ID: []byte("c1"), RPID: "c.example"},
	}
	key.info.MaxCredentialCountInList = 2

	proofs, err := prove(context.Background(), key, []byte("nonce"), []byte("peer"), creds)
	require.NoError(t, err)
	digest := keyproof.Digest([]byte("nonce"), []byte("peer"))
	require.Len(t, proofs, 2)
	assert.Equal(t, []byte("a3"), proofs[0].CredentialID)
	assert.Equal(t, long, proofs[1].CredentialID)
	assert.Equal(t, digest, proofs[0].Signature)
	assert.Equal(t, []byte("nonce"), proofs[0].Nonce)
	assert.Equal(t, []int{2, 1, 1, 1}, key.allowed)
}

func TestProve_NoCredentialOnKey(t *testing.T) {
	key := newFakeKey(t)
	creds := []Credential{{ID: []byte("a1"), RPID: "a.example"}, {ID: []byte("a2"), RPID: "a.example"}}

	proofs, err := prove(context.Background(), key, nil, nil, creds)
	require.NoError(t, err)
	assert.Empty(t, proofs)
	assert.Equal(t, []int{1, 1}, key.allowed, "one credential per request unless the key states more")
}

func TestProve_UserVerificationRequired(t *testing.T) {
	key := newFakeKey(t)
	key.status = statusPINRequired

	_, err := prove(context.Background(), key, nil, nil, []Credential{{ID: []byte("a1"), RPID: "a.example"}})
	assert.ErrorIs(t, err, ErrUserVerificationRequired)
}

func TestProve_SkipsU2FOnlyKey(t *testing.T) {
	key := newFakeKey(t)
	key.info.Versions = []string{"U2F_V2"}

	proofs, err := prove(context.Background(), key, nil, nil, []Credential{{ID: []byte("a1"), RPID: "a.example"}})
	require.NoError(t, err)
	assert.Empty(t, proofs)
	assert.Empty(t, key.allowed)
}

func TestTransact_CancelsWhenContextEnds(t *testing.T) {
	key := newFakeKey(t)
	key.silent = true
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	ch, err := openChannel(ctx, key)
	require.NoError(t, err)
	_, err = ch.getInfo(ctx)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.True(t, key.cancelled)
}

func TestReceive_DeviceError(t *testing.T) {
	key := newFakeKey(t)
	key.answer(testChannel, cmdError, []byte{errChannelBusy})
	ch := &channel{dev: key, id: testChannel}

	_, err := ch.receive(context.Background(), cmdCBOR)
	assert.ErrorIs(t, err, ErrBusy)
}

func TestIsFIDODescriptor(t *testing.T) {
	yubiKey := []byte{
		0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08,
		0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91,
		0x02, 0xc0,
	}
	keyboard := []byte{0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0xc0}

	tests := []struct {
		name string
		desc []byte
		want bool
	}{
		{name: "security key", desc: yubiKey, want: true},
		{name: "keyboard", desc: keyboard},
		{name: "second collection", desc: append(append([]byte(nil), keyboard...), yubiKey...), want: true},
		{name: "extended usage", desc: []byte{0x0b, 0x01, 0x00, 0xd0, 0xf1, 0xa1, 0x01}, want: true},
		{name: "long item first", desc: append([]byte{0xfe, 0x02, 0x10, 0xaa, 0xbb}, yubiKey...), want: true},
		{name: "truncated", desc: []byte{0x06, 0xd0}},
		{name: "empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isFIDODescriptor(tt.desc))
		})
	}
}
