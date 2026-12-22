package messages

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDetermineClientMessageTypeRejectsHello(t *testing.T) {
	// The reserved legacy Hello message (type 1) must be rejected by the server.
	msg := []byte{byte(CurrentProtocolVersion), byte(MsgTypeHello)}
	if _, err := DetermineClientMessageType(msg); err == nil {
		t.Fatalf("expected hello message type to be rejected")
	}
}

func TestMarshalAuthMsg(t *testing.T) {
	peerID := HashID("abdFAaBcawquEiCMzAabYosuUaGLtSNhKxz+")
	msg, err := MarshalAuthMsg(peerID, []byte{})
	if err != nil {
		t.Fatalf("error: %v", err)
	}

	msgType, err := DetermineClientMessageType(msg)
	if err != nil {
		t.Fatalf("error: %v", err)
	}

	if msgType != MsgTypeAuth {
		t.Errorf("expected %d, got %d", MsgTypeAuth, msgType)
	}

	receivedPeerID, _, err := UnmarshalAuthMsg(msg)
	if err != nil {
		t.Fatalf("error: %v", err)
	}
	if receivedPeerID.String() != peerID.String() {
		t.Errorf("expected %s, got %s", peerID, receivedPeerID)
	}
}

func TestMarshalAuthResponse(t *testing.T) {
	address := "myaddress"
	msg, err := MarshalAuthResponse(address)
	if err != nil {
		t.Fatalf("error: %v", err)
	}

	msgType, err := DetermineServerMessageType(msg)
	if err != nil {
		t.Fatalf("error: %v", err)
	}

	if msgType != MsgTypeAuthResponse {
		t.Errorf("expected %d, got %d", MsgTypeAuthResponse, msgType)
	}

	respAddr, err := UnmarshalAuthResponse(msg)
	if err != nil {
		t.Fatalf("error: %v", err)
	}
	if respAddr != address {
		t.Errorf("expected %s, got %s", address, respAddr)
	}
}

func TestMarshalTransportMsg(t *testing.T) {
	peerID := HashID("abdFAaBcawquEiCMzAabYosuUaGLtSNhKxz+")
	payload := []byte("payload")
	msg, err := MarshalTransportMsg(CurrentProtocolVersion, peerID, payload)
	if err != nil {
		t.Fatalf("error: %v", err)
	}

	msgType, err := DetermineClientMessageType(msg)
	if err != nil {
		t.Fatalf("error: %v", err)
	}

	if msgType != MsgTypeTransport {
		t.Errorf("expected %d, got %d", MsgTypeTransport, msgType)
	}

	uPeerID, err := UnmarshalTransportID(msg)
	if err != nil {
		t.Fatalf("failed to unmarshal transport id: %v", err)
	}

	if uPeerID.String() != peerID.String() {
		t.Errorf("expected %s, got %s", peerID, uPeerID)
	}

	id, respPayload, err := UnmarshalTransportMsg(msg)
	if err != nil {
		t.Fatalf("error: %v", err)
	}

	if id.String() != peerID.String() {
		t.Errorf("expected: '%s', got: '%s'", peerID, id)
	}

	if string(respPayload) != string(payload) {
		t.Errorf("expected %s, got %s", payload, respPayload)
	}
}

func TestMarshalHealthcheck(t *testing.T) {
	msg := MarshalHealthcheck()

	_, err := ValidateVersion(msg)
	if err != nil {
		t.Fatalf("error: %v", err)
	}

	msgType, err := DetermineServerMessageType(msg)
	if err != nil {
		t.Fatalf("error: %v", err)
	}

	if msgType != MsgTypeHealthCheck {
		t.Errorf("expected %d, got %d", MsgTypeHealthCheck, msgType)
	}
}

func TestReadVersion(t *testing.T) {
	_, err := ReadVersion([]byte{byte(ProtocolV1)})
	assert.ErrorIs(t, err, ErrInvalidMessageLength, "a header needs two bytes")

	_, err = ReadVersion([]byte{0, byte(MsgTypeAuth)})
	assert.ErrorIs(t, err, ErrUnsupportedVersion, "version zero is invalid")

	for _, version := range []ProtocolVersion{1, 2, 128, 255} {
		got, err := ReadVersion([]byte{byte(version), byte(MsgTypeAuth)})
		require.NoError(t, err)
		assert.Equal(t, version, got, "the advertised version must be returned unchanged")
	}
}

func TestSelectVersion(t *testing.T) {
	assert.Equal(t, ProtocolV1, SelectVersion(1, 1), "equal versions select themselves")
	assert.Equal(t, ProtocolV1, SelectVersion(2, 1), "a higher advertised version selects the server maximum")
	assert.Equal(t, ProtocolV1, SelectVersion(255, 1), "the highest advertised version selects the server maximum")
	assert.Equal(t, ProtocolVersion(2), SelectVersion(2, 3), "a lower advertised version selects itself")
	assert.Equal(t, ProtocolVersion(2), SelectVersion(3, 2), "a higher advertised version selects the server maximum")
}

func TestValidateVersionAcceptsOnlyCurrent(t *testing.T) {
	_, err := ValidateVersion([]byte{byte(CurrentProtocolVersion), byte(MsgTypeHealthCheck)})
	require.NoError(t, err)

	_, err = ValidateVersion([]byte{byte(CurrentProtocolVersion) + 1, byte(MsgTypeHealthCheck)})
	assert.ErrorIs(t, err, ErrUnsupportedVersion, "the client build accepts only its own version")

	_, err = ValidateVersion([]byte{0, byte(MsgTypeHealthCheck)})
	assert.ErrorIs(t, err, ErrUnsupportedVersion, "version zero is invalid")
}

func TestValidateConnectionVersion(t *testing.T) {
	require.NoError(t, ValidateConnectionVersion([]byte{1, byte(MsgTypeHealthCheck)}, ProtocolV1))
	assert.ErrorIs(t, ValidateConnectionVersion([]byte{2, byte(MsgTypeHealthCheck)}, ProtocolV1), ErrUnsupportedVersion, "a frame must carry the selected version")
	assert.ErrorIs(t, ValidateConnectionVersion([]byte{1, byte(MsgTypeHealthCheck)}, 2), ErrUnsupportedVersion, "a frame below the selected version is rejected too")
	assert.ErrorIs(t, ValidateConnectionVersion([]byte{0, byte(MsgTypeHealthCheck)}, ProtocolV1), ErrUnsupportedVersion, "version zero is invalid")
	assert.ErrorIs(t, ValidateConnectionVersion([]byte{1}, ProtocolV1), ErrInvalidMessageLength, "a header needs two bytes")
}

func TestDetermineClientMessageTypeClassification(t *testing.T) {
	rejected := []struct {
		name    string
		msgType MsgType
		wantErr error
	}{
		{"hello is reserved", MsgTypeHello, ErrReservedMsgType},
		{"hello response is reserved", MsgTypeHelloResponse, ErrReservedMsgType},
		{"auth response is server to client only", MsgTypeAuthResponse, ErrMsgTypeDirection},
		{"peers online is server to client only", MsgTypePeersOnline, ErrMsgTypeDirection},
		{"peers went offline is server to client only", MsgTypePeersWentOffline, ErrMsgTypeDirection},
		{"zero is unknown", MsgTypeUnknown, ErrUnknownMsgType},
		{"a future type is unknown", MsgType(200), ErrUnknownMsgType},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DetermineClientMessageType([]byte{byte(ProtocolV1), byte(tc.msgType)})
			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, MsgTypeUnknown, got, "a rejected type must not be returned")
		})
	}

	accepted := []MsgType{MsgTypeAuth, MsgTypeTransport, MsgTypeClose, MsgTypeHealthCheck, MsgTypeSubscribePeerState, MsgTypeUnsubscribePeerState}
	for _, msgType := range accepted {
		got, err := DetermineClientMessageType([]byte{byte(ProtocolV1), byte(msgType)})
		require.NoError(t, err)
		assert.Equal(t, msgType, got, "a client message type must be returned")
	}
}

func TestReadMsgType(t *testing.T) {
	// Types of both directions and an unknown one are returned as they are.
	for _, msgType := range []MsgType{MsgTypeAuth, MsgTypeAuthResponse, MsgTypeTransport, MsgType(200)} {
		got, err := ReadMsgType([]byte{byte(CurrentProtocolVersion), byte(msgType)})
		require.NoError(t, err)
		assert.Equal(t, msgType, got, "the type in the header must be returned")
	}

	got, err := ReadMsgType([]byte{byte(CurrentProtocolVersion)})
	assert.ErrorIs(t, err, ErrInvalidMessageLength)
	assert.Equal(t, MsgTypeUnknown, got, "a message without a type has none to return")
}

func TestIsDatagramMsg(t *testing.T) {
	datagram := []MsgType{MsgTypeTransport, MsgTypeHealthCheck}
	for _, msgType := range datagram {
		msg := []byte{byte(CurrentProtocolVersion), byte(msgType)}
		assert.True(t, IsDatagramMsg(msg), "type %d must be sent as a datagram", msgType)
	}

	stream := []MsgType{
		MsgTypeAuth, MsgTypeAuthResponse, MsgTypeClose,
		MsgTypeSubscribePeerState, MsgTypeUnsubscribePeerState, MsgTypePeersOnline, MsgTypePeersWentOffline,
		MsgTypeHello, MsgTypeHelloResponse, MsgTypeUnknown, MsgType(200),
	}
	for _, msgType := range stream {
		msg := []byte{byte(CurrentProtocolVersion), byte(msgType)}
		assert.False(t, IsDatagramMsg(msg), "type %d must be sent on the stream", msgType)
	}

	assert.False(t, IsDatagramMsg([]byte{byte(CurrentProtocolVersion)}), "a message without a type is not a datagram message")
	assert.False(t, IsDatagramMsg(nil), "an empty message is not a datagram message")
}

func TestAuthEnvelopeRoundTrip(t *testing.T) {
	peerID := HashID("future-client")
	token := []byte("0123456789abcdef")
	cases := []struct {
		name    string
		version ProtocolVersion
		ext     []byte
	}{
		{"v2 without extension", 2, nil},
		{"v2 with json extension", 2, []byte(`{"cred2":"value"}`)},
		{"v255 with opaque extension", 255, []byte("opaque-extension-bytes")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg, err := MarshalAuthEnvelope(tc.version, peerID, token, tc.ext)
			require.NoError(t, err)

			version, err := ReadVersion(msg)
			require.NoError(t, err)
			assert.Equal(t, tc.version, version, "the header must carry the advertised version")

			msgType, err := DetermineClientMessageType(msg)
			require.NoError(t, err)
			assert.Equal(t, MsgType(MsgTypeAuth), msgType, "the envelope is an auth message")

			gotID, gotToken, err := UnmarshalAuthMsg(msg)
			require.NoError(t, err)
			assert.Equal(t, peerID, *gotID, "the peer ID must be preserved")
			assert.Equal(t, token, gotToken, "the token must be returned without the extension bytes")
		})
	}
}

func TestMarshalAuthEnvelopeRejectsInvalidInput(t *testing.T) {
	peerID := HashID("future-client")

	_, err := MarshalAuthEnvelope(ProtocolV1, peerID, []byte("token"), nil)
	assert.Error(t, err, "v1 does not use the envelope layout")

	_, err = MarshalAuthEnvelope(2, peerID, nil, nil)
	assert.ErrorIs(t, err, ErrInvalidTokenLength, "the token is mandatory")

	_, err = MarshalAuthEnvelope(2, peerID, []byte("token"), make([]byte, MaxHandshakeSize))
	assert.Error(t, err, "the envelope must fit the handshake size limit")
}

func TestUnmarshalAuthMsgV1LayoutUnchanged(t *testing.T) {
	peerID := HashID("legacy-client")
	// In the v1 layout the token runs to the end of the frame, so bytes that would be a
	// length prefix in the envelope belong to the token here.
	payload := []byte{0x00, 0x05, 'a', 'b', 'c', 'd', 'e', 'f', 'g'}
	msg, err := MarshalAuthMsg(peerID, payload)
	require.NoError(t, err)

	gotID, gotToken, err := UnmarshalAuthMsg(msg)
	require.NoError(t, err)
	assert.Equal(t, peerID, *gotID, "the peer ID must be preserved")
	assert.Equal(t, payload, gotToken, "the v1 token must be returned whole")
}

func TestUnmarshalAuthMsgRejectsMalformedFrames(t *testing.T) {
	peerID := HashID("future-client")
	valid, err := MarshalAuthEnvelope(2, peerID, []byte("token"), []byte("ext"))
	require.NoError(t, err)

	t.Run("zero token length", func(t *testing.T) {
		msg := append([]byte(nil), valid...)
		binary.BigEndian.PutUint16(msg[offsetAuthTokenLen:], 0)
		_, _, err := UnmarshalAuthMsg(msg)
		assert.ErrorIs(t, err, ErrInvalidTokenLength)
	})

	t.Run("token length past the end", func(t *testing.T) {
		msg := append([]byte(nil), valid...)
		binary.BigEndian.PutUint16(msg[offsetAuthTokenLen:], uint16(len(msg)))
		_, _, err := UnmarshalAuthMsg(msg)
		assert.ErrorIs(t, err, ErrInvalidTokenLength)
	})

	t.Run("truncated before the length field", func(t *testing.T) {
		_, _, err := UnmarshalAuthMsg(valid[:headerTotalSizeAuth+1])
		assert.ErrorIs(t, err, ErrInvalidMessageLength)
	})

	t.Run("version zero", func(t *testing.T) {
		msg := append([]byte(nil), valid...)
		msg[0] = 0
		_, _, err := UnmarshalAuthMsg(msg)
		assert.ErrorIs(t, err, ErrUnsupportedVersion)
	})

	t.Run("invalid magic", func(t *testing.T) {
		msg := append([]byte(nil), valid...)
		msg[offsetMagicByte] ^= 0xFF
		_, _, err := UnmarshalAuthMsg(msg)
		assert.Error(t, err)
	})

	t.Run("shorter than the fixed header", func(t *testing.T) {
		_, _, err := UnmarshalAuthMsg(valid[:headerTotalSizeAuth-1])
		assert.ErrorIs(t, err, ErrInvalidMessageLength)
	})
}

func TestAuthResponseV1LayoutUnchanged(t *testing.T) {
	msg, err := NewEncoder(ProtocolV1, MaxMessageSize).AuthResponse("rels://relay.example.com")
	require.NoError(t, err)
	want := append([]byte{byte(ProtocolV1), byte(MsgTypeAuthResponse)}, "rels://relay.example.com"...)
	assert.Equal(t, want, msg, "a v1 response must stay the header followed by the address")

	ext, err := UnmarshalAuthResponseExtension(msg)
	require.NoError(t, err)
	assert.Nil(t, ext, "a v1 response has no extension area")
}

func TestAuthResponseEnvelopeRoundTrip(t *testing.T) {
	const address = "rels://relay.example.com:443"
	cases := []struct {
		name    string
		version ProtocolVersion
		ext     []byte
	}{
		{"v2 without extension", 2, nil},
		{"v2 with extension entries", 2, []byte{2, 0, 2, 0, 60, 200, 0, 1, 'x'}},
		{"v7 with extension entries", 7, []byte{2, 0, 2, 0, 60}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg, err := NewEncoder(tc.version, MaxMessageSize).AuthResponseEnvelope(address, tc.ext)
			require.NoError(t, err)
			assert.Equal(t, byte(tc.version), msg[0], "the response must carry the version")
			assert.Equal(t, byte(MsgTypeAuthResponse), msg[1])
			assert.Equal(t, uint16(len(address)), binary.BigEndian.Uint16(msg[offsetAuthRespAddrLen:]), "the address must be length-prefixed")

			// A client that knows no extension entry must still read the address.
			addr, err := UnmarshalAuthResponse(msg)
			require.NoError(t, err)
			assert.Equal(t, address, addr, "the address must not include the extension area")

			ext, err := UnmarshalAuthResponseExtension(msg)
			require.NoError(t, err)
			assert.Equal(t, len(tc.ext), len(ext), "the extension area must keep its length")
			assert.Equal(t, append([]byte{}, tc.ext...), append([]byte{}, ext...), "the extension area must be returned unchanged")
		})
	}
}

func TestAuthResponseUsesEnvelopeFromV2(t *testing.T) {
	enc := NewEncoder(ProtocolV2, MaxMessageSize)
	got, err := enc.AuthResponse("rels://relay.example.com")
	require.NoError(t, err)
	want, err := enc.AuthResponseEnvelope("rels://relay.example.com", nil)
	require.NoError(t, err)
	assert.Equal(t, want, got, "a v2 response without entries must be the envelope with an empty extension area")
}

func TestAuthResponseEnvelopeRejectsInvalidInput(t *testing.T) {
	_, err := NewEncoder(ProtocolV1, MaxMessageSize).AuthResponseEnvelope("rels://relay.example.com", nil)
	assert.Error(t, err, "v1 has no response envelope")

	enc := NewEncoder(ProtocolV2, MaxMessageSize)
	_, err = enc.AuthResponseEnvelope("", nil)
	assert.ErrorIs(t, err, ErrInvalidAddressLength, "an empty address must be refused")

	_, err = enc.AuthResponseEnvelope("rels://relay.example.com", make([]byte, MaxHandshakeRespSize))
	assert.ErrorIs(t, err, ErrInvalidMessageLength, "a response above the handshake response limit must be refused")
}

func TestAuthResponseRejectsOversizedMessage(t *testing.T) {
	address := string(make([]byte, MaxHandshakeRespSize))
	for _, version := range []ProtocolVersion{ProtocolV1, ProtocolV2} {
		_, err := NewEncoder(version, MaxMessageSize).AuthResponse(address)
		assert.ErrorIs(t, err, ErrInvalidMessageLength, "version %d must refuse a response above the handshake response limit", version)
	}
}

func TestUnmarshalAuthResponseRejectsMalformedEnvelope(t *testing.T) {
	valid, err := NewEncoder(ProtocolV2, MaxMessageSize).AuthResponseEnvelope("rels://relay.example.com", []byte("ext"))
	require.NoError(t, err)

	cases := []struct {
		name    string
		msg     []byte
		wantErr error
	}{
		{"shorter than the length field", valid[:offsetAuthRespAddr-1], ErrInvalidMessageLength},
		{"zero address length", []byte{2, byte(MsgTypeAuthResponse), 0, 0}, ErrInvalidAddressLength},
		{"address length beyond the message", []byte{2, byte(MsgTypeAuthResponse), 0, 9, 'r'}, ErrInvalidAddressLength},
		// A relay that stamps v2 on the v1 layout: the first address bytes read as a length.
		{"v1 layout under a v2 header", append([]byte{2, byte(MsgTypeAuthResponse)}, "rels://relay.example.com"...), ErrInvalidAddressLength},
		{"version zero", []byte{0, byte(MsgTypeAuthResponse), 0, 1, 'r'}, ErrUnsupportedVersion},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := UnmarshalAuthResponse(tc.msg)
			assert.ErrorIs(t, err, tc.wantErr)
			_, err = UnmarshalAuthResponseExtension(tc.msg)
			assert.ErrorIs(t, err, tc.wantErr)
		})
	}
}

func TestEncoderStampsVersion(t *testing.T) {
	for _, version := range []ProtocolVersion{1, 2, 7} {
		enc := NewEncoder(version, MaxMessageSize)
		assert.Equal(t, version, enc.Version())
		assert.Equal(t, []byte{byte(version), byte(MsgTypeHealthCheck)}, enc.Healthcheck(), "healthcheck must carry the version")
		assert.Equal(t, []byte{byte(version), byte(MsgTypeClose)}, enc.CloseMsg(), "close must carry the version")

		resp, err := enc.AuthResponse("rel://relay.example")
		require.NoError(t, err)
		assert.Equal(t, byte(version), resp[0], "auth response must carry the version")
		assert.Equal(t, byte(MsgTypeAuthResponse), resp[1])
		addr, err := UnmarshalAuthResponse(resp)
		require.NoError(t, err)
		assert.Equal(t, "rel://relay.example", addr, "the auth response payload must be the address")

		online, err := enc.PeersOnline([]PeerID{HashID("a")})
		require.NoError(t, err)
		require.Len(t, online, 1)
		assert.Equal(t, byte(version), online[0][0], "peers online must carry the version")
		assert.Equal(t, byte(MsgTypePeersOnline), online[0][1])

		offline, err := enc.PeersWentOffline([]PeerID{HashID("a")})
		require.NoError(t, err)
		require.Len(t, offline, 1)
		assert.Equal(t, byte(version), offline[0][0], "peers went offline must carry the version")
		assert.Equal(t, byte(MsgTypePeersWentOffline), offline[0][1])
	}
}

func TestPackageEncodersUseCurrentVersion(t *testing.T) {
	current := NewEncoder(CurrentProtocolVersion, MaxMessageSize)
	assert.Equal(t, current.CloseMsg(), MarshalCloseMsg())
	assert.Equal(t, current.Healthcheck(), MarshalHealthcheck())

	want, err := current.AuthResponse("addr")
	require.NoError(t, err)
	got, err := MarshalAuthResponse("addr")
	require.NoError(t, err)
	assert.Equal(t, want, got)

	ids := []PeerID{HashID("a"), HashID("b")}
	wantOnline, err := current.PeersOnline(ids)
	require.NoError(t, err)
	gotOnline, err := MarshalPeersOnline(ids, MaxMessageSize)
	require.NoError(t, err)
	assert.Equal(t, wantOnline, gotOnline)
}

func TestUpdateTransportMsgRewritesVersionAndSender(t *testing.T) {
	dst := HashID("dst")
	sender := HashID("sender")
	payload := []byte("payload")
	msg, err := MarshalTransportMsg(CurrentProtocolVersion, dst, payload)
	require.NoError(t, err)

	require.NoError(t, UpdateTransportMsg(msg, ProtocolVersion(2), sender))
	assert.Equal(t, byte(2), msg[0], "the header must carry the destination version")
	assert.Equal(t, byte(MsgTypeTransport), msg[1], "the message type must be preserved")

	gotID, gotPayload, err := UnmarshalTransportMsg(msg)
	require.NoError(t, err)
	assert.Equal(t, sender, *gotID, "the peer ID must be rewritten to the sender")
	assert.Equal(t, payload, gotPayload, "the payload must be preserved")

	assert.ErrorIs(t, UpdateTransportMsg(msg[:headerTotalSizeTransport-1], ProtocolV1, sender), ErrInvalidMessageLength)
}

// A client that advertised a version must speak whatever the relay selected up to it, and
// refuse a relay that claims a version the client never offered.
func TestValidateSelectedVersion(t *testing.T) {
	resp, err := NewEncoder(1, MaxMessageSize).AuthResponse("rels://relay.example.com")
	require.NoError(t, err)
	v, err := ValidateSelectedVersion(resp, 2)
	require.NoError(t, err)
	assert.Equal(t, ProtocolVersion(1), v, "a v1 relay answering a v2 client selects v1")

	resp, err = NewEncoder(2, MaxMessageSize).AuthResponse("rels://relay.example.com")
	require.NoError(t, err)
	_, err = ValidateSelectedVersion(resp, 1)
	assert.ErrorIs(t, err, ErrUnsupportedVersion, "a version above the advertised one must be refused")
}

func TestEncoder_ClientFramesCarrySelectedVersion(t *testing.T) {
	enc := NewEncoder(2, MaxMessageSize)
	id := HashID("peer")

	transport, err := MarshalTransportMsg(enc.Version(), id, []byte("payload"))
	require.NoError(t, err)
	gotID, payload, err := UnmarshalTransportMsg(transport)
	require.NoError(t, err)
	assert.Equal(t, id, *gotID, "transport must carry the destination")
	assert.Equal(t, []byte("payload"), payload, "transport must carry the payload")

	sub, err := enc.SubPeerState([]PeerID{id})
	require.NoError(t, err)
	unsub, err := enc.UnsubPeerState([]PeerID{id})
	require.NoError(t, err)

	for name, msg := range map[string][]byte{
		"transport":   transport,
		"subscribe":   sub[0],
		"unsubscribe": unsub[0],
		"close":       enc.CloseMsg(),
		"healthcheck": enc.Healthcheck(),
	} {
		assert.NoErrorf(t, ValidateConnectionVersion(msg, 2), "%s must carry the selected version", name)
	}
}

func TestAppendTransportMsgKeepsExistingBytes(t *testing.T) {
	peerID := HashID("dst")
	payload := []byte("payload")
	prefix := []byte("kept")

	got := AppendTransportMsg(append([]byte(nil), prefix...), CurrentProtocolVersion, peerID, payload)
	require.Greater(t, len(got), len(prefix), "the message must be appended")
	assert.Equal(t, prefix, got[:len(prefix)], "the bytes already in dst must be kept")

	msg := got[len(prefix):]
	assert.Equal(t, byte(CurrentProtocolVersion), msg[0], "the header must carry the version")
	assert.Equal(t, byte(MsgTypeTransport), msg[1], "the header must carry the transport type")
	gotID, gotPayload, err := UnmarshalTransportMsg(msg)
	require.NoError(t, err)
	assert.Equal(t, peerID, *gotID, "the destination must be preserved")
	assert.Equal(t, payload, gotPayload, "the payload must be preserved")
}
