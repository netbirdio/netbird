package server

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/shared/signal/proto"
	"github.com/netbirdio/netbird/signal/metrics/metricstest"
)

// fakeDispatcher records every publish and subscribe instead of reaching NATS.
type fakeDispatcher struct {
	mu         sync.Mutex
	published  []*proto.EncryptedMessage
	subscribed []string
}

func (d *fakeDispatcher) SendMessage(_ context.Context, msg *proto.EncryptedMessage) (*proto.EncryptedMessage, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.published = append(d.published, msg)
	return &proto.EncryptedMessage{}, nil
}

func (d *fakeDispatcher) ListenForMessages(_ context.Context, id string, _ func(context.Context, *proto.EncryptedMessage)) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.subscribed = append(d.subscribed, id)
	return nil
}

func (d *fakeDispatcher) calls() ([]*proto.EncryptedMessage, []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]*proto.EncryptedMessage(nil), d.published...), append([]string(nil), d.subscribed...)
}

func testPeerKey(t *testing.T) string {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	return k.PublicKey().String()
}

func newFakeDispatcherServer(t *testing.T) (*Server, *fakeDispatcher) {
	t.Helper()
	s, err := NewServer(context.Background(), otel.Meter(""))
	require.NoError(t, err)
	t.Cleanup(s.Stop)
	d := &fakeDispatcher{}
	s.dispatcher = d
	return s, d
}

type peerKeyCase struct {
	name string
	key  string
}

// invalidPeerKeyCases derives each malformed key from a valid one, so a rejection
// is caused by the mutation under test and not by an unrelated defect.
func invalidPeerKeyCases(t *testing.T) []peerKeyCase {
	valid := testPeerKey(t)
	require.Len(t, valid, peerKeyEncodedLen, "generated key must be canonical")
	body := valid[:43]

	return []peerKeyCase{
		{"empty", ""},
		{"oversized by one character", valid + "A"},
		{"oversized", strings.Repeat(valid, 100)},
		{"truncated", valid[:43]},
		{"space inside", body[:20] + " " + body[21:] + "="},
		{"leading space", " " + body},
		{"trailing space", body + " "},
		{"tab inside", body[:20] + "\t" + body[21:] + "="},
		{"trailing line feed", valid + "\n"},
		{"trailing carriage return line feed", valid + "\r\n"},
		{"line feed inside", valid[:20] + "\n" + valid[20:]},
		{"carriage return inside", valid[:20] + "\r" + valid[20:]},
		{"character outside the alphabet", "*" + valid[1:]},
		{"url-safe alphabet", strings.Repeat("-", 20) + strings.Repeat("_", 23) + "="},
		{"missing padding", strings.Repeat("A", 44)},
		{"decodes to 31 bytes", strings.Repeat("A", 42) + "=="},
		{"plain identifier", strings.Repeat("peer-", 8) + "1234"},
		{"non-canonical trailing bits", nonCanonicalPeerKey(t, valid)},
	}
}

// nonCanonicalPeerKey sets a discarded bit in the last data character. The
// decoder still yields the same 32 bytes, so only the round-trip check refuses it.
func nonCanonicalPeerKey(t *testing.T, valid string) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	idx := strings.IndexByte(alphabet, valid[42])
	require.GreaterOrEqual(t, idx, 0)
	key := valid[:42] + string(alphabet[idx^1]) + "="

	parsed, err := wgtypes.ParseKey(key)
	require.NoError(t, err, "precondition: the decoder accepts non-canonical trailing bits")
	require.Equal(t, valid, parsed.String(), "precondition: both spellings decode to the same key")
	return key
}

func TestSend_RejectsInvalidRemoteKey(t *testing.T) {
	sender := testPeerKey(t)
	for _, tc := range invalidPeerKeyCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			s, d := newFakeDispatcherServer(t)

			resp, err := s.Send(context.Background(), &proto.EncryptedMessage{Key: sender, RemoteKey: tc.key})
			require.Error(t, err)
			assert.Nil(t, resp, "a rejected message must not produce a response")
			assert.Equal(t, codes.InvalidArgument, status.Code(err), "invalid remote key must be InvalidArgument")

			published, subscribed := d.calls()
			assert.Empty(t, published, "a rejected message must never be published")
			assert.Empty(t, subscribed, "Send must never subscribe")
		})
	}
}

// TestSend_LegacyHealthCheckSucceeds covers clients before v0.73.0, whose
// IsHealthy sends RemoteKey "dummy" and marks Signal disconnected on any error.
func TestSend_LegacyHealthCheckSucceeds(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	s, err := NewServer(context.Background(), sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test"))
	require.NoError(t, err)
	t.Cleanup(s.Stop)
	d := &fakeDispatcher{}
	s.dispatcher = d

	resp, err := s.Send(context.Background(), &proto.EncryptedMessage{Key: testPeerKey(t), RemoteKey: legacyHealthCheckKey})
	require.NoError(t, err, "legacy health check must succeed")
	assert.NotNil(t, resp, "legacy health check must get a response")

	published, subscribed := d.calls()
	assert.Empty(t, published, "legacy health check must never be published")
	assert.Empty(t, subscribed, "Send must never subscribe")

	rm := metricstest.Collect(t, reader)
	assert.Equal(t, map[string]int64{labelRouteRemote: 1}, metricstest.SumByAttribute(t, rm, "messages_received_total", labelRoute), "legacy health check must be counted as received")
	assert.Equal(t, map[string]int64{labelRouteRemote: 1}, metricstest.SumByAttribute(t, rm, "send_success_total", labelRoute), "legacy health check must be counted as delivered")
}

func TestSend_ValidRemoteKeyIsPublished(t *testing.T) {
	s, d := newFakeDispatcherServer(t)
	msg := &proto.EncryptedMessage{Key: testPeerKey(t), RemoteKey: testPeerKey(t), Body: []byte("payload")}

	_, err := s.Send(context.Background(), msg)
	require.NoError(t, err)

	published, _ := d.calls()
	require.Len(t, published, 1, "a message for a peer on another node must be published once")
	assert.Same(t, msg, published[0], "the message must be published unchanged")
}

func TestSend_ValidRemoteKeyOnThisNodeIsNotPublished(t *testing.T) {
	s, d := newFakeDispatcherServer(t)
	remote := testPeerKey(t)
	stream := &authTestStream{ctx: metadata.NewIncomingContext(context.Background(), metadata.Pairs(proto.HeaderId, remote))}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	p, err := s.RegisterPeer(stream, cancel)
	require.NoError(t, err)
	t.Cleanup(func() { s.DeregisterPeer(p) })
	require.NoError(t, ctx.Err())

	_, err = s.Send(context.Background(), &proto.EncryptedMessage{Key: testPeerKey(t), RemoteKey: remote})
	require.NoError(t, err)

	published, _ := d.calls()
	assert.Empty(t, published, "a message for a peer on this node must be delivered locally")
}

func TestRegisterPeer_RejectsInvalidID(t *testing.T) {
	cases := append(invalidPeerKeyCases(t), peerKeyCase{"legacy health check key", legacyHealthCheckKey})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, d := newFakeDispatcherServer(t)
			stream := &authTestStream{ctx: metadata.NewIncomingContext(context.Background(), metadata.Pairs(proto.HeaderId, tc.key))}

			p, err := s.RegisterPeer(stream, func() {})
			require.Error(t, err)
			assert.Nil(t, p, "a rejected stream must not yield a peer")
			assert.Equal(t, codes.InvalidArgument, status.Code(err), "invalid peer ID must be InvalidArgument")

			_, found := s.registry.Get(tc.key)
			assert.False(t, found, "a rejected peer must not be registered")
			published, subscribed := d.calls()
			assert.Empty(t, subscribed, "a rejected peer must never be subscribed")
			assert.Empty(t, published, "RegisterPeer must never publish")
		})
	}
}

func TestRegisterPeer_ValidIDIsSubscribed(t *testing.T) {
	s, d := newFakeDispatcherServer(t)
	key := testPeerKey(t)
	stream := &authTestStream{ctx: metadata.NewIncomingContext(context.Background(), metadata.Pairs(proto.HeaderId, key))}

	p, err := s.RegisterPeer(stream, func() {})
	require.NoError(t, err)
	t.Cleanup(func() { s.DeregisterPeer(p) })

	assert.Equal(t, key, p.Id, "peer must be registered under the header ID")
	_, found := s.registry.Get(key)
	assert.True(t, found, "valid peer must be registered")
	_, subscribed := d.calls()
	assert.Equal(t, []string{key}, subscribed, "valid peer must be subscribed once under its key")
}

// TestValidatePeerKey_RefusesWhatTheDecoderIgnores pins why the length and
// round-trip checks exist: base64.StdEncoding skips CR and LF, so ParseKey alone
// accepts a key with a line break around it.
func TestValidatePeerKey_RefusesWhatTheDecoderIgnores(t *testing.T) {
	valid := testPeerKey(t)
	for _, key := range []string{
		valid + "\n",
		valid + "\r\n",
		"\n" + valid,
		valid[:20] + "\n" + valid[20:],
		valid[:20] + "\r" + valid[20:],
	} {
		_, err := wgtypes.ParseKey(key)
		require.NoError(t, err, "precondition: the decoder ignores line breaks in %q", key)
		assert.Error(t, validatePeerKey(key), "validatePeerKey must refuse %q", key)
	}
	assert.NoError(t, validatePeerKey(valid), "a canonical key must be accepted")
}
