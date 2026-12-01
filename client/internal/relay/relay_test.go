package relay

import (
	"net"
	"net/netip"
	"testing"

	"github.com/pion/stun/v3"
	"github.com/pion/turn/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testTURNHost     = "127.0.0.1"
	testTURNRealm    = "netbird.test"
	testTURNUsername = "probe"
	testTURNPassword = "probe-secret"
)

func TestProbeTURNAllocatesRelayAddress(t *testing.T) {
	tests := []struct {
		name  string
		proto stun.ProtoType
	}{
		{name: "udp", proto: stun.ProtoTypeUDP},
		{name: "tcp", proto: stun.ProtoTypeTCP},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			uri := startTURNServer(t, tc.proto)

			results := NewStunTurnProbe(DefaultCacheTTL).ProbeAllWaitResult(t.Context(), nil, []*stun.URI{uri})
			require.Len(t, results, 1, "one TURN URI must yield one result")
			require.NoError(t, results[0].Err)
			assert.Equal(t, uri.String(), results[0].URI, "result should name the probed server")

			relayAddr, err := netip.ParseAddrPort(results[0].Addr)
			require.NoError(t, err, "probe must report the relayed transport address")
			assert.True(t, relayAddr.Addr().Unmap().IsLoopback(), "relay address %s should come from the test server", relayAddr)
			assert.NotZero(t, relayAddr.Port(), "relay address %s should carry the allocated port", relayAddr)
		})
	}
}

func TestProbeTURNReportsRejectedCredentials(t *testing.T) {
	uri := startTURNServer(t, stun.ProtoTypeUDP)
	uri.Password = "wrong-secret"

	results := NewStunTurnProbe(DefaultCacheTTL).ProbeAllWaitResult(t.Context(), nil, []*stun.URI{uri})
	require.Len(t, results, 1, "one TURN URI must yield one result")
	assert.Error(t, results[0].Err)
	assert.Empty(t, results[0].Addr, "a rejected allocation must not report a relay address")
}

func startTURNServer(t *testing.T, proto stun.ProtoType) *stun.URI {
	t.Helper()

	cfg := turn.ServerConfig{
		Realm: testTURNRealm,
		AuthHandler: func(username, realm string, _ net.Addr) ([]byte, bool) {
			if username != testTURNUsername {
				return nil, false
			}
			return turn.GenerateAuthKey(username, realm, testTURNPassword), true
		},
	}
	relayGen := &turn.RelayAddressGeneratorStatic{
		RelayAddress: net.ParseIP(testTURNHost),
		Address:      testTURNHost,
	}

	var listenAddr string
	switch proto {
	case stun.ProtoTypeUDP:
		pc, err := net.ListenPacket("udp4", net.JoinHostPort(testTURNHost, "0"))
		require.NoError(t, err)
		cfg.PacketConnConfigs = []turn.PacketConnConfig{{PacketConn: pc, RelayAddressGenerator: relayGen}}
		listenAddr = pc.LocalAddr().String()
	case stun.ProtoTypeTCP:
		ln, err := net.Listen("tcp4", net.JoinHostPort(testTURNHost, "0"))
		require.NoError(t, err)
		cfg.ListenerConfigs = []turn.ListenerConfig{{Listener: ln, RelayAddressGenerator: relayGen}}
		listenAddr = ln.Addr().String()
	default:
		require.FailNowf(t, "unsupported TURN transport", "proto %s", proto)
	}

	server, err := turn.NewServer(cfg)
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, server.Close())
	})

	addr, err := netip.ParseAddrPort(listenAddr)
	require.NoError(t, err, "TURN server must listen on an IP and port")

	return &stun.URI{
		Scheme:   stun.SchemeTypeTURN,
		Host:     addr.Addr().String(),
		Port:     int(addr.Port()),
		Username: testTURNUsername,
		Password: testTURNPassword,
		Proto:    proto,
	}
}
